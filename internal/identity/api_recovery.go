package identity

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

type APIResourceOperation struct {
	Operation        string `json:"operation"`
	ExpectedRevision int64  `json:"expectedRevision"`
}

type APIResourceReceipt struct {
	ID           string     `json:"id"`
	Revision     int64      `json:"revision"`
	Operation    string     `json:"operation"`
	RecoverUntil *time.Time `json:"recoverUntil,omitempty"`
}

func lockAPIResource(ctx context.Context, tx pgx.Tx, owner, id string) (APIResource, error) {
	return scanAPIResource(tx.QueryRow(ctx, "SELECT "+apiResourceColumns()+" FROM oauth_api_resources WHERE owner_organization_id=$1 AND id=$2 AND purged_at IS NULL FOR UPDATE", keyOf[Organization](owner), keyOf[APIResource](id)))
}

func (service *ManagementService) ChangeAPIResourceLifecycle(ctx context.Context, p Principal, owner, id string, in APIResourceOperation) (APIResourceReceipt, error) {
	var receipt APIResourceReceipt
	if in.ExpectedRevision < 1 || (in.Operation != "delete" && in.Operation != "restore" && in.Operation != "purge") {
		return receipt, ErrInvalid
	}
	err := pgx.BeginFunc(ctx, service.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, p, apiResource.require(in.Operation, owner, id)); err != nil {
			return err
		}
		r, err := lockAPIResource(ctx, tx, owner, id)
		if err != nil {
			return err
		}
		if r.Revision != in.ExpectedRevision || (r.RecoverUntil == nil) != (in.Operation == "delete") {
			return ErrConflict
		}
		receipt = APIResourceReceipt{ID: id, Revision: r.Revision + 1, Operation: in.Operation}
		key := keyOf[APIResource](id)
		switch in.Operation {
		case "delete":
			err = tx.QueryRow(ctx, `UPDATE oauth_api_resources SET enabled=false,restore_enabled=enabled,
 recover_until=clock_timestamp()+interval '720 hours',revision=revision+1 WHERE id=$1 RETURNING recover_until`, key).Scan(&receipt.RecoverUntil)
		case "restore":
			// Check the deadline after acquiring the lock. Only availability is
			// restored. Never copy a URI, decision or credential from a snapshot.
			tag, e := tx.Exec(ctx, `UPDATE oauth_api_resources SET enabled=restore_enabled,restore_enabled=NULL,
 recover_until=NULL,revision=revision+1 WHERE id=$1 AND recover_until>clock_timestamp()`, key)
			if e != nil {
				return e
			}
			if tag.RowsAffected() != 1 {
				return ErrConflict
			}
		case "purge":
			err = purgeAPIResource(ctx, tx, key)
		}
		if err != nil {
			return err
		}
		return managementEvent(ctx, tx, p, owner, "", "oauth.resource."+in.Operation, apiLifecycleEvent(r, receipt), nil)
	})
	if err != nil {
		return APIResourceReceipt{}, err
	}
	return receipt, nil
}

func apiLifecycleEvent(r APIResource, receipt APIResourceReceipt) map[string]any {
	return map[string]any{"id": r.ID, "displayName": r.DisplayName, "revision": receipt.Revision, "operation": receipt.Operation,
		"previousRevision": r.Revision, "previousEnabled": r.Enabled, "restoreEnabled": r.RestoreEnabled,
		"previousDeadline": r.RecoverUntil, "recoverUntil": receipt.RecoverUntil, "customUris": r.CustomURIs, "outcome": "completed"}
}

// The registration stays as a retired identifier for historical references.
// Credentials and editable definitions are removed in the same transaction
// that releases the HTTPS names. Grant history cannot be used to restore it.
func purgeAPIResource(ctx context.Context, tx pgx.Tx, key APIResourceID) error {
	for _, statement := range []string{
		`WITH retired AS (
 UPDATE oauth_api_delegations SET withdrawn=true,secret_sha256=NULL,revision=revision+1
 WHERE (source_id=$1 OR target_id=$1) AND NOT withdrawn RETURNING id)
 UPDATE oidc_grants SET revoked_at=clock_timestamp() WHERE revoked_at IS NULL AND
 (delegation_id IN (SELECT id FROM retired) OR id IN (SELECT grant_id FROM oidc_grant_api_resources WHERE resource_id=$1))`,
		"UPDATE service_grants SET approved=false,revision=gen_random_uuid() WHERE resource_id=$1 AND approved",
		"UPDATE oauth_organization_consents SET withdrawn_order=nextval('authentication_order') WHERE resource_id=$1 AND withdrawn_order IS NULL",
		`UPDATE oauth_personal_consents SET withdrawn_order=nextval('authentication_order')
 WHERE scope_id IN (SELECT id FROM oauth_api_scope_identities WHERE resource_id=$1) AND withdrawn_order IS NULL`,
		"DELETE FROM oauth_api_decisions WHERE resource_id=$1",
		"DELETE FROM oauth_api_verifiers WHERE policy_id IN (SELECT id FROM oauth_api_verifier_policies WHERE resource_id=$1)",
		"DELETE FROM oauth_api_verifier_organizations WHERE policy_id IN (SELECT id FROM oauth_api_verifier_policies WHERE resource_id=$1)",
		"DELETE FROM oauth_api_verifier_policies WHERE resource_id=$1",
		"DELETE FROM oauth_api_domain_bindings WHERE resource_id=$1",
		`UPDATE oauth_api_resources SET display_name='Retired API',resource_uri='api://'||id::text,scopes='[]',
 purged_at=clock_timestamp(),recover_until=NULL,restore_enabled=NULL,revision=revision+1,access_revision=revision+1 WHERE id=$1`,
		"UPDATE resource_ids SET retired=true WHERE id=$1 AND NOT retired",
	} {
		if _, err := tx.Exec(ctx, statement, key); err != nil {
			return err
		}
	}
	return nil
}

// ExpireDeletedAPIResources runs in the management service. Recheck each
// candidate under the ordinary write lock so a concurrent restore or purge
// cannot produce a second outcome. Failed transactions are retried next pass.
func (store *Store) ExpireDeletedAPIResources(ctx context.Context) error {
	rows, err := store.pool.Query(ctx, `SELECT owner_organization_id::text,id::text FROM oauth_api_resources
 WHERE recover_until<=statement_timestamp() ORDER BY recover_until LIMIT 100`)
	if err != nil {
		return err
	}
	type item struct{ owner, id string }
	candidates, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (item, error) {
		var c item
		err := row.Scan(&c.owner, &c.id)
		return c, err
	})
	if err != nil {
		return err
	}
	var failures error
	for _, candidate := range candidates {
		if ctx.Err() != nil {
			return errors.Join(failures, ctx.Err())
		}
		err = pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
			if err := managementLock(ctx, tx); err != nil {
				return err
			}
			r, err := lockAPIResource(ctx, tx, candidate.owner, candidate.id)
			if err == ErrNotFound {
				return nil
			}
			if err != nil {
				return err
			}
			if r.RecoverUntil == nil {
				return nil
			}
			var due bool
			if err = tx.QueryRow(ctx, "SELECT $1::timestamptz<=clock_timestamp()", r.RecoverUntil).Scan(&due); err != nil || !due {
				return err
			}
			if err = purgeAPIResource(ctx, tx, keyOf[APIResource](r.ID)); err != nil {
				return err
			}
			receipt := APIResourceReceipt{ID: r.ID, Revision: r.Revision + 1, Operation: "expire"}
			return recordManagementEvent(ctx, tx, managementEventActor{id: "memberid-management"}, candidate.owner, "", "oauth.resource.expire", apiLifecycleEvent(r, receipt), nil)
		})
		if err != nil {
			failures = errors.Join(failures, err)
		}
	}
	return failures
}
