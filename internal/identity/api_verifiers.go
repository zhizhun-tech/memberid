package identity

import (
	"context"
	"crypto/subtle"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type APIVerifier struct {
	OrganizationID string `json:"organizationId"`
	VerifierID     string `json:"verifierId,omitempty"`
	Revision       int64  `json:"revision"`
	Current        bool   `json:"current"`
}

type APIVerifierChange struct {
	OrganizationID           string `json:"organizationId"`
	ExpectedResourceRevision int64  `json:"expectedResourceRevision"`
	ExpectedRevision         int64  `json:"expectedRevision"`
	Operation                string `json:"operation"`
}

const verifierFrom = ` FROM oauth_api_verifiers v
 JOIN oauth_api_resources r ON r.id=v.resource_id
 JOIN organizations o ON o.id=r.owner_organization_id
 JOIN organizations c ON c.id=v.organization_id `

const currentVerifier = `v.verifier_id IS NOT NULL AND r.enabled AND r.revision=v.resource_revision
 AND o.status='enabled' AND c.status='enabled'
 AND v.owner_lifecycle=o.lifecycle_revision AND v.consumer_lifecycle=c.lifecycle_revision`

func (service *ManagementService) APIVerifiers(ctx context.Context, principal Principal, owner, id string) ([]APIVerifier, error) {
	if principal.kind != memberPrincipal {
		return nil, ErrForbidden
	}
	if err := service.store.authorizeManagementRead(ctx, principal, apiVerifiers.require(actionList, owner, id)); err != nil {
		return nil, err
	}
	rows, err := service.store.pool.Query(ctx, `SELECT v.organization_id,v.verifier_id,v.revision,`+currentVerifier+verifierFrom+`
 WHERE r.owner_organization_id=$1 AND r.id=$2 ORDER BY v.organization_id`, keyOf[Organization](owner), keyOf[APIResource](id))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (APIVerifier, error) {
		var v APIVerifier
		client := OAuthClient{Kind: VerifierClient}
		err := row.Scan(ScanKey[Organization](&v.OrganizationID), &client.id, &v.Revision, &v.Current)
		v.VerifierID = client.publicID()
		return v, err
	})
}

func (service *ManagementService) SetAPIVerifier(ctx context.Context, principal Principal, owner, id string, in APIVerifierChange, hash string) (APIVerifier, error) {
	if principal.kind != memberPrincipal {
		return APIVerifier{}, ErrForbidden
	}
	issue := in.Operation == "issue"
	if !ValidID(in.OrganizationID, OrganizationKind) || in.ExpectedRevision < 0 || in.ExpectedResourceRevision < 1 ||
		(issue && !validOIDCSecretHash(hash)) || (!issue && (in.Operation != "revoke" || hash != "")) {
		return APIVerifier{}, ErrInvalid
	}
	var out APIVerifier
	err := pgx.BeginFunc(ctx, service.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, principal, apiVerifiers.require(actionUpdate, owner, id)); err != nil {
			return err
		}
		var revision, ownerLife, consumerLife, previous int64
		var enabled, issued bool
		var name string
		err := tx.QueryRow(ctx, `SELECT r.display_name,r.revision,o.lifecycle_revision,c.lifecycle_revision,r.enabled AND o.status='enabled' AND c.status='enabled',coalesce(v.revision,0),v.verifier_id IS NOT NULL
  FROM oauth_api_resources r JOIN organizations o ON o.id=r.owner_organization_id JOIN organizations c ON c.id=$3
  LEFT JOIN oauth_api_verifiers v ON v.resource_id=r.id AND v.organization_id=c.id
  WHERE r.id=$1 AND r.owner_organization_id=$2 FOR UPDATE OF r`, keyOf[APIResource](id), keyOf[Organization](owner), keyOf[Organization](in.OrganizationID)).Scan(&name, &revision, &ownerLife, &consumerLife, &enabled, &previous, &issued)
		if err != nil {
			return storageError(err)
		}
		if revision != in.ExpectedResourceRevision || previous != in.ExpectedRevision || issue && !enabled || !issue && !issued {
			return ErrConflict
		}
		client := OAuthClient{Kind: VerifierClient}
		if issue {
			value, err := newUUIDv4()
			if err != nil {
				return err
			}
			client.id = pgtype.UUID{Bytes: value, Valid: true}
		}
		// Keep the revision after revocation so stale writes cannot replace a later key.
		_, err = tx.Exec(ctx, `INSERT INTO oauth_api_verifiers(resource_id,organization_id,verifier_id,secret_sha256,revision,resource_revision,owner_lifecycle,consumer_lifecycle)
  VALUES($1,$2,$3,NULLIF($4,''),$5,$6,$7,$8)
  ON CONFLICT(resource_id,organization_id) DO UPDATE SET verifier_id=excluded.verifier_id,secret_sha256=excluded.secret_sha256,
  revision=excluded.revision,resource_revision=excluded.resource_revision,owner_lifecycle=excluded.owner_lifecycle,consumer_lifecycle=excluded.consumer_lifecycle`,
			keyOf[APIResource](id), keyOf[Organization](in.OrganizationID), client.id, hash, previous+1, revision, ownerLife, consumerLife)
		if err != nil {
			return err
		}
		out = APIVerifier{OrganizationID: in.OrganizationID, VerifierID: client.publicID(), Revision: previous + 1, Current: issue}
		return managementEvent(ctx, tx, principal, owner, "", "oauth.resource.verifier."+in.Operation, map[string]any{
			"displayName": name, "resourceId": id, "consumerId": out.OrganizationID, "revision": out.Revision,
		}, nil)
	})
	if err != nil {
		return APIVerifier{}, err
	}
	return out, nil
}

// AuthenticateAPIVerifier returns only the registered target. The presented
// access token must still have a live grant for this exact organization.
func (store *Store) AuthenticateAPIVerifier(ctx context.Context, client OAuthClient, hash string) (APIResource, string, error) {
	if client.Kind != VerifierClient || !client.id.Valid {
		return APIResource{}, "", ErrNotFound
	}
	var r APIResource
	var org string
	var expected string
	err := store.pool.QueryRow(ctx, `SELECT r.id,r.resource_uri,r.scopes,r.enabled,v.organization_id,v.secret_sha256`+verifierFrom+`
 WHERE v.verifier_id=$1 AND `+currentVerifier, client.id).Scan(ScanKey[APIResource](&r.ID), &r.ResourceURI, &r.Scopes, &r.Enabled, ScanKey[Organization](&org), &expected)
	if err == nil && subtle.ConstantTimeCompare([]byte(hash), []byte(expected)) != 1 {
		return APIResource{}, "", ErrNotFound
	}
	return r, org, storageError(err)
}
