package identity

import (
	"context"
	"crypto/subtle"

	"github.com/jackc/pgx/v5"
)

// The permanent management ID is never an OAuth credential.
type APIVerifier struct {
	ID                     string   `json:"id"`
	DisplayName            string   `json:"displayName"`
	AllOrganizations       bool     `json:"allOrganizations"`
	OrganizationIDs        []string `json:"organizationIds"`
	InvalidOrganizationIDs []string `json:"invalidOrganizationIds"`
	Revision               int64    `json:"revision"`
	Current                bool     `json:"current"`
	Revoked                bool     `json:"revoked"`
	CredentialID           string   `json:"credentialId,omitempty"`
}

type VerifierCredential struct{}

type APIVerifierChange struct {
	ID                       string   `json:"id"`
	DisplayName              string   `json:"displayName"`
	AllOrganizations         bool     `json:"allOrganizations"`
	OrganizationIDs          []string `json:"organizationIds"`
	ExpectedResourceRevision int64    `json:"expectedResourceRevision"`
	ExpectedRevision         int64    `json:"expectedRevision"`
	Operation                string   `json:"operation"`
}

const verifierFrom = ` FROM oauth_api_verifier_policies p
 JOIN oauth_api_resources r ON r.id=p.resource_id
 JOIN organizations o ON o.id=r.owner_organization_id `

const currentVerifier = `NOT p.revoked AND r.enabled AND r.revision=p.resource_revision
 AND o.status='enabled' AND p.owner_lifecycle=o.lifecycle_revision`

const currentConsumer = `c.status='enabled' AND c.lifecycle_revision=s.consumer_lifecycle`

const verifierQuery = `SELECT p.id,p.display_name,p.all_organizations,p.revision,p.revoked,
 ` + currentVerifier + `,coalesce(v.verifier_id::text,''),
 ARRAY(SELECT organization_id::text FROM oauth_api_verifier_organizations WHERE policy_id=p.id ORDER BY organization_id),
 ARRAY(SELECT c.id::text FROM oauth_api_verifier_organizations s JOIN organizations c ON c.id=s.organization_id
 WHERE s.policy_id=p.id AND NOT (` + currentConsumer + `) ORDER BY c.id)` + verifierFrom + `
 LEFT JOIN oauth_api_verifiers v ON v.policy_id=p.id
 WHERE r.owner_organization_id=$1 AND r.id=$2`

func scanVerifier(row pgx.Row) (APIVerifier, error) {
	var v APIVerifier
	err := row.Scan(ScanKey[APIVerifier](&v.ID), &v.DisplayName, &v.AllOrganizations, &v.Revision, &v.Revoked, &v.Current, &v.CredentialID, &v.OrganizationIDs, &v.InvalidOrganizationIDs)
	v.Current = v.Current && (v.AllOrganizations || len(v.OrganizationIDs) > len(v.InvalidOrganizationIDs))
	return v, err
}

func (service *ManagementService) APIVerifiers(ctx context.Context, principal Principal, owner, id string) ([]APIVerifier, error) {
	if principal.kind != memberPrincipal {
		return nil, ErrForbidden
	}
	if err := service.store.authorizeManagementRead(ctx, principal, apiVerifiers.require(actionList, owner, id)); err != nil {
		return nil, err
	}
	rows, err := service.store.pool.Query(ctx, verifierQuery+" ORDER BY p.display_name,p.id", keyOf[Organization](owner), keyOf[APIResource](id))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (APIVerifier, error) { return scanVerifier(row) })
}

func (in APIVerifierChange) valid(hash string) bool {
	create := in.Operation == "issue" && in.ID == ""
	if in.ExpectedResourceRevision < 1 || (create && in.ExpectedRevision != 0) ||
		(!create && (!ParseKey[APIVerifier](in.ID).Valid() || in.ExpectedRevision < 1)) {
		return false
	}
	if in.Operation == "issue" {
		if !validOIDCSecretHash(hash) {
			return false
		}
	} else if hash != "" || (in.Operation != "update" && in.Operation != "revoke") {
		return false
	}
	if create || in.Operation == "update" {
		return validText(in.DisplayName, 128) && ((in.AllOrganizations && len(in.OrganizationIDs) == 0) ||
			(!in.AllOrganizations && len(in.OrganizationIDs) > 0 && validSelection[Organization](in.OrganizationIDs)))
	}
	return in.DisplayName == "" && !in.AllOrganizations && in.OrganizationIDs == nil
}

func (service *ManagementService) SetAPIVerifier(ctx context.Context, principal Principal, owner, id string, in APIVerifierChange, hash string) (APIVerifier, error) {
	if principal.kind != memberPrincipal {
		return APIVerifier{}, ErrForbidden
	}
	if !in.valid(hash) {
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
		org, resource := keyOf[Organization](owner), keyOf[APIResource](id)
		var revision, life int64
		var enabled bool
		err := tx.QueryRow(ctx, `SELECT r.revision,o.lifecycle_revision,r.enabled AND o.status='enabled'
 FROM oauth_api_resources r JOIN organizations o ON o.id=r.owner_organization_id
 WHERE r.owner_organization_id=$1 AND r.id=$2 FOR UPDATE OF r`, org, resource).Scan(&revision, &life, &enabled)
		if err != nil {
			return storageError(err)
		}
		if revision != in.ExpectedResourceRevision || (!enabled && in.Operation != "revoke") {
			return ErrConflict
		}
		create := in.ID == ""
		policy := ParseKey[APIVerifier](in.ID)
		var before APIVerifier
		if create {
			policy, err = newResourceKey[APIVerifier]()
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `INSERT INTO oauth_api_verifier_policies(id,resource_id,display_name,all_organizations,resource_revision,owner_lifecycle)
 VALUES($1,$2,$3,$4,$5,$6)`, policy, resource, in.DisplayName, in.AllOrganizations, revision, life)
		} else {
			before, err = scanVerifier(tx.QueryRow(ctx, verifierQuery+" AND p.id=$3 FOR UPDATE OF p", org, resource, policy))
			if err != nil {
				return storageError(err)
			}
			if before.Revision != in.ExpectedRevision || before.Revoked || (!before.Current && in.Operation != "revoke") {
				return ErrConflict
			}
			if in.Operation == "update" {
				_, err = tx.Exec(ctx, `UPDATE oauth_api_verifier_policies SET display_name=$2,all_organizations=$3,revision=revision+1 WHERE id=$1`, policy, in.DisplayName, in.AllOrganizations)
			} else {
				_, err = tx.Exec(ctx, `UPDATE oauth_api_verifier_policies SET revision=revision+1,revoked=$2 WHERE id=$1`, policy, in.Operation == "revoke")
			}
		}
		if err != nil {
			return err
		}
		if create || in.Operation == "update" {
			if err := setVerifierScope(ctx, tx, policy, in.OrganizationIDs); err != nil {
				return err
			}
		}
		if in.Operation != "update" {
			if _, err := tx.Exec(ctx, "DELETE FROM oauth_api_verifiers WHERE policy_id=$1", policy); err != nil {
				return err
			}
			if in.Operation == "issue" {
				credential, err := newResourceKey[VerifierCredential]()
				if err != nil {
					return err
				}
				if _, err = tx.Exec(ctx, "INSERT INTO oauth_api_verifiers(policy_id,verifier_id,secret_sha256) VALUES($1,$2,$3)", policy, credential, hash); err != nil {
					return err
				}
			}
		}
		out, err = scanVerifier(tx.QueryRow(ctx, verifierQuery+" AND p.id=$3", org, resource, policy))
		if err != nil {
			return err
		}
		return managementEvent(ctx, tx, principal, owner, "", "oauth.resource.verifier."+in.Operation, map[string]any{
			"resourceId": id, "verifierId": out.ID, "displayName": out.DisplayName, "revision": out.Revision,
			"credentialId": out.CredentialID, "previousCredentialId": before.CredentialID,
			"allOrganizations": out.AllOrganizations, "organizationIds": out.OrganizationIDs,
			"previousAllOrganizations": before.AllOrganizations, "previousOrganizationIds": before.OrganizationIDs,
		}, nil)
	})
	if err != nil {
		return APIVerifier{}, err
	}
	return out, nil
}

// Keep the original lifecycle of retained selections. Editing a name or
// removing another organization cannot revive an invalidated selection.
func setVerifierScope(ctx context.Context, tx pgx.Tx, policy resourceKey[APIVerifier], ids []string) error {
	keys := ParseKeys[Organization](ids)
	if _, err := tx.Exec(ctx, "DELETE FROM oauth_api_verifier_organizations WHERE policy_id=$1 AND NOT (organization_id=ANY($2::uuid[]))", policy, keys); err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `INSERT INTO oauth_api_verifier_organizations(policy_id,organization_id,consumer_lifecycle)
 SELECT $1,id,lifecycle_revision FROM organizations WHERE id=ANY($2::uuid[]) AND status='enabled'
 ON CONFLICT DO NOTHING`, policy, keys); err != nil {
		return err
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM oauth_api_verifier_organizations s JOIN organizations c ON c.id=s.organization_id
 WHERE s.policy_id=$1 AND `+currentConsumer, policy).Scan(&count); err != nil {
		return err
	}
	if count != len(ids) {
		return ErrInvalid
	}
	return nil
}

const verifierAuthFrom = verifierFrom + ` JOIN oauth_api_verifiers v ON v.policy_id=p.id
 WHERE v.verifier_id=$1 AND ` + currentVerifier + ` AND (p.all_organizations OR EXISTS (
 SELECT FROM oauth_api_verifier_organizations s JOIN organizations c ON c.id=s.organization_id
 WHERE s.policy_id=p.id AND ` + currentConsumer

func (store *Store) AuthenticateAPIVerifier(ctx context.Context, client OAuthClient, hash string) (APIResource, error) {
	if client.Kind != VerifierClient || !client.id.Valid {
		return APIResource{}, ErrNotFound
	}
	var r APIResource
	var expected string
	err := store.pool.QueryRow(ctx, `SELECT r.id,r.resource_uri,r.scopes,r.enabled,v.secret_sha256`+verifierAuthFrom+"))", client.id).Scan(ScanKey[APIResource](&r.ID), &r.ResourceURI, &r.Scopes, &r.Enabled, &expected)
	if err != nil {
		return APIResource{}, storageError(err)
	}
	if subtle.ConstantTimeCompare([]byte(hash), []byte(expected)) != 1 {
		return APIResource{}, ErrNotFound
	}
	return r, nil
}

// Check again after grant validation, using only the verified token's organization.
func (store *Store) VerifierCovers(ctx context.Context, client OAuthClient, org string) (bool, error) {
	if client.Kind != VerifierClient || !client.id.Valid || !ParseKey[Organization](org).Valid() {
		return false, nil
	}
	var allowed bool
	err := store.pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1"+verifierAuthFrom+" AND c.id=$2)))", client.id, keyOf[Organization](org)).Scan(&allowed)
	return allowed, err
}
