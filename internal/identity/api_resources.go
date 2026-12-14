package identity

import (
	"context"
	"net/netip"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
)

const CurrentOrganizationPath = "/api/me/organization"
const UserInfoPath = "/oauth/userinfo"

type APIScope struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type APIResource struct {
	ID                  string     `json:"id"`
	OwnerOrganizationID string     `json:"ownerOrganizationId"`
	ResourceURI         string     `json:"resourceUri"`
	DisplayName         string     `json:"displayName"`
	Scopes              []APIScope `json:"scopes"`
	Enabled             bool       `json:"enabled"`
	Revision            int64      `json:"revision"`
}

type APIResourceInput struct {
	ResourceURI string     `json:"resourceUri"`
	DisplayName string     `json:"displayName"`
	Scopes      []APIScope `json:"scopes"`
}

type APIResourceChange struct {
	ExpectedRevision int64      `json:"expectedRevision"`
	DisplayName      string     `json:"displayName"`
	Scopes           []APIScope `json:"scopes"`
	Enabled          *bool      `json:"enabled"`
}

// The slash separates the immutable resource ID from a local permission.
// It cannot occur in an evidence scope or a local name.
func (resource APIResource) ScopeToken(name string) string {
	return resource.ID + "/" + name
}

var apiScopeName = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)
var apiURI = regexp.MustCompile(`^https://[a-zA-Z0-9.\[\]:-]+(/[a-zA-Z0-9._~!$&'()+,;=:@%/-]*)?$`)

func validAPIResourceURI(issuer, raw string) bool {
	if issuer == "" || len(raw) > 2048 || !apiURI.MatchString(raw) {
		return false
	}
	switch raw {
	case issuer, issuer + UserInfoPath, issuer + CurrentOrganizationPath, issuer + ManagementResourcePath:
		return false
	}
	u, err := ParseExactURL(raw, false)
	if err != nil || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if strings.ContainsAny(u.Host, "[]") || strings.Contains(u.Hostname(), ":") {
		addr, err := netip.ParseAddr(u.Hostname())
		return err == nil && addr.Is6() && strings.HasPrefix(u.Host, "[")
	}
	return true
}

func validAPIResourceDetails(displayName string, scopes []APIScope) bool {
	if !validText(displayName, 128) || len(scopes) == 0 || len(scopes) > 64 {
		return false
	}
	seen := make(map[string]bool, len(scopes))
	for _, scope := range scopes {
		switch scope.Name {
		case "openid", "profile", "email", "address", "phone", "offline_access", "organization.read", "memberid":
			return false
		}
		if !apiScopeName.MatchString(scope.Name) || strings.HasPrefix(scope.Name, "memberid.") || seen[scope.Name] || !validText(scope.Description, 256) {
			return false
		}
		seen[scope.Name] = true
	}
	return true
}

// Both registration paths hold managementLock until commit. Multiple legacy
// clients can share an evidence recipient, but an ordinary API never can.
func reserveEvidenceAudience(ctx context.Context, tx pgx.Tx, uri string) error {
	if uri == "" || len(uri) > 2048 {
		return nil
	}
	var taken bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM oauth_api_resources WHERE resource_uri=$1)", uri).Scan(&taken); err != nil {
		return err
	}
	if taken {
		return ErrConflict
	}
	_, err := tx.Exec(ctx, "INSERT INTO oauth_evidence_audiences(uri) VALUES($1) ON CONFLICT DO NOTHING", uri)
	return err
}

const apiResourceColumns = "id,owner_organization_id,resource_uri,display_name,scopes,enabled,revision"

func scanAPIResource(row pgx.Row) (APIResource, error) {
	var r APIResource
	err := row.Scan(ScanKey[APIResource](&r.ID), ScanKey[Organization](&r.OwnerOrganizationID), &r.ResourceURI, &r.DisplayName, &r.Scopes, &r.Enabled, &r.Revision)
	return r, storageError(err)
}

func (service *ManagementService) APIResources(ctx context.Context, principal Principal, owner string) ([]APIResource, error) {
	store := service.store
	if err := store.authorizeManagementRead(ctx, principal, apiResourceCollection.require(actionList, owner)); err != nil {
		return nil, err
	}
	rows, err := store.pool.Query(ctx, "SELECT "+apiResourceColumns+" FROM oauth_api_resources WHERE owner_organization_id=$1 ORDER BY id", keyOf[Organization](owner))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (APIResource, error) { return scanAPIResource(row) })
}

func (service *ManagementService) APIResource(ctx context.Context, principal Principal, owner, id string) (APIResource, error) {
	store := service.store
	if err := store.authorizeManagementRead(ctx, principal, apiResource.require(actionGet, owner, id)); err != nil {
		return APIResource{}, err
	}
	return scanAPIResource(store.pool.QueryRow(ctx, "SELECT "+apiResourceColumns+" FROM oauth_api_resources WHERE owner_organization_id=$1 AND id=$2", keyOf[Organization](owner), keyOf[APIResource](id)))
}

func (service *ManagementService) CreateAPIResource(ctx context.Context, principal Principal, owner, issuer string, input APIResourceInput) (APIResource, error) {
	if !validAPIResourceURI(issuer, input.ResourceURI) || !validAPIResourceDetails(input.DisplayName, input.Scopes) {
		return APIResource{}, ErrInvalid
	}
	id, err := newResourceKey[APIResource]()
	if err != nil {
		return APIResource{}, err
	}
	resource := APIResource{ID: id.String(), OwnerOrganizationID: owner, ResourceURI: input.ResourceURI, DisplayName: input.DisplayName, Scopes: input.Scopes, Enabled: true, Revision: 1}
	err = pgx.BeginFunc(ctx, service.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, principal, apiResourceCollection.require(actionCreate, owner)); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO oauth_api_resources(id,owner_organization_id,resource_uri,display_name,scopes,enabled,revision)
 SELECT $1,$2,$3,$4,$5::jsonb,true,1 WHERE NOT EXISTS (SELECT 1 FROM oauth_evidence_audiences WHERE uri=$3)`,
			id, keyOf[Organization](owner), input.ResourceURI, input.DisplayName, input.Scopes)
		if err != nil {
			return storageError(err)
		}
		if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		return managementEvent(ctx, tx, principal, owner, "", "oauth.resource.create", resource, nil)
	})
	if err != nil {
		return APIResource{}, err
	}
	return resource, nil
}

func (service *ManagementService) UpdateAPIResource(ctx context.Context, principal Principal, owner, id string, change APIResourceChange) (APIResource, error) {
	action := actionUpdate
	if change.ExpectedRevision < 1 {
		return APIResource{}, ErrInvalid
	}
	if change.Enabled != nil {
		if change.DisplayName != "" || change.Scopes != nil {
			return APIResource{}, ErrInvalid
		}
		action = actionStatusUpdate
	} else if !validAPIResourceDetails(change.DisplayName, change.Scopes) {
		return APIResource{}, ErrInvalid
	}
	var result APIResource
	err := pgx.BeginFunc(ctx, service.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, principal, apiResource.require(action, owner, id)); err != nil {
			return err
		}
		resource, err := scanAPIResource(tx.QueryRow(ctx, "SELECT "+apiResourceColumns+" FROM oauth_api_resources WHERE owner_organization_id=$1 AND id=$2 FOR UPDATE", keyOf[Organization](owner), keyOf[APIResource](id)))
		if err != nil {
			return err
		}
		if resource.Revision != change.ExpectedRevision {
			return ErrConflict
		}
		previous := map[string]any{"revision": resource.Revision, "displayName": resource.DisplayName, "scopes": resource.Scopes, "enabled": resource.Enabled}
		if change.Enabled != nil {
			resource.Enabled = *change.Enabled
		} else {
			resource.DisplayName, resource.Scopes = change.DisplayName, change.Scopes
		}
		resource.Revision++
		if _, err := tx.Exec(ctx, "UPDATE oauth_api_resources SET display_name=$2,scopes=$3,enabled=$4,revision=$5 WHERE id=$1", keyOf[APIResource](id), resource.DisplayName, resource.Scopes, resource.Enabled, resource.Revision); err != nil {
			return storageError(err)
		}
		if _, err := tx.Exec(ctx, `UPDATE oidc_grants SET revoked_at=now() WHERE revoked_at IS NULL AND (
            id IN (SELECT grant_id FROM oidc_grant_api_resources WHERE resource_id=$1)
            OR delegation_id IN (SELECT id FROM oauth_api_delegations WHERE target_id=$1))`, keyOf[APIResource](id)); err != nil {
			return err
		}
		result = resource
		return managementEvent(ctx, tx, principal, owner, "", "oauth.resource."+action, resource, previous)
	})
	if err != nil {
		return APIResource{}, err
	}
	return result, nil
}
