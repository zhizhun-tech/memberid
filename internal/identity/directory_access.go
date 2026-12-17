package identity

import (
	"context"
	"github.com/jackc/pgx/v5"
)

type DirectoryAccess struct {
	ProviderID string `json:"providerId"`
	Access     string `json:"access"`
}

// DirectoryAccess is independent of both the administrator role and Member directory read.
func (s *ManagementService) DirectoryAccess(ctx context.Context, p Principal, org, client, source string, change *string) (DirectoryAccess, error) {
	result := DirectoryAccess{source, "none"}
	if !p.management() || org == s.store.systemOrganizationID {
		return result, ErrForbidden
	}
	if !ValidID(org, OrganizationKind) || !validOIDCClientID(client) || !validProviderID(source) {
		return result, ErrInvalid
	}
	err := pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		action := actionList
		if change != nil {
			if *change != "none" && *change != "search" && *change != "provision" {
				return ErrInvalid
			}
			if err := managementLock(ctx, tx); err != nil {
				return err
			}
			action = actionCreate
		}
		if err := authorizeAll(ctx, tx, p, roleAssignmentsResource.require(action, org)); err != nil {
			return err
		}
		var id *string
		var kind string
		var available bool
		err := tx.QueryRow(ctx, `SELECT i.id::text,a.type,coalesce(g.access,'none'),
  o.status='enabled' AND c.enabled AND c.registration @> '{"clientCredentials":true}' AND (c.owner_organization_id=o.id OR c.published)
  FROM authentication_providers a JOIN organizations o ON o.id=a.organization_id
  JOIN oidc_clients c ON c.client_id=$2
  LEFT JOIN management_application_identities i ON i.organization_id=o.id AND i.client_id=c.client_id
  LEFT JOIN application_directory_grants g ON g.identity_id=i.id AND g.provider_id=a.id
  WHERE a.organization_id=$1 AND a.id=$3 AND a.deleted_at IS NULL AND (c.owner_organization_id=o.id OR c.published OR i.id IS NOT NULL)`,
			org, client, source).Scan(&id, &kind, &result.Access, &available)
		if err != nil {
			return storageError(err)
		}
		if change == nil || result.Access == *change {
			return nil
		}
		if *change != "none" && !available {
			return ErrIneligible
		}
		if id == nil {
			key, err := newResourceKey[ApplicationIdentity]()
			if err != nil {
				return err
			}
			value := key.String()
			id = &value
			if _, err = tx.Exec(ctx, `INSERT INTO management_application_identities(id,organization_id,client_id,assigned,revision) VALUES($1,$2,$3,false,1)`, key, org, client); err != nil {
				return err
			}
		} else if _, err = tx.Exec(ctx, "UPDATE management_application_identities SET revision=revision+1 WHERE id=$1", *id); err != nil {
			return err
		}
		if *change == "none" {
			_, err = tx.Exec(ctx, "DELETE FROM application_directory_grants WHERE identity_id=$1 AND provider_id=$2", *id, source)
		} else {
			_, err = tx.Exec(ctx, `INSERT INTO application_directory_grants(organization_id,identity_id,provider_id,provider_type,access)
 VALUES($1,$2,$3,$4,$5) ON CONFLICT(identity_id,provider_id) DO UPDATE SET access=excluded.access`, org, *id, source, kind, *change)
		}
		if err != nil {
			return err
		}
		old := result
		result.Access = *change
		return managementEvent(ctx, tx, p, org, "", "applicationIdentity.directoryAccess", map[string]string{"identityId": *id, "clientId": client, "providerId": source, "access": result.Access}, map[string]any{"access": old.Access})
	})
	return result, err
}

func (s *ManagementService) authorizeSource(ctx context.Context, db queryer, p Principal, org, source string, write bool) error {
	if err := s.authorizeDirectory(ctx, db, p, org); err != nil {
		return err
	}
	if p.management() {
		return nil
	}
	if !validProviderID(source) {
		return ErrForbidden
	}
	var allowed bool
	err := db.QueryRow(ctx, `SELECT EXISTS(SELECT FROM application_directory_grants
 WHERE organization_id=$1 AND identity_id=$2 AND provider_id=$3 AND (NOT $4 OR access='provision'))`, org, p.applicationID, source, write).Scan(&allowed)
	if err != nil {
		return err
	}
	if !allowed {
		return ErrForbidden
	}
	return nil
}
