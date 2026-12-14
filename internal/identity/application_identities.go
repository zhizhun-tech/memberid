package identity

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

type ApplicationIdentity struct {
	ID                    string `json:"id"`
	ClientID              string `json:"clientId"`
	OrganizationID        string `json:"organizationId"`
	Assigned              bool   `json:"assigned"`
	DirectoryProvisioning bool   `json:"directoryProvisioning"`
}

func (service *ManagementService) ApplicationIdentity(ctx context.Context, principal Principal, org, clientID string) (ApplicationIdentity, error) {
	var value ApplicationIdentity
	if !ValidID(org, OrganizationKind) || !validOIDCClientID(clientID) {
		return value, ErrInvalid
	}
	if err := service.store.authorizeManagementRead(ctx, principal, roleAssignmentsResource.require(actionList, org)); err != nil {
		return value, err
	}
	err := service.store.pool.QueryRow(ctx, "SELECT id,client_id,organization_id,assigned,directory_provisioning FROM management_application_identities WHERE organization_id=$1 AND client_id=$2", keyOf[Organization](org), keyOf[OIDCApplication](clientID)).Scan(ScanKey[ApplicationIdentity](&value.ID), ScanKey[OIDCApplication](&value.ClientID), ScanKey[Organization](&value.OrganizationID), &value.Assigned, &value.DirectoryProvisioning)
	return value, storageError(err)
}

// Each application identity holds the built-in role for its own organization.
// Only an authenticated Member administrator can make this explicit assignment.
func (service *ManagementService) SetApplicationAdministrator(ctx context.Context, principal Principal, org, clientID string, assigned bool) (ApplicationIdentity, error) {
	return service.setApplicationGrant(ctx, principal, org, clientID, assigned, false)
}

// SetDirectoryProvisioning grants only employee discovery and provisioning within org.
func (service *ManagementService) SetDirectoryProvisioning(ctx context.Context, principal Principal, org, clientID string, enabled bool) (ApplicationIdentity, error) {
	if org == service.store.systemOrganizationID {
		return ApplicationIdentity{}, ErrForbidden
	}
	return service.setApplicationGrant(ctx, principal, org, clientID, enabled, true)
}

func (service *ManagementService) setApplicationGrant(ctx context.Context, principal Principal, org, clientID string, assigned, directory bool) (ApplicationIdentity, error) {
	var result ApplicationIdentity
	if principal.kind != memberPrincipal {
		return result, ErrForbidden
	}
	if !ValidID(org, OrganizationKind) || !validOIDCClientID(clientID) {
		return result, ErrInvalid
	}
	err := pgx.BeginFunc(ctx, service.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, principal, roleAssignmentsResource.require(actionList, org)); err != nil {
			return err
		}
		var id ApplicationIdentityID
		var administrator, provisioning bool
		err := tx.QueryRow(ctx, "SELECT id,assigned,directory_provisioning FROM management_application_identities WHERE organization_id=$1 AND client_id=$2 FOR UPDATE", keyOf[Organization](org), keyOf[OIDCApplication](clientID)).Scan(&id, &administrator, &provisioning)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if assigned {
			if err := authorizeAll(ctx, tx, principal, roleAssignmentsResource.require(actionCreate, org)); err != nil {
				return err
			}
			var available bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM oidc_clients c JOIN organizations o ON o.id=$1 WHERE c.client_id=$2 AND o.status='enabled'
 AND c.enabled AND c.registration @> '{"clientCredentials":true}' AND (c.owner_organization_id=o.id OR c.published))`, keyOf[Organization](org), keyOf[OIDCApplication](clientID)).Scan(&available); err != nil {
				return err
			}
			if !available {
				return ErrIneligible
			}
		} else {
			if !id.Valid() {
				return ErrNotFound
			}
			if err := authorizeAll(ctx, tx, principal, applicationRoleAssignmentResource.require(actionDelete, org, id.String())); err != nil {
				return err
			}
		}
		if !id.Valid() {
			id, err = newResourceKey[ApplicationIdentity]()
			if err != nil {
				return err
			}
		}
		previous, action := administrator, "applicationIdentity.administrator"
		if directory {
			previous, provisioning, action = provisioning, assigned, "applicationIdentity.directoryProvisioning"
		} else {
			administrator = assigned
		}
		result = ApplicationIdentity{id.String(), clientID, org, administrator, provisioning}
		if previous == assigned {
			return nil
		}
		if _, err := tx.Exec(ctx, `INSERT INTO management_application_identities(id,organization_id,client_id,assigned,revision,directory_provisioning) VALUES($1,$2,$3,$4,1,$5)
 ON CONFLICT (organization_id,client_id) DO UPDATE SET assigned=excluded.assigned,directory_provisioning=excluded.directory_provisioning,revision=management_application_identities.revision+1`, id, keyOf[Organization](org), keyOf[OIDCApplication](clientID), administrator, provisioning); err != nil {
			return err
		}
		field := "assigned"
		if directory {
			field = "directoryProvisioning"
		}
		return managementEvent(ctx, tx, principal, org, "", action, result, map[string]any{field: previous})
	})
	return result, err
}

// A stored grant survives changes in organization and client availability.
const applicationIdentityHasGrant = "(i.assigned OR i.directory_provisioning)"

const activeApplicationIdentity = ` FROM management_application_identities i JOIN organizations o ON o.id=i.organization_id
 JOIN oidc_clients c ON c.client_id=i.client_id AND (c.owner_organization_id=o.id OR c.published)
 WHERE ` + applicationIdentityHasGrant + ` AND o.status='enabled' AND c.enabled AND c.registration @> '{"clientCredentials":true}'`

func (store *Store) AssignedApplicationIdentity(ctx context.Context, clientID, org string) (ApplicationIdentity, error) {
	var value ApplicationIdentity
	err := store.pool.QueryRow(ctx, "SELECT i.id,i.client_id,i.organization_id,i.assigned,i.directory_provisioning"+activeApplicationIdentity+" AND i.client_id=$1 AND o.id=$2", ParseKey[OIDCApplication](clientID), ParseKey[Organization](org)).Scan(ScanKey[ApplicationIdentity](&value.ID), ScanKey[OIDCApplication](&value.ClientID), ScanKey[Organization](&value.OrganizationID), &value.Assigned, &value.DirectoryProvisioning)
	return value, storageError(err)
}

// IssueApplicationToken checks the current credential and records the identity
// revision in the same snapshot. Revocation advances that revision.
func (store *Store) IssueApplicationToken(ctx context.Context, id, clientID, verifier, tokenID string, expiry time.Time) error {
	tag, err := store.pool.Exec(ctx, `INSERT INTO management_application_tokens(id,identity_id,identity_revision,expires_at)
 SELECT $1,i.id,i.revision,$2`+activeApplicationIdentity+` AND i.id=$3 AND c.client_id=$4 AND c.registration->>'secret_sha256'=$5`, tokenID, expiry, ParseKey[ApplicationIdentity](id), ParseKey[OIDCApplication](clientID), verifier)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrIneligible
	}
	return err
}

func (p Principal) currentManagementActor(ctx context.Context, db queryer) (ManagementActor, error) {
	if p.kind == memberPrincipal {
		return managementActor(ctx, db, p.memberID.String(), p.grantID)
	}
	var actor ManagementActor
	if p.kind != applicationPrincipal {
		return actor, ErrForbidden
	}
	err := db.QueryRow(ctx, "SELECT i.organization_id,c.display_name,i.organization_id=system_organization_id()"+activeApplicationIdentity+`
 AND i.assigned AND i.id=$1 AND i.client_id=$3 AND EXISTS(SELECT 1 FROM management_application_tokens t WHERE t.id=$2 AND t.identity_id=i.id
 AND t.identity_revision=i.revision AND t.expires_at>clock_timestamp())`, p.applicationID, p.tokenID, p.clientID).Scan(ScanKey[Organization](&actor.OrganizationID), &actor.DisplayName, &actor.Platform)
	if errors.Is(err, pgx.ErrNoRows) {
		return actor, ErrManagementSession
	}
	return actor, err
}

func (store *Store) VerifyApplicationToken(ctx context.Context, subject, tokenID, clientID string) (Principal, string, error) {
	p := applicationTokenPrincipal(subject, tokenID, clientID)
	if p.kind != applicationPrincipal {
		return Principal{}, "", ErrManagementSession
	}
	org, admin, err := applicationTokenAuthority(ctx, store.pool, p)
	if err != nil {
		return Principal{}, "", err
	}
	if !admin {
		p.kind = directoryApplicationPrincipal
	}
	return p, org, nil
}

func applicationTokenAuthority(ctx context.Context, db queryer, p Principal) (org string, admin bool, err error) {
	err = db.QueryRow(ctx, "SELECT i.organization_id,i.assigned"+activeApplicationIdentity+`
 AND i.id=$1 AND i.client_id=$2 AND EXISTS(SELECT 1 FROM management_application_tokens t WHERE t.id=$3 AND t.identity_id=i.id AND t.identity_revision=i.revision AND t.expires_at>clock_timestamp())`, p.applicationID, p.clientID, p.tokenID).Scan(ScanKey[Organization](&org), &admin)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrManagementSession
	}
	return
}
