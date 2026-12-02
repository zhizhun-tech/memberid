package identity

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

type ApplicationIdentity struct {
	ID             string `json:"id"`
	ClientID       string `json:"clientId"`
	OrganizationID string `json:"organizationId"`
	Assigned       bool   `json:"assigned"`
}

func (service *ManagementService) ApplicationIdentity(ctx context.Context, principal Principal, org, clientID string) (ApplicationIdentity, error) {
	var value ApplicationIdentity
	if !ValidID(org, OrganizationKind) || !validOIDCClientID(clientID) {
		return value, ErrInvalid
	}
	if err := service.store.authorizeManagementRead(ctx, principal, roleAssignmentsResource.require(actionList, org)); err != nil {
		return value, err
	}
	err := service.store.pool.QueryRow(ctx, "SELECT id,client_id,organization_id,assigned FROM management_application_identities WHERE organization_id=$1 AND client_id=$2", org, clientID).Scan(&value.ID, &value.ClientID, &value.OrganizationID, &value.Assigned)
	return value, storageError(err)
}

// Each application identity holds the built-in role for its own organization.
// Only an authenticated Member administrator can make this explicit assignment.
func (service *ManagementService) SetApplicationAdministrator(ctx context.Context, principal Principal, org, clientID string, assigned bool) (ApplicationIdentity, error) {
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
		var id string
		var previous bool
		err := tx.QueryRow(ctx, "SELECT id,assigned FROM management_application_identities WHERE organization_id=$1 AND client_id=$2 FOR UPDATE", org, clientID).Scan(&id, &previous)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if assigned {
			if err := authorizeAll(ctx, tx, principal, roleAssignmentsResource.require(actionCreate, org)); err != nil {
				return err
			}
			var available bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM oidc_clients c JOIN organizations o ON o.id=$1 WHERE c.client_id=$2 AND o.status='enabled'
 AND c.enabled AND c.registration @> '{"clientCredentials":true}' AND (c.owner_organization_id=o.id OR c.published))`, org, clientID).Scan(&available); err != nil {
				return err
			}
			if !available {
				return ErrIneligible
			}
		} else {
			if id == "" {
				return ErrNotFound
			}
			if err := authorizeAll(ctx, tx, principal, roleAssignmentResource.require(actionDelete, org, id)); err != nil {
				return err
			}
		}
		if id == "" {
			id, err = NewID(ApplicationIdentityKind)
			if err != nil {
				return err
			}
		}
		result = ApplicationIdentity{id, clientID, org, assigned}
		if previous == assigned {
			return nil
		}
		if _, err := tx.Exec(ctx, `INSERT INTO management_application_identities(id,organization_id,client_id,assigned,revision) VALUES($1,$2,$3,$4,1)
 ON CONFLICT (organization_id,client_id) DO UPDATE SET assigned=excluded.assigned,revision=management_application_identities.revision+1`, id, org, clientID, assigned); err != nil {
			return err
		}
		return managementEvent(ctx, tx, principal, org, "", "applicationIdentity.administrator", result, map[string]any{"assigned": previous})
	})
	return result, err
}

const activeApplicationIdentity = ` FROM management_application_identities i JOIN organizations o ON o.id=i.organization_id
 JOIN oidc_clients c ON c.client_id=i.client_id AND (c.owner_organization_id=o.id OR c.published)
 WHERE i.assigned AND o.status='enabled' AND c.enabled AND c.registration @> '{"clientCredentials":true}'`

func (store *Store) AssignedApplicationIdentity(ctx context.Context, clientID, org string) (ApplicationIdentity, error) {
	var value ApplicationIdentity
	err := store.pool.QueryRow(ctx, "SELECT i.id,i.client_id,i.organization_id,i.assigned"+activeApplicationIdentity+" AND i.client_id=$1 AND o.id=$2", clientID, org).Scan(&value.ID, &value.ClientID, &value.OrganizationID, &value.Assigned)
	return value, storageError(err)
}

// IssueApplicationToken binds the token to the current assignment and client
// revisions. A rotation or a revoke/regrant cannot revive an earlier token.
func (store *Store) IssueApplicationToken(ctx context.Context, id, clientID, verifier, tokenID string, expiry time.Time) error {
	tag, err := store.pool.Exec(ctx, `INSERT INTO management_application_tokens(id,identity_id,identity_revision,client_revision,expires_at)
 SELECT $1,i.id,i.revision,c.revision,$2`+activeApplicationIdentity+` AND i.id=$3 AND c.client_id=$4 AND c.registration->>'secret_sha256'=$5`, tokenID, expiry, id, clientID, verifier)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrIneligible
	}
	return err
}

func (p Principal) currentManagementActor(ctx context.Context, db queryer) (ManagementActor, error) {
	if p.kind == memberPrincipal {
		return managementActor(ctx, db, p.memberID, p.grantID)
	}
	var actor ManagementActor
	if p.kind != applicationPrincipal {
		return actor, ErrForbidden
	}
	err := db.QueryRow(ctx, "SELECT i.organization_id,c.display_name,i.organization_id=system_organization_id()"+activeApplicationIdentity+`
 AND i.id=$1 AND i.client_id=$3 AND EXISTS(SELECT 1 FROM management_application_tokens t WHERE t.id=$2 AND t.identity_id=i.id
 AND t.identity_revision=i.revision AND t.client_revision=c.revision AND t.expires_at>clock_timestamp())`, p.applicationID, p.tokenID, p.clientID).Scan(&actor.OrganizationID, &actor.DisplayName, &actor.Platform)
	if errors.Is(err, pgx.ErrNoRows) {
		return actor, ErrManagementSession
	}
	return actor, err
}

func (store *Store) VerifyApplicationToken(ctx context.Context, subject, tokenID, clientID string) (Principal, error) {
	p := applicationTokenPrincipal(subject, tokenID, clientID)
	if _, err := p.currentManagementActor(ctx, store.pool); err != nil {
		return Principal{}, err
	}
	return p, nil
}
