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
	MemberDirectoryRead   bool   `json:"memberDirectoryRead"`
	GroupDirectoryRead    bool   `json:"groupDirectoryRead"`
	EnrollmentRead        bool   `json:"enrollmentRead"`
}

func scanApplicationIdentity(row pgx.Row) (ApplicationIdentity, error) {
	var value ApplicationIdentity
	err := row.Scan(ScanKey[ApplicationIdentity](&value.ID), ScanKey[OIDCApplication](&value.ClientID), ScanKey[Organization](&value.OrganizationID),
		&value.Assigned, &value.DirectoryProvisioning, &value.MemberDirectoryRead, &value.GroupDirectoryRead, &value.EnrollmentRead)
	return value, storageError(err)
}

const applicationIdentityFields = "SELECT i.id,i.client_id,i.organization_id,i.assigned,i.directory_provisioning,i.member_directory_read,"
const applicationIdentityColumns = applicationIdentityFields + "i.group_directory_read_grant IS NOT NULL,i.enrollment_read_grant IS NOT NULL"

func (service *ManagementService) ApplicationIdentity(ctx context.Context, principal Principal, org, clientID string) (ApplicationIdentity, error) {
	var value ApplicationIdentity
	if !ValidID(org, OrganizationKind) || !validOIDCClientID(clientID) {
		return value, ErrInvalid
	}
	if err := service.store.authorizeManagementRead(ctx, principal, roleAssignmentsResource.require(actionList, org)); err != nil {
		return value, err
	}
	return scanApplicationIdentity(service.store.pool.QueryRow(ctx, applicationIdentityColumns+" FROM management_application_identities i WHERE organization_id=$1 AND client_id=$2", keyOf[Organization](org), keyOf[OIDCApplication](clientID)))
}

type applicationGrant string

const (
	administratorGrant   applicationGrant = "administrator"
	provisioningGrant    applicationGrant = "directoryProvisioning"
	memberDirectoryGrant applicationGrant = "memberDirectoryRead"
	groupDirectoryGrant  applicationGrant = "groupDirectoryRead"
	enrollmentReadGrant  applicationGrant = "enrollmentRead"
)

// An application identity can hold the built-in role for its own organization.
// Only an authenticated Member administrator can make this explicit assignment.
func (service *ManagementService) SetApplicationAdministrator(ctx context.Context, principal Principal, org, clientID string, assigned bool) (ApplicationIdentity, error) {
	return service.setApplicationGrant(ctx, principal, org, clientID, assigned, administratorGrant)
}

// SetDirectoryProvisioning is the legacy switch for a snapshot of existing DingTalk connections.
func (service *ManagementService) SetDirectoryProvisioning(ctx context.Context, principal Principal, org, clientID string, enabled bool) (ApplicationIdentity, error) {
	return service.setApplicationGrant(ctx, principal, org, clientID, enabled, provisioningGrant)
}

func (service *ManagementService) SetMemberDirectoryRead(ctx context.Context, principal Principal, org, clientID string, enabled bool) (ApplicationIdentity, error) {
	return service.setApplicationGrant(ctx, principal, org, clientID, enabled, memberDirectoryGrant)
}

func (service *ManagementService) SetGroupDirectoryRead(ctx context.Context, principal Principal, org, clientID string, enabled bool) (ApplicationIdentity, error) {
	return service.setApplicationGrant(ctx, principal, org, clientID, enabled, groupDirectoryGrant)
}

func (service *ManagementService) SetEnrollmentRead(ctx context.Context, principal Principal, org, clientID string, enabled bool) (ApplicationIdentity, error) {
	return service.setApplicationGrant(ctx, principal, org, clientID, enabled, enrollmentReadGrant)
}

func (service *ManagementService) setApplicationGrant(ctx context.Context, principal Principal, org, clientID string, assigned bool, grant applicationGrant) (ApplicationIdentity, error) {
	var result ApplicationIdentity
	if (principal.kind != memberPrincipal && (grant != provisioningGrant || !principal.management())) || (grant != administratorGrant && org == service.store.systemOrganizationID) {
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
		var err error
		result, err = scanApplicationIdentity(tx.QueryRow(ctx, applicationIdentityColumns+" FROM management_application_identities i WHERE organization_id=$1 AND client_id=$2 FOR UPDATE", keyOf[Organization](org), keyOf[OIDCApplication](clientID)))
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		id := ParseKey[ApplicationIdentity](result.ID)
		if assigned {
			if err := authorizeAll(ctx, tx, principal, roleAssignmentsResource.require(actionCreate, org)); err != nil {
				return err
			}
			var available bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM oidc_clients c JOIN organizations o ON o.id=$1 WHERE c.client_id=$2 AND o.status='enabled'
 AND c.enabled AND c.registration @> '{"clientCredentials":true}' AND (c.owner_organization_id=o.id OR c.published)
 AND (NOT $3 OR (c.owner_organization_id=o.id AND NOT c.system AND c.registration->>'subjectKind'='member'))
 AND (NOT $4 OR EXISTS (SELECT FROM oidc_organization_application_policies u WHERE u.organization_id=o.id AND u.client_id=c.client_id)))`,
				keyOf[Organization](org), keyOf[OIDCApplication](clientID), grant == enrollmentReadGrant, grant == groupDirectoryGrant).Scan(&available); err != nil {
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
		result.ID, result.ClientID, result.OrganizationID = id.String(), clientID, org
		field := string(grant)
		var current *bool
		switch grant {
		case administratorGrant:
			field, current = "assigned", &result.Assigned
		case provisioningGrant:
			current = &result.DirectoryProvisioning
		case memberDirectoryGrant:
			current = &result.MemberDirectoryRead
		case groupDirectoryGrant:
			current = &result.GroupDirectoryRead
		case enrollmentReadGrant:
			current = &result.EnrollmentRead
		default:
			return ErrInvalid
		}
		previous := *current
		if previous == assigned {
			return nil
		}
		*current = assigned
		if grant == enrollmentReadGrant || grant == groupDirectoryGrant {
			// Each read grant has its own generation. Toggling one neither
			// upgrades existing tokens nor interrupts unrelated authority.
			column := "enrollment_read_grant"
			if grant == groupDirectoryGrant {
				column = "group_directory_read_grant"
			}
			_, err = tx.Exec(ctx, `INSERT INTO management_application_identities(id,organization_id,client_id,assigned,revision,`+column+`)
 VALUES($1,$2,$3,false,1,CASE WHEN $4 THEN gen_random_uuid() END)
 ON CONFLICT (organization_id,client_id) DO UPDATE SET `+column+"=excluded."+column,
				id, keyOf[Organization](org), keyOf[OIDCApplication](clientID), assigned)
		} else {
			_, err = tx.Exec(ctx, `INSERT INTO management_application_identities(id,organization_id,client_id,assigned,revision,directory_provisioning,member_directory_read)
 VALUES($1,$2,$3,$4,1,$5,$6)
 ON CONFLICT (organization_id,client_id) DO UPDATE SET assigned=excluded.assigned,directory_provisioning=excluded.directory_provisioning,
 member_directory_read=excluded.member_directory_read,revision=management_application_identities.revision+1`, id, keyOf[Organization](org), keyOf[OIDCApplication](clientID), result.Assigned, result.DirectoryProvisioning, result.MemberDirectoryRead)
		}
		if err != nil {
			return err
		}
		if grant == provisioningGrant {
			if assigned {
				_, err = tx.Exec(ctx, `INSERT INTO application_directory_grants
 SELECT organization_id,$1,provider_id,'dingtalk','provision' FROM dingtalk_applications WHERE organization_id=$2
 ON CONFLICT(identity_id,provider_id) DO UPDATE SET access='provision'`, id, keyOf[Organization](org))
			} else {
				_, err = tx.Exec(ctx, "DELETE FROM application_directory_grants WHERE identity_id=$1 AND provider_type='dingtalk'", id)
			}
			if err != nil {
				return err
			}
		}
		return managementEvent(ctx, tx, principal, org, "", "applicationIdentity."+string(grant), result, map[string]any{field: previous})
	})
	return result, err
}

// A stored grant survives changes in organization and client availability.
const otherApplicationGrants = "(i.assigned OR i.directory_provisioning OR i.member_directory_read OR EXISTS(SELECT FROM application_directory_grants g WHERE g.identity_id=i.id))"
const applicationIdentityHasGrant = "(" + otherApplicationGrants + " OR i.enrollment_read_grant IS NOT NULL OR i.group_directory_read_grant IS NOT NULL)"

const applicationIdentityFrom = ` FROM management_application_identities i JOIN organizations o ON o.id=i.organization_id
 JOIN oidc_clients c ON c.client_id=i.client_id AND (c.owner_organization_id=o.id OR c.published)`
const availableApplication = `o.status='enabled' AND c.enabled AND c.registration @> '{"clientCredentials":true}'`
const availableApplicationIdentity = applicationIdentityFrom + " WHERE " + availableApplication

const activeApplicationIdentity = availableApplicationIdentity + " AND " + applicationIdentityHasGrant

func (store *Store) AssignedApplicationIdentity(ctx context.Context, clientID, org string) (ApplicationIdentity, error) {
	return scanApplicationIdentity(store.pool.QueryRow(ctx, applicationIdentityColumns+activeApplicationIdentity+" AND i.client_id=$1 AND o.id=$2", ParseKey[OIDCApplication](clientID), ParseKey[Organization](org)))
}

// IssueApplicationToken checks the current credential and records the
// identity revision and independent read grants in the same snapshot.
func (store *Store) IssueApplicationToken(ctx context.Context, id, clientID, verifier, tokenID string, expiry time.Time) error {
	tag, err := store.pool.Exec(ctx, `INSERT INTO management_application_tokens(id,identity_id,identity_revision,expires_at,enrollment_read_grant,group_directory_read_grant)
 SELECT $1,i.id,i.revision,$2,i.enrollment_read_grant,i.group_directory_read_grant`+activeApplicationIdentity+` AND i.id=$3 AND c.client_id=$4 AND c.registration->>'secret_sha256'=$5`, tokenID, expiry, ParseKey[ApplicationIdentity](id), ParseKey[OIDCApplication](clientID), verifier)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrIneligible
	}
	return err
}

func (p Principal) currentManagementActor(ctx context.Context, db queryer) (ManagementActor, error) {
	if p.kind == memberPrincipal {
		actor, _, err := memberAuthority(ctx, db, p, false)
		return actor, err
	}
	var actor ManagementActor
	if p.kind != applicationPrincipal {
		return actor, ErrForbidden
	}
	err := db.QueryRow(ctx, "SELECT i.organization_id,c.display_name,i.organization_id=system_organization_id()"+availableApplicationIdentity+`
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
	authority, err := applicationTokenAuthority(ctx, store.pool, p)
	if err != nil {
		return Principal{}, "", err
	}
	if !authority.Assigned {
		p.kind = directoryApplicationPrincipal
	}
	return p, authority.OrganizationID, nil
}

func applicationTokenAuthority(ctx context.Context, db queryer, p Principal) (ApplicationIdentity, error) {
	const groups = `coalesce(i.group_directory_read_grant=t.group_directory_read_grant,false)`
	const enrollment = `coalesce(i.enrollment_read_grant=t.enrollment_read_grant AND i.organization_id=c.owner_organization_id
 AND NOT c.system AND c.registration->>'subjectKind'='member',false)`
	const query = applicationIdentityFields + groups + "," + enrollment + applicationIdentityFrom + `
 JOIN management_application_tokens t ON t.identity_id=i.id AND t.identity_revision=i.revision
 WHERE ` + availableApplication + ` AND i.id=$1 AND i.client_id=$2 AND t.id=$3 AND t.expires_at>clock_timestamp()
 AND (` + otherApplicationGrants + " OR " + groups + " OR " + enrollment + ")"
	authority, err := scanApplicationIdentity(db.QueryRow(ctx, query, p.applicationID, p.clientID, p.tokenID))
	if errors.Is(err, ErrNotFound) {
		return ApplicationIdentity{}, ErrManagementSession
	}
	return authority, err
}
