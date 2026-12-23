package identity

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

type ApplicationIdentity struct {
	memberLookup          bool   // Exact reads alone never imply search or eligibility.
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
		&value.Assigned, &value.DirectoryProvisioning, &value.memberLookup, &value.MemberDirectoryRead, &value.GroupDirectoryRead, &value.EnrollmentRead)
	return value, storageError(err)
}

const applicationIdentityColumns = `SELECT i.id,i.client_id,i.organization_id,i.assigned,i.directory_provisioning,
 i.member_lookup_grant IS NOT NULL,i.member_enumeration_grant IS NOT NULL,
 i.group_directory_read_grant IS NOT NULL,i.enrollment_read_grant IS NOT NULL`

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
		// Token insertion takes a key-share lock on the identity while it
		// holds the client lock. These edits never change an identity key.
		result, err = scanApplicationIdentity(tx.QueryRow(ctx, applicationIdentityColumns+" FROM management_application_identities i WHERE organization_id=$1 AND client_id=$2 FOR NO KEY UPDATE", keyOf[Organization](org), keyOf[OIDCApplication](clientID)))
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		id := ParseKey[ApplicationIdentity](result.ID)
		directory := grant == memberDirectoryGrant || grant == groupDirectoryGrant || grant == enrollmentReadGrant
		if assigned {
			if err := authorizeAll(ctx, tx, principal, roleAssignmentsResource.require(actionCreate, org)); err != nil {
				return err
			}
			if !directory {
				var available bool
				if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM oidc_clients c JOIN organizations o ON o.id=$1 WHERE c.client_id=$2
 AND `+availableApplication+` AND (c.owner_organization_id=o.id OR c.published))`, keyOf[Organization](org), keyOf[OIDCApplication](clientID)).Scan(&available); err != nil {
					return err
				}
				if !available {
					return ErrIneligible
				}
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
		if previous == assigned && !(grant == memberDirectoryGrant && result.memberLookup && !assigned) {
			return nil
		}
		before := result
		*current = assigned
		if directory {
			if grant == memberDirectoryGrant {
				result.memberLookup = assigned
			}
			err = writeDirectoryCapabilities(ctx, tx, before, result.capabilities())
		} else {
			_, err = tx.Exec(ctx, `INSERT INTO management_application_identities(id,organization_id,client_id,assigned,revision,directory_provisioning)
 VALUES($1,$2,$3,$4,1,$5)
 ON CONFLICT (organization_id,client_id) DO UPDATE SET assigned=excluded.assigned,directory_provisioning=excluded.directory_provisioning,
 revision=management_application_identities.revision+1`, id, keyOf[Organization](org), keyOf[OIDCApplication](clientID), result.Assigned, result.DirectoryProvisioning)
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
const otherApplicationGrants = "(i.assigned OR i.directory_provisioning OR EXISTS(SELECT FROM application_directory_grants g WHERE g.identity_id=i.id))"
const storedDirectoryGrants = "(i.member_lookup_grant IS NOT NULL OR i.enrollment_read_grant IS NOT NULL OR i.group_directory_read_grant IS NOT NULL)"
const applicationIdentityHasGrant = "(" + otherApplicationGrants + " OR " + storedDirectoryGrants + ")"

const applicationIdentityFrom = ` FROM management_application_identities i JOIN organizations o ON o.id=i.organization_id
 JOIN oidc_clients c ON c.client_id=i.client_id AND (c.owner_organization_id=o.id OR c.published)`
const serviceApplication = `o.status='enabled' AND c.registration @> '{"clientCredentials":true}'`
const availableApplication = serviceApplication + " AND c.enabled"
const availableApplicationIdentity = applicationIdentityFrom + " WHERE " + availableApplication

const activeApplicationIdentity = availableApplicationIdentity + " AND (" + otherApplicationGrants + " OR (" + directoryUse + " AND " + storedDirectoryGrants + "))"

func (store *Store) AssignedApplicationIdentity(ctx context.Context, clientID, org string) (ApplicationIdentity, error) {
	return scanApplicationIdentity(store.pool.QueryRow(ctx, applicationIdentityColumns+activeApplicationIdentity+" AND i.client_id=$1 AND o.id=$2", ParseKey[OIDCApplication](clientID), ParseKey[Organization](org)))
}

// IssueApplicationToken checks the current credential and records the
// identity revision and independent read grants in the same snapshot.
func (store *Store) IssueApplicationToken(ctx context.Context, id, clientID string, proof ClientProof, tokenID string, expiry time.Time) error {
	return pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		client := ParseKey[OIDCApplication](clientID)
		// Read the grants in a new statement after acquiring the lock. A waiting
		// issuer observes a withdrawal that committed while it waited.
		if _, err := tx.Exec(ctx, "SELECT client_id FROM oidc_clients WHERE client_id=$1 FOR SHARE", client); err != nil {
			return err
		}
		if err := proof.Check(ctx, tx, clientID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO management_application_tokens(id,identity_id,identity_revision,expires_at,service_key_id,
 member_lookup_grant,member_enumeration_grant,enrollment_read_grant,group_directory_read_grant)
 SELECT $1,i.id,i.revision,$2,$5,
 CASE WHEN d.allowed THEN i.member_lookup_grant END,CASE WHEN d.allowed THEN i.member_enumeration_grant END,
 CASE WHEN d.allowed AND c.owner_organization_id=o.id THEN i.enrollment_read_grant END,
 CASE WHEN d.allowed THEN i.group_directory_read_grant END`+applicationIdentityFrom+`
 CROSS JOIN LATERAL (SELECT `+directoryUse+` AS allowed) d
 WHERE `+availableApplication+` AND i.id=$3 AND c.client_id=$4
 AND (`+otherApplicationGrants+` OR (d.allowed AND `+storedDirectoryGrants+`))`,
			tokenID, expiry, ParseKey[ApplicationIdentity](id), client, OptionalKey[ServiceKey](proof.KeyID))
		if err == nil && tag.RowsAffected() != 1 {
			return ErrIneligible
		}
		return err
	})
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
	managementOnly := " AND t.scim_scopes IS NULL"
	if currentFormat == source52 {
		// The offline schema 52 checkpoint has only management tokens.
		managementOnly = ""
	}
	err := db.QueryRow(ctx, "SELECT i.organization_id,c.display_name,i.organization_id=system_organization_id()"+availableApplicationIdentity+`
 AND i.assigned AND i.id=$1 AND i.client_id=$3 AND EXISTS(SELECT 1 FROM management_application_tokens t WHERE t.id=$2 AND t.identity_id=i.id`+managementOnly+`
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
	// Administrator and provisioning assignments still require an exact
	// identity revision. Directory rights depend on their own generations.
	const query = `SELECT i.id,i.client_id,i.organization_id,
 i.assigned AND a.same_revision,i.directory_provisioning AND a.same_revision,
 a.lookup,a.enumerate,a.groups,a.enrollments` + applicationIdentityFrom + `
 JOIN management_application_tokens t ON t.identity_id=i.id AND t.scim_scopes IS NULL AND t.identity_revision BETWEEN i.token_floor AND i.revision
 CROSS JOIN LATERAL (SELECT ` + directoryUse + ` AS allowed) d
 CROSS JOIN LATERAL (SELECT t.identity_revision=i.revision AS same_revision,
 d.allowed AND coalesce(i.member_lookup_grant=t.member_lookup_grant,false) AS lookup,
 d.allowed AND coalesce(i.member_enumeration_grant=t.member_enumeration_grant,false) AS enumerate,
 d.allowed AND coalesce(i.group_directory_read_grant=t.group_directory_read_grant,false) AS groups,
 d.allowed AND i.organization_id=c.owner_organization_id AND coalesce(i.enrollment_read_grant=t.enrollment_read_grant,false) AS enrollments) a
 WHERE ` + availableApplication + ` AND i.id=$1 AND i.client_id=$2 AND t.id=$3 AND t.expires_at>clock_timestamp()
 AND ((a.same_revision AND ` + otherApplicationGrants + `) OR a.lookup OR a.groups OR a.enrollments)`
	authority, err := scanApplicationIdentity(db.QueryRow(ctx, query, p.applicationID, p.clientID, p.tokenID))
	if errors.Is(err, ErrNotFound) {
		return ApplicationIdentity{}, ErrManagementSession
	}
	return authority, err
}
