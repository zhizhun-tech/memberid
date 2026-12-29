package identity

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	SCIMNameLookup     = "memberid.names.lookup"
	SCIMMemberLookup   = "memberid.members.lookup"
	SCIMMemberRead     = "memberid.members.read"
	SCIMGroupRead      = "memberid.groups.read"
	SCIMEnrollmentRead = "memberid.enrollments.read"
)

var ErrInvalidSCIMToken = errors.New("invalid SCIM access token")

func SCIMScopes() []string {
	return []string{SCIMMemberLookup, SCIMMemberRead, SCIMGroupRead, SCIMEnrollmentRead, SCIMNameLookup}
}

// SCIMAccess belongs to a single read snapshot. IssuedScopes binds the signed
// request to its record. Only Scopes conveys current authority.
type SCIMAccess struct {
	ClientID, OrganizationID, OwnerOrganizationID string
	IssuedScopes, Scopes                          []string
	ExpiresAt                                     time.Time
}

// Owner enrollment creates a stable subject even without an assignment.
// Only the explicitly requested names-only token uses this entry point.
func (store *Store) OwnerDirectoryIdentity(ctx context.Context, clientID, org string) (ApplicationIdentity, error) {
	return scanApplicationIdentity(store.pool.QueryRow(ctx, applicationIdentityColumns+availableApplicationIdentity+
		" AND "+directoryUse+" AND c.owner_organization_id=o.id AND i.client_id=$1 AND o.id=$2",
		ParseKey[OIDCApplication](clientID), ParseKey[Organization](org)))
}

func (a SCIMAccess) Allows(scope string) bool {
	return slices.Contains(a.Scopes, scope) || scope == SCIMMemberLookup && slices.Contains(a.Scopes, SCIMMemberRead)
}

// IssueSCIMToken captures only requested capabilities. Read includes continuous
// lookup, but a lookup-only request never captures the enumeration generation.
func (store *Store) IssueSCIMToken(ctx context.Context, app ApplicationIdentity, proof ClientProof, tokenID string, expiry time.Time, scopes []string) error {
	if len(scopes) == 0 {
		return ErrInvalid
	}
	for _, scope := range scopes {
		if !slices.Contains(SCIMScopes(), scope) {
			return ErrInvalid
		}
	}
	request := SCIMAccess{Scopes: scopes}
	return pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		client := ParseKey[OIDCApplication](app.ClientID)
		// Read again after the lock so a concurrent withdrawal or credential
		// change cannot leave us issuing against the pre-change snapshot.
		if _, err := tx.Exec(ctx, "SELECT client_id FROM oidc_clients WHERE client_id=$1 FOR SHARE", client); err != nil {
			return err
		}
		if err := proof.Check(ctx, tx, app.ClientID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO management_application_tokens
 (id,identity_id,identity_revision,expires_at,scim_scopes,service_key_id,
 member_lookup_grant,member_enumeration_grant,group_directory_read_grant,enrollment_read_grant)
 SELECT $1,i.id,i.revision,$2,$3,$11,
 CASE WHEN $4 THEN i.member_lookup_grant END,CASE WHEN $5 THEN i.member_enumeration_grant END,
 CASE WHEN $6 THEN i.group_directory_read_grant END,CASE WHEN $7 THEN i.enrollment_read_grant END`+applicationIdentityFrom+`
 WHERE `+availableApplication+` AND `+directoryUse+`
 AND i.id=$8 AND c.client_id=$9 AND o.id=$10
 AND (c.owner_organization_id=o.id OR $4 OR $6)
 AND (NOT $4 OR i.member_lookup_grant IS NOT NULL)
 AND (NOT $5 OR i.member_enumeration_grant IS NOT NULL)
 AND (NOT $6 OR i.group_directory_read_grant IS NOT NULL)
 AND (NOT $7 OR (c.owner_organization_id=o.id AND i.enrollment_read_grant IS NOT NULL))`,
			ParseRuntimeUUID(tokenID), expiry, scopes,
			request.Allows(SCIMMemberLookup), request.Allows(SCIMMemberRead), request.Allows(SCIMGroupRead), request.Allows(SCIMEnrollmentRead),
			ParseKey[ApplicationIdentity](app.ID), client, ParseKey[Organization](app.OrganizationID), OptionalKey[ServiceKey](proof.KeyID))
		if err == nil && tag.RowsAffected() != 1 {
			return ErrIneligible
		}
		return err
	})
}

// SCIMTokenAccess runs in the same snapshot as the subsequent resource read.
// Reject ambiguous token IDs even if the other token has a different subject.
func SCIMTokenAccess(ctx context.Context, db queryer, subject, tokenID, clientID string) (SCIMAccess, error) {
	const query = `SELECT i.organization_id,c.owner_organization_id,t.expires_at,t.scim_scopes,
 coalesce(i.member_lookup_grant=t.member_lookup_grant,false),
 coalesce(i.member_enumeration_grant=t.member_enumeration_grant,false),
 coalesce(i.group_directory_read_grant=t.group_directory_read_grant,false),
 c.owner_organization_id=o.id AND coalesce(i.enrollment_read_grant=t.enrollment_read_grant,false)` + applicationIdentityFrom + `
 JOIN management_application_tokens t ON t.identity_id=i.id AND t.identity_revision BETWEEN i.token_floor AND i.revision
 WHERE ` + availableApplication + ` AND ` + directoryUse + `
 AND i.id=$1 AND c.client_id=$2 AND t.id=$3 AND t.scim_scopes IS NOT NULL AND t.expires_at>clock_timestamp()
 AND NOT EXISTS (SELECT FROM oidc_access_tokens WHERE id=t.id)
 AND NOT EXISTS (SELECT FROM oidc_refresh_tokens WHERE id=t.id)`
	var lookup, read, groups, enrollments bool
	access := SCIMAccess{ClientID: clientID}
	err := db.QueryRow(ctx, query, ParseKey[ApplicationIdentity](subject), ParseKey[OIDCApplication](clientID), ParseRuntimeUUID(tokenID)).
		Scan(ScanKey[Organization](&access.OrganizationID), ScanKey[Organization](&access.OwnerOrganizationID),
			&access.ExpiresAt, &access.IssuedScopes, &lookup, &read, &groups, &enrollments)
	if errors.Is(err, pgx.ErrNoRows) {
		return SCIMAccess{}, ErrInvalidSCIMToken
	}
	if err != nil {
		return SCIMAccess{}, err
	}
	for _, scope := range access.IssuedScopes {
		switch scope {
		case SCIMNameLookup:
			// The caller's live enrollment is checked above. Optional grants
			// can end independently without withdrawing this scope.
		case SCIMMemberRead:
			if !lookup {
				continue
			}
			if !read {
				scope = SCIMMemberLookup
			}
		case SCIMMemberLookup:
			if !lookup {
				continue
			}
		case SCIMGroupRead:
			if !groups {
				continue
			}
		case SCIMEnrollmentRead:
			if !enrollments {
				continue
			}
		default:
			return SCIMAccess{}, ErrInvalidSCIMToken
		}
		if !slices.Contains(access.Scopes, scope) {
			access.Scopes = append(access.Scopes, scope)
		}
	}
	if len(access.Scopes) == 0 {
		return SCIMAccess{}, ErrInvalidSCIMToken
	}
	return access, nil
}
