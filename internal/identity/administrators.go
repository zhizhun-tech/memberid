package identity

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

var (
	ErrForbidden                         = errors.New("management access denied")
	ErrManagementVerificationUnavailable = errors.New("management token verification unavailable")
	// ErrManagementSession distinguishes a lost management grant from a valid
	// administrator lacking permission. It remains an ErrForbidden for callers
	// that only need to know whether management access was denied.
	ErrManagementSession = fmt.Errorf("%w: administrator session is no longer eligible", ErrForbidden)
)

// ManagementActor is the API representation of a currently eligible administrator.
// Its display and role fields are not authority; mutations accept Principal instead.
type ManagementActor struct {
	MemberID       string `json:"memberId"`
	OrganizationID string `json:"organizationId"`
	DisplayName    string `json:"displayName"`
	GrantID        string `json:"-"`
	Platform       bool   `json:"platform"`
}

func managementActor(ctx context.Context, db queryer, memberID, grantID string) (ManagementActor, error) {
	actor, _, err := memberAuthority(ctx, db, ManagementPrincipal(memberID, grantID), false)
	return actor, err
}

const boundMemberGrant = ` FROM oidc_grants g JOIN authentication_sessions s ON s.id=g.session_id
 WHERE g.revoked_at IS NULL AND s.revoked_at IS NULL
 AND g.expires_at>clock_timestamp() AND g.absolute_expires_at>clock_timestamp()
 AND (s.expires_at>clock_timestamp() OR g.data->'scopes' ? 'offline_access') AND s.absolute_expires_at>clock_timestamp()
 AND g.member_id=m.id AND g.organization_id=m.organization_id AND g.authentication_factor_id=f.id
 AND s.authentication_factor_id=f.id AND g.binding_id=b.id`

const activeMemberGrant = boundMemberGrant + ` AND s.sign_in_order>=m.sign_in_floor`

func (format idFormat) memberGrant() string {
	// Only synthetic source fixtures predate the schema 54 sign-in floor.
	if format == source52 {
		return boundMemberGrant
	}
	return activeMemberGrant
}

// Evaluate the role, original grant and any required freshness in one snapshot.
func memberAuthority(ctx context.Context, db queryer, p Principal, sensitive bool) (ManagementActor, bool, error) {
	actor, err := readMemberAuthority(ctx, db, p, sensitive)
	return actor.ManagementActor, actor.RecentlyAuthenticated, err
}

func readMemberAuthority(ctx context.Context, db queryer, p Principal, sensitive bool) (AdministratorContext, error) {
	var actor AdministratorContext
	var deadlines []*time.Time
	freshness := "true"
	args := []any{p.memberID, ParseRuntimeUUID(p.grantID)}
	if sensitive {
		freshness = recentBearerAuthentication
		args = append(args, ManagementFreshness)
	}
	err := db.QueryRow(ctx, `SELECT m.id,m.organization_id,o.`+currentFormat.organizationNameColumn()+`,m.display_name,m.organization_id=system_organization_id(),`+freshness+`,
 (SELECT ARRAY[least(g.expires_at,g.absolute_expires_at,s.absolute_expires_at,
    CASE WHEN NOT (g.data->'scopes' ? 'offline_access') THEN s.expires_at END),
    nullif(least(g.absolute_expires_at,s.absolute_expires_at),'infinity')]`+currentFormat.memberGrant()+` AND g.id=$2)
 `+currentFormat.eligibleBindings()+`
 AND m.id=$1 AND EXISTS(SELECT 1 FROM administrators a WHERE a.member_id=m.id)
 AND b.id=(SELECT binding_id FROM oidc_grants WHERE id=$2)`, args...).
		Scan(ScanKey[Member](&actor.MemberID), ScanKey[Organization](&actor.OrganizationID), &actor.OrganizationName, &actor.DisplayName, &actor.Platform, &actor.RecentlyAuthenticated, &deadlines)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (len(deadlines) != 2 || deadlines[0] == nil) {
		return AdministratorContext{}, ErrManagementSession
	}
	if err != nil {
		return AdministratorContext{}, err
	}
	actor.GrantID = p.grantID
	actor.SourceGrantID = p.grantID
	actor.GrantExpiresAt, actor.GrantAbsoluteExpiresAt = deadlines[0].UTC(), deadlines[1]
	return actor, nil
}

// Serialize roster changes, including departure cleanup, before locking the
// organization. No administrator availability check can veto a departure.
func managementLock(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(782348913)")
	return err
}

func availableAdministratorBindings() string {
	return currentFormat.eligibleBindings() + ` AND m.organization_id=$1
 AND EXISTS(SELECT 1 FROM administrators a WHERE a.member_id=m.id)`
}

func (store *Store) SetAdministrator(ctx context.Context, principal Principal, organizationID, memberID string, enabled bool) error {
	if principal.kind != operatorPrincipal {
		return ErrForbidden
	}
	return store.setAdministrator(ctx, principal, organizationID, memberID, enabled)
}

func (store *Store) setAdministrator(ctx context.Context, principal Principal, organizationID, memberID string, enabled bool) error {
	if !ValidID(organizationID, OrganizationKind) || !ValidID(memberID, MemberKind) {
		return ErrInvalid
	}
	return pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		requirement := roleAssignmentsResource.require(actionCreate, organizationID)
		if !enabled {
			requirement = memberRoleAssignmentResource.require(actionDelete, organizationID, memberID)
		}
		if err := authorizeAll(ctx, tx, principal, requirement); err != nil {
			return err
		}
		if _, err := readMember(tx.QueryRow(ctx, "SELECT "+memberColumns+" FROM members WHERE id=$1 AND organization_id=$2", keyOf[Member](memberID), keyOf[Organization](organizationID))); err != nil {
			return err
		}
		if !enabled && principal.kind == memberPrincipal && principal.memberID == keyOf[Member](memberID) {
			return ErrSelfRevocation
		}
		var err error
		var previouslyEnabled bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM administrators WHERE member_id=$1 AND organization_id=$2)", keyOf[Member](memberID), keyOf[Organization](organizationID)).Scan(&previouslyEnabled); err != nil {
			return err
		}
		if !enabled {
			if !previouslyEnabled {
				return nil
			}
			if err := principal.reviewMemberLoss(ctx, tx, organizationID, accessLoss{Action: "administrator.revoke", Member: memberID}); err != nil {
				return err
			}
		}
		if enabled {
			var eligible bool
			if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1"+currentFormat.eligibleBindings()+" AND m.id=$1 AND m.organization_id=$2)", ParseKey[Member](memberID), ParseKey[Organization](organizationID)).Scan(&eligible); err != nil {
				return err
			}
			if !eligible {
				return ErrIneligible
			}
			_, err = tx.Exec(ctx, "INSERT INTO administrators(organization_id,member_id) VALUES($1,$2) ON CONFLICT DO NOTHING", keyOf[Organization](organizationID), keyOf[Member](memberID))
		} else {
			_, err = tx.Exec(ctx, "DELETE FROM administrators WHERE member_id=$1 AND organization_id=$2", keyOf[Member](memberID), keyOf[Organization](organizationID))
		}
		if err != nil {
			return err
		}
		return managementEvent(ctx, tx, principal, organizationID, memberID, "administrator.update", map[string]bool{"enabled": enabled}, map[string]any{"enabled": previouslyEnabled})
	})
}

func (store *Store) AdministratorIDs(ctx context.Context, organizationID string) ([]string, error) {
	rows, err := store.pool.Query(ctx, "SELECT member_id FROM administrators WHERE organization_id=$1 ORDER BY member_id", keyOf[Organization](organizationID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(ScanKey[Member](&id)); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// Manage performs a bounded management mutation with authorization and audit in
// the same transaction. Only this fixed action set is available to browsers.
func (service *ManagementService) Manage(ctx context.Context, principal Principal, action, organizationID, memberID string, change ManagementChange) (any, error) {
	store := service.store
	if !principal.management() {
		return nil, ErrForbidden
	}
	var result any
	err := pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		requirements, err := managementWriteRequirements(action, organizationID, memberID, change)
		if err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, principal, requirements...); err != nil {
			return err
		}
		previous, err := managementPrevious(ctx, tx, organizationID, memberID, action)
		if err != nil {
			return err
		}
		switch action {
		case "organization.create":
			if change.DisplayName == nil {
				return ErrInvalid
			}
			created, createErr := insertOrganization(ctx, tx, *change.DisplayName)
			if createErr != nil {
				return createErr
			}
			organizationID, result = created.ID, created
		case "organization.update":
			result, err = service.store.updateOrganization(ctx, tx, &principal, organizationID, change.organizationChange())
		case "member.create":
			if change.DisplayName == nil {
				return ErrInvalid
			}
			created, createErr := insertMember(ctx, tx, ParseKey[Organization](organizationID), *change.DisplayName)
			if createErr != nil {
				return createErr
			}
			memberID, result = created.ID, created
		case "member.update":
			result, err = updateMember(ctx, tx, &principal, organizationID, memberID, MemberChange{DisplayName: change.DisplayName, ManualBlocked: change.ManualBlocked})
		default:
			return ErrInvalid
		}
		if err != nil {
			return storageError(err)
		}
		return managementEvent(ctx, tx, principal, organizationID, memberID, action, change, previous)
	})
	return result, err
}

type ManagementChange struct {
	AllowSelfServiceUsername *bool   `json:"allowSelfServiceUsername,omitempty"`
	Status                   *string `json:"status,omitempty"`
	DisplayName              *string `json:"displayName,omitempty"`
	ManualBlocked            *bool   `json:"manualBlocked,omitempty"`
}

func (change ManagementChange) organizationChange() OrganizationChange {
	return OrganizationChange{DisplayName: change.DisplayName, Status: change.Status, AllowSelfServiceUsername: change.AllowSelfServiceUsername}
}
