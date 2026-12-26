package identity

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/authorization"
)

// AccountFreshness is the maximum age of the source authentication for account changes.
const AccountFreshness = 5 * time.Minute

func accountPermissions(organizationID, memberID string) []authorization.Permission {
	return []authorization.Permission{
		permission(memberConsentResource.pattern(organizationID, memberID), actionList, actionUpdate, actionDelete),
		permission(memberSignInsResource.pattern(organizationID, memberID), actionDelete),
		permission(memberResource.pattern(organizationID, memberID), actionGet),
		permission(memberLoginNameResource.pattern(organizationID, memberID), actionCreate),
		permission(memberPasswordResource.pattern(organizationID, memberID), actionUpdate),
		permission(bindingsResource.pattern(organizationID, memberID), actionCreate),
	}
}

// Account authority comes from the selected Member's current source binding and
// SSO session, independently of administrator assignments. Fresh authentication,
// target verification and single-use workflow checks remain at the account commit.
func accountOrganization(ctx context.Context, db queryer, principal Principal) (string, error) {
	var organizationID string
	err := db.QueryRow(ctx, "SELECT m.organization_id"+eligibleBindings+`
 AND m.id=$1 AND f.id=$2 AND b.id=$3
 AND EXISTS(SELECT 1 FROM authentication_sessions s WHERE s.id=$4 AND s.sign_in_order>=m.sign_in_floor AND NOT m.id=ANY(s.browser_signed_out_members)
 AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()
 AND s.absolute_expires_at>clock_timestamp()
 AND s.authentication_factor_id=f.id)`, principal.memberID, principal.factorID, principal.bindingID, ParseRuntimeUUID(principal.sessionID)).Scan(ScanKey[Organization](&organizationID))
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrForbidden
	}
	return organizationID, err
}

// AuthorizeAccountView covers the fixed account-page representation of the
// selected Member. It does not authorize the console's composite Member detail.
func (store *Store) AuthorizeAccountView(ctx context.Context, principal Principal, organizationID string) error {
	if principal.kind != accountPrincipal {
		return ErrForbidden
	}
	return authorizeAll(ctx, store.pool, principal, memberResource.require(actionGet, organizationID, principal.memberID.String()))
}

type AccountSessionMember struct {
	MemberID, MemberName, OrganizationID, OrganizationName string
}

// OtherAccountSessionMembers names identities already used in the caller's
// own live browser session. Remote session IDs cannot select this directory.
func (store *Store) OtherAccountSessionMembers(ctx context.Context, principal Principal, organizationID string) ([]AccountSessionMember, error) {
	if err := store.AuthorizeAccountView(ctx, principal, organizationID); err != nil {
		return nil, err
	}
	rows, err := store.pool.Query(ctx, "SELECT m.id,m.display_name,o.id,o.display_name"+eligibleBindings+`
		AND f.id=$1 AND m.id<>$2 AND EXISTS (
			SELECT 1 FROM authentication_sessions s JOIN oidc_grants g ON g.session_id=s.id
			WHERE s.id=$3 AND s.account_member_id=$2 AND s.revoked_at IS NULL
			AND least(s.expires_at,s.absolute_expires_at)>clock_timestamp()
			AND s.sign_in_order>=m.sign_in_floor AND NOT m.id=ANY(s.browser_signed_out_members) AND g.member_id=m.id AND g.organization_id=o.id
			AND g.binding_id=b.id)
		ORDER BY o.display_name,m.display_name,m.id`, principal.factorID, principal.memberID, ParseRuntimeUUID(principal.sessionID))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (AccountSessionMember, error) {
		var v AccountSessionMember
		err := row.Scan(ScanKey[Member](&v.MemberID), &v.MemberName, ScanKey[Organization](&v.OrganizationID), &v.OrganizationName)
		return v, err
	})
}

type AccountLoginNameState struct {
	Username                 string
	AllowSelfServiceUsername bool
}

// AccountLoginName reads the selected Member's username and organization policy together.
func (store *Store) AccountLoginName(ctx context.Context, principal Principal, organizationID string) (AccountLoginNameState, error) {
	if err := store.AuthorizeAccountView(ctx, principal, organizationID); err != nil {
		return AccountLoginNameState{}, err
	}
	var state AccountLoginNameState
	err := store.pool.QueryRow(ctx, "SELECT COALESCE((SELECT f.subject"+memberLoginBinding+"),''),allow_self_service_username FROM organizations WHERE id=$1", ParseKey[Organization](organizationID), principal.memberID).Scan(&state.Username, &state.AllowSelfServiceUsername)
	return state, err
}

// SetFirstAccountLoginName checks live source evidence under the same lock as administrative assignments.
func (store *Store) SetFirstAccountLoginName(ctx context.Context, principal Principal, organizationID, username string) error {
	if principal.kind != accountPrincipal {
		return ErrForbidden
	}
	return pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		var authenticatedAt time.Time
		err := tx.QueryRow(ctx, `SELECT (verification->>'authenticatedAt')::timestamptz FROM authentication_sessions
   WHERE id=$1 FOR SHARE`, ParseRuntimeUUID(principal.sessionID)).Scan(&authenticatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrForbidden
		}
		if err != nil {
			return err
		}
		if now := time.Now(); authenticatedAt.After(now) || !authenticatedAt.Add(AccountFreshness).After(now) {
			return ErrIneligible
		}
		if err := authorizeAll(ctx, tx, principal, memberLoginNameResource.require(actionCreate, organizationID, principal.memberID.String())); err != nil {
			return err
		}
		var allowed bool
		if err := tx.QueryRow(ctx, "SELECT allow_self_service_username FROM organizations WHERE id=$1 FOR SHARE", keyOf[Organization](organizationID)).Scan(&allowed); err != nil {
			return err
		}
		if !allowed {
			return ErrForbidden
		}
		username = CanonicalLoginName(username)
		if !passwordUsername.MatchString(username) {
			return ErrInvalid
		}
		if principal.memberID.String() == store.rootMemberID || organizationID == store.systemOrganizationID && username == RootUsername {
			return ErrForbidden
		}
		return assignMemberLoginName(ctx, tx, principal, organizationID, principal.memberID.String(), username)
	})
}
