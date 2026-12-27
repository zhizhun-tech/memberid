package identity

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Database coordinates protocol transactions in this service's dedicated database.
func (store *Store) Database() *pgxpool.Pool { return store.pool }

// LockMemberOrganization orders issuance with directory departure. Take it
// before locking sessions, grants or pending requests, then read eligibility
// in a fresh statement. Employment can depend on a different binding.
func LockMemberOrganization(ctx context.Context, tx pgx.Tx, organizationID string) error {
	var id OrganizationID
	return tx.QueryRow(ctx, "SELECT id FROM organizations WHERE id=$1 FOR SHARE", ParseKey[Organization](organizationID)).Scan(&id)
}

func (store *Store) EligibleMembers(ctx context.Context, factorID string) ([]Member, error) {
	return store.eligibleMembers(ctx, factorID, "")
}

// SessionMembers limits a shared sign-in to its still eligible Members.
func (store *Store) SessionMembers(ctx context.Context, factorID, sessionID string) ([]Member, error) {
	if !ParseRuntimeUUID(sessionID).Valid {
		return nil, ErrInvalid
	}
	return store.eligibleMembers(ctx, factorID, sessionID)
}

func (store *Store) eligibleMembers(ctx context.Context, factorID, sessionID string) ([]Member, error) {
	if !ValidID(factorID, FactorKind) {
		return nil, ErrInvalid
	}
	query := "SELECT m.id,m.organization_id,m.display_name,m.manual_block,m.external_departure,m.created_at,m.updated_at" + eligibleBindings + " AND f.id=$1"
	args := []any{ParseKey[Factor](factorID)}
	if sessionID != "" {
		query += ` AND EXISTS (SELECT 1 FROM authentication_sessions s
			WHERE s.id=$2 AND s.authentication_factor_id=f.id AND s.sign_in_order>=m.sign_in_floor
			AND NOT m.id=ANY(s.browser_signed_out_members))`
		args = append(args, ParseRuntimeUUID(sessionID))
	}
	rows, err := store.pool.Query(ctx, query+" ORDER BY m.organization_id,m.id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	members := []Member{}
	for rows.Next() {
		member, err := readMember(rows)
		if err != nil {
			return nil, err
		}
		members = append(members, member)
	}
	return members, rows.Err()
}

// MemberEvidence evaluates the current explicit binding and eligibility in the caller's transaction.
func MemberEvidence(ctx context.Context, database queryer, factorID, memberID, organizationID string) (string, error) {
	if !ValidID(factorID, FactorKind) || !ValidID(memberID, MemberKind) || !ValidID(organizationID, OrganizationKind) {
		return "", ErrInvalid
	}
	var bindingID string
	err := database.QueryRow(ctx, "SELECT b.id::text"+eligibleBindings+" AND b.authentication_factor_id=$1 AND b.member_id=$2 AND b.organization_id=$3", ParseKey[Factor](factorID), ParseKey[Member](memberID), ParseKey[Organization](organizationID)).Scan(&bindingID)
	return bindingID, storageError(err)
}

// CheckMemberSignIn also applies to interactions and codes created before a block.
func CheckMemberSignIn(ctx context.Context, database queryer, memberID, sessionID string) error {
	var valid bool
	if err := database.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM members m, authentication_sessions s
		WHERE m.id=$1 AND s.id=$2 AND s.sign_in_order>=m.sign_in_floor)`,
		ParseKey[Member](memberID), ParseRuntimeUUID(sessionID)).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return ErrIneligible
	}
	return nil
}

// PhoneFactor finds existing verification evidence; it does not provision or verify it.
func (store *Store) PhoneFactor(ctx context.Context, number string) (Factor, error) {
	phone, err := NormalizePhone(number)
	if err != nil {
		return Factor{}, err
	}
	return readFactor(store.pool.QueryRow(ctx, "SELECT "+factorColumns+" FROM authentication_factors WHERE type='phone' AND subject=$1", phone))
}
