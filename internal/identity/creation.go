package identity

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// The caller owns authorization, transaction boundaries and audit context.
func insertOrganization(ctx context.Context, db queryer, name string) (Organization, error) {
	if !validText(name, 128) {
		return Organization{}, ErrInvalid
	}
	id, err := newResourceKey[Organization]()
	if err != nil {
		return Organization{}, err
	}
	return readOrganization(db.QueryRow(ctx, "INSERT INTO organizations(id,"+currentFormat.organizationNameColumn()+") VALUES($1,$2) RETURNING "+organizationColumns(), id, name))
}

func insertMember(ctx context.Context, db queryer, org OrganizationID, name string) (Member, error) {
	if !org.Valid() || !validText(name, 128) {
		return Member{}, ErrInvalid
	}
	id, err := newResourceKey[Member]()
	if err != nil {
		return Member{}, err
	}
	return readMember(db.QueryRow(ctx, "INSERT INTO members(id,organization_id,display_name) VALUES($1,$2,$3) RETURNING "+memberColumns, id, org, name))
}

func insertFactor(ctx context.Context, db queryer, kind string, org *OrganizationID, provider *ProviderID, subject string) (Factor, error) {
	id, err := newResourceKey[Factor]()
	if err != nil {
		return Factor{}, err
	}
	// Password names are exclusive. Verified phone and provider subjects
	// resolve to their existing factor even during concurrent first use.
	sql := "INSERT INTO authentication_factors(id,type,organization_id,provider_id,subject) VALUES($1,$2,$3,$4,$5)"
	if kind != "password" {
		sql += " ON CONFLICT(type,organization_id,provider_id,subject)"
		if currentFormat != source52 {
			sql += " WHERE released_order IS NULL"
		}
		sql += " DO UPDATE SET subject=EXCLUDED.subject"
	}
	return readFactor(db.QueryRow(ctx, sql+" RETURNING "+factorColumns, id, kind, org, provider, subject))
}

// A strict insert never claims an occupied slot. Leave the transaction usable
// so callers supporting replay can check the exact relationship separately.
func insertBinding(ctx context.Context, tx pgx.Tx, org OrganizationID, member MemberID, factor Factor) (Binding, error) {
	id, err := newResourceKey[Binding]()
	if err != nil {
		return Binding{}, err
	}
	binding, err := readBinding(tx.QueryRow(ctx, `INSERT INTO member_auth_factor_bindings(id,organization_id,member_id,authentication_factor_id,factor_type,provider_id)
        VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING RETURNING `+bindingColumns, id, org, member, ParseKey[Factor](factor.ID), factor.Type, OptionalKey[Provider](factor.ProviderID)))
	if errors.Is(err, ErrNotFound) {
		return Binding{}, ErrConflict
	}
	return binding, err
}

func ensureBinding(ctx context.Context, tx pgx.Tx, org OrganizationID, member MemberID, factor Factor) (Binding, bool, error) {
	binding, err := insertBinding(ctx, tx, org, member, factor)
	if !errors.Is(err, ErrConflict) {
		return binding, err == nil, err
	}
	binding, err = readBinding(tx.QueryRow(ctx, "SELECT "+bindingColumns+` FROM member_auth_factor_bindings
        WHERE organization_id=$1 AND member_id=$2 AND authentication_factor_id=$3 AND status='active' AND NOT source_deleted`, org, member, ParseKey[Factor](factor.ID)))
	if errors.Is(err, ErrNotFound) {
		return Binding{}, false, ErrConflict
	}
	return binding, false, err
}
