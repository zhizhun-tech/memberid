package identity

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// PhoneLinkTarget is an existing Member association proven by the source session.
// Account handlers supply it from a browser-bound request, never from a POST body.
type PhoneLinkTarget struct {
	OrganizationID, MemberID, SourceFactorID, SourceBindingID string
}

// LinkPhone participates in VerifyAndApply's transaction. The caller separately
// locks and validates its fresh session and single-use account request. This
// operation cannot replace an occupied slot, restore revocation, or merge Members.
func LinkPhone(ctx context.Context, tx pgx.Tx, principal Principal, verified Verification, target PhoneLinkTarget) error {
	if principal.kind != accountPrincipal || target.SourceFactorID != principal.factorID.String() || target.SourceBindingID != principal.bindingID.String() {
		return ErrForbidden
	}
	if !ValidID(target.OrganizationID, OrganizationKind) || !ValidID(target.MemberID, MemberKind) || !ValidID(target.SourceFactorID, FactorKind) || !ValidUUID(target.SourceBindingID) || !ValidID(verified.Factor.ID, FactorKind) || verified.Method != "sms" || verified.Factor.Type != "phone" {
		return ErrInvalid
	}
	if err := authorizeAll(ctx, tx, principal, bindingsResource.require(actionCreate, target.OrganizationID, target.MemberID)); err != nil {
		return err
	}
	var id string
	if err := tx.QueryRow(ctx, "SELECT id FROM organizations WHERE id=$1 AND status='enabled' FOR SHARE", keyOf[Organization](target.OrganizationID)).Scan(ScanKey[Organization](&id)); err != nil {
		return linkEligibilityError(err)
	}
	if err := tx.QueryRow(ctx, "SELECT id FROM authentication_factors WHERE id=$1 AND status='active' FOR SHARE", keyOf[Factor](target.SourceFactorID)).Scan(ScanKey[Factor](&id)); err != nil {
		return linkEligibilityError(err)
	}
	if err := tx.QueryRow(ctx, "SELECT id::text FROM member_auth_factor_bindings WHERE id=$1 AND member_id=$2 AND organization_id=$3 AND authentication_factor_id=$4 AND status='active' FOR SHARE", target.SourceBindingID, ParseKey[Member](target.MemberID), ParseKey[Organization](target.OrganizationID), ParseKey[Factor](target.SourceFactorID)).Scan(&id); err != nil {
		return linkEligibilityError(err)
	}
	if err := tx.QueryRow(ctx, "SELECT id FROM members WHERE id=$1 AND organization_id=$2 AND NOT manual_block AND NOT external_departure FOR UPDATE", keyOf[Member](target.MemberID), keyOf[Organization](target.OrganizationID)).Scan(ScanKey[Member](&id)); err != nil {
		return linkEligibilityError(err)
	}
	binding, err := MemberEvidence(ctx, tx, target.SourceFactorID, target.MemberID, target.OrganizationID)
	if err != nil {
		return linkEligibilityError(err)
	}
	if binding != target.SourceBindingID {
		return ErrIneligible
	}
	bindingID, err := newResourceKey[Binding]()
	if err != nil {
		return err
	}
	result, err := tx.Exec(ctx, "INSERT INTO member_auth_factor_bindings(id,member_id,organization_id,authentication_factor_id,factor_type) VALUES($4,$1,$2,$3,'phone') ON CONFLICT DO NOTHING", keyOf[Member](target.MemberID), keyOf[Organization](target.OrganizationID), keyOf[Factor](verified.Factor.ID), bindingID)
	if err != nil {
		return err
	}
	if result.RowsAffected() != 1 {
		return ErrConflict
	}
	return nil
}

// Missing eligibility is a denial; a failed database read is operational failure.
func linkEligibilityError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, ErrNotFound) {
		return ErrIneligible
	}
	return err
}
