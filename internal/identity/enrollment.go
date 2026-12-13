package identity

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type OrganizationEnrollment struct {
	IdempotencyKey string `json:"idempotencyKey"`
	Name           string `json:"name"`
	FactorID       string `json:"authenticationFactorId"`
}

type EnrollmentReceipt struct {
	OrganizationID string    `json:"organizationId"`
	MemberID       string    `json:"memberId"`
	BindingID      string    `json:"bindingId"`
	FactorID       string    `json:"authenticationFactorId"`
	CreatedAt      time.Time `json:"createdAt"`
}

const enrollmentColumns = "organization_id,member_id,binding_id::text,authentication_factor_id,created_at"

func readEnrollment(row pgx.Row) (EnrollmentReceipt, error) {
	var receipt EnrollmentReceipt
	err := row.Scan(ScanKey[Organization](&receipt.OrganizationID), ScanKey[Member](&receipt.MemberID), &receipt.BindingID, ScanKey[Factor](&receipt.FactorID), &receipt.CreatedAt)
	receipt.CreatedAt = receipt.CreatedAt.UTC()
	return receipt, storageError(err)
}

func (store *Store) Enrollment(ctx context.Context, organizationID string) (EnrollmentReceipt, error) {
	if !ValidID(organizationID, OrganizationKind) {
		return EnrollmentReceipt{}, ErrInvalid
	}
	return readEnrollment(store.pool.QueryRow(ctx, "SELECT "+enrollmentColumns+" FROM organization_enrollments WHERE organization_id=$1", keyOf[Organization](organizationID)))
}

// EnrollOrganization records a privileged, atomic provisioning decision using an already verified phone factor.
// An accepted replay returns its original receipt and never changes current identity or eligibility.
func (store *Store) EnrollOrganization(ctx context.Context, principal Principal, input OrganizationEnrollment) (EnrollmentReceipt, error) {
	if !principal.installation() {
		return EnrollmentReceipt{}, ErrForbidden
	}
	return store.enrollOrganization(ctx, principal, input)
}

func (store *Store) enrollOrganization(ctx context.Context, principal Principal, input OrganizationEnrollment) (EnrollmentReceipt, error) {
	var receipt EnrollmentReceipt
	factorID := ParseKey[Factor](input.FactorID)
	if !ValidUUID(input.IdempotencyKey) || !factorID.Valid() || !validText(input.Name, 128) {
		return receipt, ErrInvalid
	}
	input.IdempotencyKey = strings.ToLower(input.IdempotencyKey)
	err := pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "memberid:enrollment:"+input.IdempotencyKey); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, principal, organizationsResource.require(actionCreate)); err != nil {
			return err
		}
		var accepted []byte
		var version int16
		err := tx.QueryRow(ctx, "SELECT request_hash,request_hash_version FROM organization_enrollments WHERE idempotency_key=$1", input.IdempotencyKey).Scan(&accepted, &version)
		if err == nil {
			receipt, err = readEnrollment(tx.QueryRow(ctx, "SELECT "+enrollmentColumns+" FROM organization_enrollments WHERE idempotency_key=$1", input.IdempotencyKey))
			if err != nil {
				return err
			}
			fingerprint, err := enrollmentHash(version, input.IdempotencyKey, input.Name, factorID, receipt.BindingID)
			if err != nil {
				return err
			}
			if !bytes.Equal(accepted, fingerprint[:]) {
				return ErrConflict
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		fingerprint, err := enrollmentHash(currentRequestHash, input.IdempotencyKey, input.Name, factorID, "")
		if err != nil {
			return err
		}
		factor, err := readFactor(tx.QueryRow(ctx, "SELECT "+factorColumns+" FROM authentication_factors WHERE id=$1 FOR SHARE", factorID))
		if err != nil {
			return err
		}
		if factor.Status != "active" || factor.Type != "phone" {
			return ErrIneligible
		}
		org, err := insertOrganization(ctx, tx, input.Name)
		if err != nil {
			return err
		}
		organizationID := ParseKey[Organization](org.ID)
		member, err := insertMember(ctx, tx, organizationID, "Member")
		if err != nil {
			return err
		}
		memberID := ParseKey[Member](member.ID)
		binding, err := insertBinding(ctx, tx, organizationID, memberID, factor)
		if err != nil {
			return err
		}
		receipt, err = readEnrollment(tx.QueryRow(ctx, "INSERT INTO organization_enrollments(organization_id,member_id,binding_id,authentication_factor_id,request_hash,created_at,idempotency_key,request_hash_version) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING "+enrollmentColumns, organizationID, memberID, ParseKey[Binding](binding.ID), factorID, fingerprint[:], org.CreatedAt, input.IdempotencyKey, currentRequestHash))
		if err != nil {
			return err
		}
		return managementEvent(ctx, tx, principal, org.ID, member.ID, "organization.enroll", map[string]bool{"enrolled": true}, nil)
	})
	return receipt, err
}
