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
	DisplayName    string `json:"displayName"`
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

func readEnrollment(row pgx.Row, extra ...any) (EnrollmentReceipt, error) {
	var receipt EnrollmentReceipt
	dest := []any{ScanKey[Organization](&receipt.OrganizationID), ScanKey[Member](&receipt.MemberID),
		&receipt.BindingID, ScanKey[Factor](&receipt.FactorID), &receipt.CreatedAt}
	err := row.Scan(append(dest, extra...)...)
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
	if !ValidUUID(input.IdempotencyKey) || !factorID.Valid() || !validText(input.DisplayName, 128) {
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
		var sourceFactor FactorID
		var sourceBinding string
		source := "coalesce(source_factor_id,authentication_factor_id),coalesce(source_binding_id,binding_id)::text"
		if currentFormat == source52 {
			source = "authentication_factor_id,binding_id::text"
		}
		row := tx.QueryRow(ctx, "SELECT "+enrollmentColumns+`,
            request_hash,request_hash_version,`+source+`
            FROM organization_enrollments WHERE idempotency_key=$1`, input.IdempotencyKey)
		var err error
		receipt, err = readEnrollment(row, &accepted, &version, &sourceFactor.value, &sourceBinding)
		if err == nil {
			return receipt.verifyEnrollment(input, accepted, version, sourceFactor, sourceBinding)
		}
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		fingerprint, err := enrollmentHash(currentRequestHash, input.IdempotencyKey, input.DisplayName, factorID, "")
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
		org, err := insertOrganization(ctx, tx, input.DisplayName)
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
	if err != nil {
		return EnrollmentReceipt{}, err
	}
	return receipt, nil
}

// Compare the submitted target before substituting the historical factor
// and binding for digest verification. The original name is only known on retry.
func (receipt EnrollmentReceipt) verifyEnrollment(input OrganizationEnrollment, accepted []byte, version int16, sourceFactor FactorID, sourceBinding string) error {
	if receipt.FactorID != input.FactorID {
		return ErrConflict
	}
	fingerprint, err := enrollmentHash(version, input.IdempotencyKey, input.DisplayName, sourceFactor, sourceBinding)
	if err != nil || !bytes.Equal(accepted, fingerprint[:]) {
		return ErrConflict
	}
	return nil
}
