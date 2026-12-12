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
		organizationID, err := NewID(OrganizationKind)
		if err != nil {
			return err
		}
		memberID, err := NewID(MemberKind)
		if err != nil {
			return err
		}
		var created time.Time
		if err := tx.QueryRow(ctx, "INSERT INTO organizations(id,name) VALUES($1,$2) RETURNING created_at", keyOf[Organization](organizationID), input.Name).Scan(&created); err != nil {
			return storageError(err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO members(id,organization_id,display_name) VALUES($1,$2,'Member')", keyOf[Member](memberID), keyOf[Organization](organizationID)); err != nil {
			return storageError(err)
		}
		bindingID, err := newResourceKey[Binding]()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO member_auth_factor_bindings(id,member_id,organization_id,authentication_factor_id,factor_type) VALUES($4,$1,$2,$3,'phone')", keyOf[Member](memberID), keyOf[Organization](organizationID), factorID, bindingID); err != nil {
			return storageError(err)
		}
		receipt, err = readEnrollment(tx.QueryRow(ctx, "INSERT INTO organization_enrollments(organization_id,member_id,binding_id,authentication_factor_id,request_hash,created_at,idempotency_key,request_hash_version) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING "+enrollmentColumns, ParseKey[Organization](organizationID), ParseKey[Member](memberID), bindingID, factorID, fingerprint[:], created, input.IdempotencyKey, currentRequestHash))
		if err != nil {
			return err
		}
		return managementEvent(ctx, tx, principal, organizationID, memberID, "organization.enroll", map[string]bool{"enrolled": true}, nil)
	})
	return receipt, err
}
