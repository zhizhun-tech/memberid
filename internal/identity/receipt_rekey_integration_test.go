//go:build integration

package identity

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestReceiptRekey(t *testing.T) {
	for _, version := range []int{1, 2} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			ctx, s := t.Context(), Schema52Fixture(t)
			input := enrollmentInput(t, s)
			enrolled, err := s.EnrollOrganization(ctx, OperatorPrincipal(), input)
			if err != nil {
				t.Fatal(err)
			}

			// A display name equal to a source ID is still free text. Explicit
			// false and omission produce the same business state but different inputs.
			const key = "abcd0000-abcd-4abc-8abc-000000000001"
			unblocked := false
			name := enrolled.MemberID
			change := MemberChange{DisplayName: &name, ManualBlocked: &unblocked}
			accepted, created, err := s.UpdateMemberOnce(ctx, OperatorPrincipal(), enrolled.OrganizationID, enrolled.MemberID, key, change)
			if err != nil || !created {
				t.Fatal("accept", err)
			}
			if version == 1 {
				e := sha256.Sum256([]byte(fmt.Sprintf(`{"idempotencyKey":%q,"name":%q,"bindingId":%q,"authenticationFactorId":%q}`,
					input.IdempotencyKey, input.DisplayName, enrolled.BindingID, input.FactorID)))
				u := sha256.Sum256([]byte(fmt.Sprintf(`{"organizationId":%q,"memberId":%q,"change":{"displayName":%q,"manualBlocked":false}}`,
					enrolled.OrganizationID, enrolled.MemberID, name)))
				if _, err := s.pool.Exec(ctx, "UPDATE organization_enrollments SET request_hash_version=1,request_hash=$1", e[:]); err != nil {
					t.Fatal(err)
				}
				if _, err := s.pool.Exec(ctx, "UPDATE member_updates SET request_hash_version=1,request_hash=$1", u[:]); err != nil {
					t.Fatal(err)
				}
			}
			later, blocked := "Later", true
			if _, err := s.UpdateMember(ctx, OperatorPrincipal(), enrolled.OrganizationID, enrolled.MemberID, MemberChange{DisplayName: &later, ManualBlocked: &blocked}); err != nil {
				t.Fatal(err)
			}
			if _, err := s.UpdateOrganization(ctx, OperatorPrincipal(), enrolled.OrganizationID, OrganizationChange{DisplayName: &later}); err != nil {
				t.Fatal(err)
			}
			if err := s.RevokeBinding(ctx, OperatorPrincipal(), enrolled.OrganizationID, enrolled.MemberID, enrolled.FactorID); err != nil {
				t.Fatal(err)
			}

			installation := IDManifestInstallation{Issuer: "https://issuer.example.test", ProtocolKey: bytes.Repeat([]byte{1}, 32)}
			data, _, err := PlanIDReassignment(ctx, s.pool.Config().ConnString(), installation, "create", nil)
			if err != nil {
				t.Fatal(err)
			}
			evidence := func() string {
				t.Helper()
				var state string
				if err := s.pool.QueryRow(ctx, `SELECT jsonb_build_array(e,u,m,b,o,(SELECT count(*) FROM management_events))::text
                    FROM organization_enrollments e JOIN member_updates u USING(organization_id,member_id)
                    JOIN members m ON m.id=e.member_id JOIN member_auth_factor_bindings b ON b.id=e.binding_id
                    JOIN organizations o ON o.id=e.organization_id`).Scan(&state); err != nil {
					t.Fatal(err)
				}
				return state
			}
			before := evidence()
			stage := func(tx pgx.Tx) (*idManifest, error) {
				m, _, err := matchIDManifest(ctx, tx, installation, "verify", data)
				if err != nil {
					return nil, err
				}
				return m, stageReceiptRekey(ctx, tx, m)
			}
			// Simulate a later failure in the maintenance transaction.
			abort := errors.New("abort cutover")
			if err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
				if _, err := stage(tx); err != nil {
					return err
				}
				return abort
			}); !errors.Is(err, abort) {
				t.Fatal("rollback", err)
			}
			if evidence() != before {
				t.Fatal("rollback changed source")
			}

			err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
				m, err := stage(tx)
				if err != nil {
					return err
				}
				return checkRekeyedReceipts(t, tx, m, input, enrolled, accepted, change)
			})
			if err != nil {
				t.Fatal(err)
			}
			if evidence() != before {
				t.Fatal("staging changed live data or operation history")
			}
			if got, err := s.EnrollOrganization(ctx, OperatorPrincipal(), input); err != nil || got != enrolled {
				t.Fatal("recovery enrollment", err)
			}
			if got, created, err := s.UpdateMemberOnce(ctx, OperatorPrincipal(), enrolled.OrganizationID, enrolled.MemberID, key, change); err != nil || created || !reflect.DeepEqual(got, accepted) {
				t.Fatal("recovery update", err)
			}
			if evidence() != before {
				t.Fatal("recovery reapplied an operation")
			}
		})
	}
}

func TestReceiptReplayRequiresCurrentAuthority(t *testing.T) {
	ctx, s := t.Context(), testStore(t)
	input := enrollmentInput(t, s)
	admin, factor := administratorMember(t, s, s.SystemOrganizationID(), 17)
	actor := administratorActor(t, s, admin, factor)
	p := actor.Principal()
	service := NewManagementService(s, nil, nil, 90*24*time.Hour)
	e, err := service.EnrollOrganization(ctx, p, input)
	if err != nil {
		t.Fatal(err)
	}
	const key = "abcd0000-abcd-4abc-8abc-000000000001"
	change := MemberChange{DisplayName: &input.DisplayName}
	if _, created, err := service.UpdateMemberOnce(ctx, p, e.OrganizationID, e.MemberID, key, change); err != nil || !created {
		t.Fatal("update", err)
	}
	if _, err := s.pool.Exec(ctx, "UPDATE oidc_grants SET revoked_at=clock_timestamp() WHERE id=$1", actor.GrantID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.EnrollOrganization(ctx, p, input); !errors.Is(err, ErrForbidden) {
		t.Fatal("unauthorized enrollment replay", err)
	}
	if _, err := service.Enrollment(ctx, p, e.OrganizationID); !errors.Is(err, ErrForbidden) {
		t.Fatal("unauthorized enrollment lookup", err)
	}
	if _, _, err := service.UpdateMemberOnce(ctx, p, e.OrganizationID, e.MemberID, key, change); !errors.Is(err, ErrForbidden) {
		t.Fatal("unauthorized Member replay", err)
	}
	if _, err := service.MemberUpdate(ctx, p, e.OrganizationID, e.MemberID, key); !errors.Is(err, ErrForbidden) {
		t.Fatal("unauthorized Member lookup", err)
	}
}

func checkRekeyedReceipts(t *testing.T, tx pgx.Tx, m *idManifest, input OrganizationEnrollment, enrolled EnrollmentReceipt, accepted MemberUpdateReceipt, change MemberChange) error {
	ctx, key := t.Context(), accepted.ID
	ids := map[string]string{}
	for _, a := range m.Mappings {
		ids[a.ID] = a.TargetUUID
	}
	target := EnrollmentReceipt{
		OrganizationID: ids[enrolled.OrganizationID], MemberID: ids[enrolled.MemberID],
		BindingID: ids[enrolled.BindingID], FactorID: ids[enrolled.FactorID], CreatedAt: enrolled.CreatedAt,
	}
	var result EnrollmentReceipt
	var digest []byte
	var v int16
	var factor FactorID
	var binding string
	err := tx.QueryRow(ctx, `SELECT organization_id::text, member_id::text, binding_id::text, authentication_factor_id::text,created_at,
                    request_hash,request_hash_version,source_factor_id,source_binding_id::text FROM rekeyed_enrollments
                    WHERE idempotency_key=$1 AND organization_id=$2`, input.IdempotencyKey, target.OrganizationID).Scan(&result.OrganizationID, &result.MemberID, &result.BindingID, &result.FactorID, &result.CreatedAt,
		&digest, &v, &factor, &binding)
	if err != nil {
		return err
	}
	result.CreatedAt = result.CreatedAt.UTC()
	retry := input
	retry.FactorID = target.FactorID
	if result != target || result.verifyEnrollment(retry, digest, v, factor, binding) != nil {
		return errors.New("lost accepted enrollment")
	}
	for _, bad := range []OrganizationEnrollment{input, {input.IdempotencyKey, "Later", retry.FactorID}, {input.IdempotencyKey, input.DisplayName, target.MemberID}} {
		if !errors.Is(result.verifyEnrollment(bad, digest, v, factor, binding), ErrConflict) {
			return errors.New("accepted changed enrollment")
		}
	}

	want := accepted
	want.OrganizationID, want.MemberID = target.OrganizationID, target.MemberID
	want.Member.OrganizationID, want.Member.ID = target.OrganizationID, target.MemberID
	read := func(org, member string, c *MemberChange) (MemberUpdateReceipt, error) {
		row := tx.QueryRow(ctx, `SELECT organization_id=$2 AND member_id=$3,request_hash,request_hash_version,response,
                        original_organization_id,original_member_id,source_organization_id,source_member_id
                        FROM rekeyed_member_updates WHERE id=$1`, key, org, member)
		return readMemberUpdate(row, org, member, c)
	}
	for _, c := range []*MemberChange{nil, &change} {
		got, err := read(want.OrganizationID, want.MemberID, c)
		if err != nil || !reflect.DeepEqual(got, want) {
			return fmt.Errorf("lost historical snapshot: %v", err)
		}
	}
	if _, err := read(want.OrganizationID, want.MemberID, &MemberChange{DisplayName: change.DisplayName}); !errors.Is(err, ErrConflict) {
		return errors.New("accepted omitted field")
	}
	if _, err := read(want.OrganizationID, want.OrganizationID, &change); !errors.Is(err, ErrConflict) {
		return errors.New("accepted another target")
	}
	if _, err := read(want.MemberID, want.MemberID, nil); !errors.Is(err, ErrNotFound) {
		return errors.New("lookup crossed organizations")
	}
	var unchanged bool
	err = tx.QueryRow(ctx, `SELECT (a.created_at,a.response,a.request_hash,a.request_hash_version)=(b.created_at,b.response,b.request_hash,b.request_hash_version)
                    FROM member_updates a JOIN rekeyed_member_updates b USING(id)`).Scan(&unchanged)
	if err != nil || !unchanged {
		return errors.New("altered Member evidence")
	}
	return nil
}

func TestReceiptRekeyUnkeyedAndInvalidEvidence(t *testing.T) {
	ctx, s := t.Context(), Schema52Fixture(t)
	e, err := s.EnrollOrganization(ctx, OperatorPrincipal(), enrollmentInput(t, s))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.pool.Exec(ctx, "UPDATE organization_enrollments SET idempotency_key=NULL,request_hash_version=1"); err != nil {
		t.Fatal(err)
	}
	const key = "abcd0000-abcd-4abc-8abc-000000000003"
	name := "New"
	if _, _, err = s.UpdateMemberOnce(ctx, OperatorPrincipal(), e.OrganizationID, e.MemberID, key, MemberChange{DisplayName: &name}); err != nil {
		t.Fatal(err)
	}
	installation := IDManifestInstallation{Issuer: "https://issuer.example.test", ProtocolKey: bytes.Repeat([]byte{2}, 32)}
	data, _, err := PlanIDReassignment(ctx, s.pool.Config().ConnString(), installation, "create", nil)
	if err != nil {
		t.Fatal(err)
	}
	run := func(corrupt bool) error {
		return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			if corrupt {
				if _, err := tx.Exec(ctx, `UPDATE member_updates SET response=jsonb_set(response,'{member,id}','"wrong"')`); err != nil {
					return err
				}
			}
			m, _, err := matchIDManifest(ctx, tx, installation, "verify", data)
			if err != nil {
				return err
			}
			if err := stageReceiptRekey(ctx, tx, m); err != nil {
				return err
			}
			var id string
			if err := tx.QueryRow(ctx, `SELECT organization_id::text FROM rekeyed_enrollments WHERE idempotency_key IS NULL AND source_organization_id=$1`, ParseKey[Organization](e.OrganizationID)).Scan(&id); err != nil {
				return err
			}
			for _, a := range m.Mappings {
				if a.ID == e.OrganizationID && a.TargetUUID == id {
					return nil
				}
			}
			return errors.New("missing unkeyed receipt")
		})
	}
	var pgErr *pgconn.PgError
	if err := run(true); !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatal("mismatched snapshot", err)
	}
	if err := run(false); err != nil {
		t.Fatal("unkeyed lookup after rollback", err)
	}
}
