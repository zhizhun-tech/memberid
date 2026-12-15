//go:build integration

package identity

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func enrollmentInput(t *testing.T, store *Store) OrganizationEnrollment {
	t.Helper()
	factor, err := store.EnsureFactor(t.Context(), "phone", "", "+8619900000001")
	if err != nil {
		t.Fatal(err)
	}
	return OrganizationEnrollment{IdempotencyKey: "abcd0000-abcd-4abc-8abc-000000000099", DisplayName: "Example organization", FactorID: factor.ID}
}

func TestConcurrentEnrollmentAndImmutableReceipt(t *testing.T) {
	store := testStore(t)
	input := enrollmentInput(t, store)
	type outcome struct {
		receipt EnrollmentReceipt
		err     error
	}
	results := make(chan outcome, 12)
	for range 12 {
		go func() {
			receipt, err := store.EnrollOrganization(t.Context(), OperatorPrincipal(), input)
			results <- outcome{receipt, err}
		}()
	}
	var first EnrollmentReceipt
	for index := range 12 {
		result := <-results
		if result.err != nil {
			t.Fatal(result.err)
		}
		if index == 0 {
			first = result.receipt
		} else if result.receipt != first {
			t.Fatal("replay changed receipt")
		}
	}
	if !ValidID(first.OrganizationID, OrganizationKind) || !ValidID(first.MemberID, MemberKind) || !ValidUUID(first.BindingID) || first.BindingID[14] != '4' || first.FactorID != input.FactorID || first.CreatedAt.IsZero() {
		t.Fatalf("incorrect receipt: %+v", first)
	}
	uppercase := input
	uppercase.IdempotencyKey = strings.ToUpper(input.IdempotencyKey)
	canonical, err := store.EnrollOrganization(t.Context(), OperatorPrincipal(), uppercase)
	if err != nil || canonical != first {
		t.Fatal("UUID casing changed the accepted identity", err)
	}
	members, err := store.Members(t.Context(), first.OrganizationID, "", 100)
	if err != nil || len(members.Items) != 1 || members.Items[0].ID != first.MemberID || members.Items[0].DisplayName != "Member" {
		t.Fatal("enrollment did not create exactly one independent Member", err)
	}
	eligibility, err := store.Eligibility(t.Context(), first.OrganizationID, first.MemberID, input.FactorID, "phone")
	if err != nil || !eligibility.Eligible || eligibility.BindingID != first.BindingID {
		t.Fatal("enrollment binding missing", err)
	}
	if _, err := store.SetManualBlock(t.Context(), OperatorPrincipal(), first.OrganizationID, first.MemberID, true); err != nil {
		t.Fatal(err)
	}
	if err := store.RevokeBinding(t.Context(), OperatorPrincipal(), first.OrganizationID, first.MemberID, input.FactorID); err != nil {
		t.Fatal(err)
	}
	renamed := "Renamed organization"
	if _, err := store.UpdateOrganization(t.Context(), OperatorPrincipal(), first.OrganizationID, OrganizationChange{DisplayName: &renamed}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.pool.Exec(t.Context(), "UPDATE authentication_factors SET status='disabled' WHERE id=resource_uuid($1,'af')", input.FactorID); err != nil {
		t.Fatal(err)
	}
	replay, err := store.EnrollOrganization(t.Context(), OperatorPrincipal(), input)
	if err != nil || replay != first {
		t.Fatal("accepted request lost its receipt after later changes", err)
	}
	eligibility, err = store.Eligibility(t.Context(), first.OrganizationID, first.MemberID, input.FactorID, "phone")
	if err != nil || eligibility.Eligible {
		t.Fatal("replay restored login eligibility", err)
	}
	stored, err := store.Enrollment(t.Context(), first.OrganizationID)
	if err != nil || stored != first {
		t.Fatal("receipt lookup changed accepted identity", err)
	}
	for _, change := range []func(*OrganizationEnrollment){
		func(v *OrganizationEnrollment) { v.DisplayName = "Different organization" },
		func(v *OrganizationEnrollment) { v.FactorID, _ = NewID(FactorKind) },
	} {
		different := input
		change(&different)
		if _, err := store.EnrollOrganization(t.Context(), OperatorPrincipal(), different); !errors.Is(err, ErrConflict) {
			t.Fatal("mismatched replay accepted", err)
		}
	}
}

func TestDistinctEnrollmentKeysAllocateIndependentBindings(t *testing.T) {
	store := testStore(t)
	input := enrollmentInput(t, store)
	first, err := store.EnrollOrganization(t.Context(), OperatorPrincipal(), input)
	if err != nil {
		t.Fatal(err)
	}
	second := input
	second.IdempotencyKey = "00000000-0000-4000-8000-000000000099"
	retry, err := store.EnrollOrganization(t.Context(), OperatorPrincipal(), second)
	if err != nil || retry.BindingID == first.BindingID || retry.MemberID == first.MemberID || retry.OrganizationID == first.OrganizationID {
		t.Fatal("second enrollment did not allocate independent identities", err)
	}
}

func TestEnrollmentRequiresActiveVerifiedPhone(t *testing.T) {
	for _, kind := range []string{"missing", "disabled", "dingtalk", "phone with provider"} {
		t.Run(kind, func(t *testing.T) {
			store, apps, org, _ := applicationFixture(t)
			input := enrollmentInput(t, store)
			want := ErrIneligible
			switch kind {
			case "missing":
				input.FactorID, _ = NewID(FactorKind)
				want = ErrNotFound
			case "disabled":
				if _, err := store.pool.Exec(t.Context(), "UPDATE authentication_factors SET status='disabled' WHERE id=resource_uuid($1,'af')", input.FactorID); err != nil {
					t.Fatal(err)
				}
			case "dingtalk":
				app, err := apps.Configure(t.Context(), OperatorPrincipal(), org.ID, DingTalkApplicationInput{CorpID: "example-corp", ClientID: "example-client", ClientSecret: rand.Text()})
				if err != nil {
					t.Fatal(err)
				}
				factor, err := store.EnsureFactor(t.Context(), "dingtalk", app.ProviderID, "example-subject")
				if err != nil {
					t.Fatal(err)
				}
				input.FactorID = factor.ID
			case "phone with provider":
				factor, err := store.EnsureFactor(t.Context(), "phone", "unverified-import", "example-contact")
				if !errors.Is(err, ErrInvalid) || factor.ID != "" {
					t.Fatal("invalid scope accepted", err)
				}
				return
			}
			if _, err := store.EnrollOrganization(t.Context(), OperatorPrincipal(), input); !errors.Is(err, want) {
				t.Fatalf("error=%v, want %v", err, want)
			}
			var count int
			if err := store.pool.QueryRow(t.Context(), "SELECT count(*) FROM organization_enrollments").Scan(&count); err != nil || count != 0 {
				t.Fatal("rejected request left a receipt", err)
			}
		})
	}
}

func TestEnrollmentInputValidation(t *testing.T) {
	store := testStore(t)
	input := enrollmentInput(t, store)
	for _, change := range []func(*OrganizationEnrollment){
		func(v *OrganizationEnrollment) { v.DisplayName = " " },
		func(v *OrganizationEnrollment) { v.DisplayName = strings.Repeat("x", 129) },
		func(v *OrganizationEnrollment) { v.IdempotencyKey = "" },
		func(v *OrganizationEnrollment) { v.IdempotencyKey = "malformed" },
	} {
		invalid := input
		change(&invalid)
		if _, err := store.EnrollOrganization(t.Context(), OperatorPrincipal(), invalid); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid request accepted", err)
		}
	}
}

func TestConflictingConcurrentEnrollmentsAcceptOneTuple(t *testing.T) {
	store := testStore(t)
	first := enrollmentInput(t, store)
	second := first
	second.DisplayName = "Another organization"
	start := make(chan struct{})
	type outcome struct {
		receipt EnrollmentReceipt
		err     error
	}
	results := make(chan outcome, 2)
	for _, input := range []OrganizationEnrollment{first, second} {
		go func() {
			<-start
			receipt, err := store.EnrollOrganization(t.Context(), OperatorPrincipal(), input)
			results <- outcome{receipt, err}
		}()
	}
	close(start)
	var winner EnrollmentReceipt
	var rejected int
	for range 2 {
		result := <-results
		if errors.Is(result.err, ErrConflict) {
			rejected++
			continue
		}
		if result.err != nil {
			t.Fatal(result.err)
		}
		if winner.OrganizationID != "" {
			t.Fatal("accepted conflicting tuples")
		}
		winner = result.receipt
	}
	if rejected != 1 || !ValidID(winner.OrganizationID, OrganizationKind) {
		t.Fatal("missing unique accepted result")
	}
	members, err := store.Members(t.Context(), winner.OrganizationID, "", 100)
	if err != nil || len(members.Items) != 1 || members.Items[0].ID != winner.MemberID {
		t.Fatal("conflicting request left partial Member", err)
	}
}

func TestEnrollmentRetainsPreUpgradeReceipt(t *testing.T) {
	ctx, store := t.Context(), Schema52Fixture(t)
	input := enrollmentInput(t, store)
	if _, err := store.pool.Exec(ctx, "ALTER TABLE organization_enrollments ADD CONSTRAINT injected_failure CHECK (false)"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.EnrollOrganization(ctx, OperatorPrincipal(), input); err == nil {
		t.Fatal("enrollment unexpectedly committed")
	}
	var count int
	if err := store.pool.QueryRow(ctx, "SELECT count(*) FROM organizations WHERE name=$1", input.DisplayName).Scan(&count); err != nil || count != 0 {
		t.Fatal("partial organization persisted", err)
	}
	if _, err := store.pool.Exec(ctx, "ALTER TABLE organization_enrollments DROP CONSTRAINT injected_failure"); err != nil {
		t.Fatal(err)
	}
	first, err := store.EnrollOrganization(ctx, OperatorPrincipal(), input)
	if err != nil {
		t.Fatal(err)
	}
	var version int
	var rawFactor string
	var accepted []byte
	if err := store.pool.QueryRow(ctx, "SELECT request_hash_version,authentication_factor_id::text,request_hash FROM organization_enrollments WHERE idempotency_key=$1", input.IdempotencyKey).Scan(&version, &rawFactor, &accepted); err != nil {
		t.Fatal(err)
	}
	expected := sha256.Sum256([]byte(fmt.Sprintf(`["MemberID enrollment v2",%q,%q,%q]`, input.IdempotencyKey, input.DisplayName, rawFactor)))
	if version != 2 || !bytes.Equal(accepted, expected[:]) {
		t.Fatal("enrollment digest must use the native factor UUID")
	}
	// Preserve the exact schema 51 JSON field order used for the immutable digest.
	old := fmt.Sprintf(`{"idempotencyKey":%q,"name":%q,"bindingId":%q,"authenticationFactorId":%q}`, input.IdempotencyKey, input.DisplayName, first.BindingID, input.FactorID)
	digest := sha256.Sum256([]byte(old))
	if _, err := store.pool.Exec(ctx, "UPDATE organization_enrollments SET request_hash=$2 WHERE idempotency_key=$1", input.IdempotencyKey, digest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := store.EnrollOrganization(ctx, OperatorPrincipal(), input); !errors.Is(err, ErrConflict) {
		t.Fatal("a new receipt fell back to the legacy digest", err)
	}
	if _, err := store.pool.Exec(ctx, "UPDATE organization_enrollments SET request_hash_version=1 WHERE idempotency_key=$1", input.IdempotencyKey); err != nil {
		t.Fatal(err)
	}
	if replay, err := store.EnrollOrganization(ctx, OperatorPrincipal(), input); err != nil || replay != first {
		t.Fatal("old receipt was lost", err)
	}
	input.DisplayName = "Different"
	if _, err := store.EnrollOrganization(ctx, OperatorPrincipal(), input); !errors.Is(err, ErrConflict) {
		t.Fatal("changed retry was accepted", err)
	}
}
