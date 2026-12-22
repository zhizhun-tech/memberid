//go:build integration

package identity

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/testdb"
)

func TestDomainReviewConcurrentRegistration(t *testing.T) {
	ctx, s := t.Context(), testStore(t)
	m := NewManagementService(s, nil, nil, 0)
	org, _ := organizationAndMember(t, s)
	admin := groupAdmin(t, s, org.ID, 41)
	platform := groupAdmin(t, s, s.SystemOrganizationID(), 42)
	seedVerifiedDomain(t, s, org.ID, "example.test")
	domains, err := m.Domains(ctx, admin, org.ID)
	if err != nil || len(domains) != 1 {
		t.Fatal(err)
	}
	id := domains[0].ID
	view, err := m.ReviewDomain(ctx, platform, org.ID, id, nil)
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := m.CreateAPIResource(ctx, admin, org.ID, apiTestIssuer, apiTestInput("https://orders.example.test"))
		result <- err
	}()
	loss, removal := m.ReviewDomain(ctx, platform, org.ID, id, &DomainDecision{"release", view.Review, "Confirmed loss"})
	registration := <-result
	switch {
	case removal == nil:
		if !loss.Released || !errors.Is(registration, ErrVerifiedDomainRequired) {
			t.Fatal("registration after release", registration)
		}
	case errors.Is(removal, ErrConflict):
		retry, err := m.ReviewDomain(ctx, platform, org.ID, id, nil)
		if registration != nil || err != nil || len(retry.References) != 1 || retry.Review == view.Review {
			t.Fatal("stale release", registration, retry, err)
		}
	default:
		t.Fatal(removal)
	}
}

func TestDomainReviewEvidence(t *testing.T) {
	ctx, s := t.Context(), testStore(t)
	org, _ := organizationAndMember(t, s)
	other, _ := organizationAndMember(t, s)
	admin := groupAdmin(t, s, org.ID, 41)
	platform := groupAdmin(t, s, s.SystemOrganizationID(), 42)
	foreign := groupAdmin(t, s, other.ID, 43)
	seedVerifiedDomain(t, s, org.ID, "example.test")
	seedVerifiedDomain(t, s, org.ID, "child.example.test")
	management := s
	if _, dsn := testdb.RuntimeRoles(t, s.pool.Config().ConnString(), s.pool); dsn != "" {
		var err error
		management, err = Open(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer management.Close()
	}
	m := NewManagementService(management, nil, nil, 0)
	ownerRecord := func() OrganizationDomain {
		t.Helper()
		rows, err := m.Domains(ctx, admin, org.ID)
		if err != nil || len(rows) != 2 {
			t.Fatal(err)
		}
		for _, row := range rows {
			if row.Name == "example.test" {
				return row
			}
		}
		t.Fatal("missing verified domain")
		return OrganizationDomain{}
	}
	d := ownerRecord()
	current, err := m.ReviewDomain(ctx, platform, org.ID, d.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	decide := func(op string) {
		t.Helper()
		current, err = m.ReviewDomain(ctx, platform, org.ID, d.ID, &DomainDecision{op, current.Review, "Reviewed DNS evidence"})
		if err != nil {
			t.Fatal(op, err)
		}
	}
	claim, err := m.StartDomain(ctx, foreign, other.ID, d.Name)
	if err != nil {
		t.Fatal(err)
	}
	var answers = []string{claim.TXTValue}
	var failure error
	m.lookupTXT = func(context.Context, string) ([]string, error) { return answers, failure }
	verify := func(want string) {
		t.Helper()
		result, err := m.ChangeDomain(ctx, foreign, other.ID, claim.ID, "verify")
		if err != nil || result.Outcome != want || len(result.References) > 0 {
			t.Fatal("claim", result, err)
		}
	}
	verify("conflict")
	if _, err := m.ReviewDomain(ctx, foreign, other.ID, claim.ID, nil); !errors.Is(err, ErrForbidden) {
		t.Fatal(err)
	}
	if _, err := m.ReviewDomain(ctx, admin, org.ID, d.ID, &DomainDecision{"suspend", current.Review, "request"}); !errors.Is(err, ErrForbidden) {
		t.Fatal(err)
	}
	decide("challenge")
	proof := ownerRecord()
	if !proof.Verified || proof.TXTValue == "" || proof.TXTValue == claim.TXTValue || proof.ExpiresAt == nil {
		t.Fatal("missing fresh proof")
	}
	if foreignRows, err := m.Domains(ctx, foreign, other.ID); err != nil || len(foreignRows) != 1 || foreignRows[0].TXTValue != claim.TXTValue {
		t.Fatal("disclosed proof", err)
	}
	decide("check")
	if current.Evidence != "missing" || current.Suspended {
		t.Fatal(current)
	}
	failure = &net.DNSError{IsTimeout: true}
	decide("check")
	if current.Evidence != "unavailable" || current.Suspended {
		t.Fatal(current)
	}
	answers, failure = []string{proof.TXTValue}, nil
	decide("check")
	if current.Evidence != "verified" || current.Suspended {
		t.Fatal(current)
	}
	// Replace the evidence while the DNS query is in flight.
	old := current.Review
	m.lookupTXT = func(context.Context, string) ([]string, error) { decide("challenge"); return answers, nil }
	if _, err := m.ReviewDomain(ctx, platform, org.ID, d.ID, &DomainDecision{"check", old, "verify"}); !errors.Is(err, ErrConflict) {
		t.Fatal("stale evidence", err)
	}
	m.lookupTXT = func(context.Context, string) ([]string, error) { return []string{claim.TXTValue}, nil }
	decide("suspend")
	verify("conflict")
	if _, err := m.ChangeDomain(ctx, admin, org.ID, d.ID, "remove"); !errors.Is(err, ErrConflict) {
		t.Fatal("unreviewed removal", err)
	}
	if _, err := m.CreateAPIResource(ctx, admin, org.ID, apiTestIssuer, apiTestInput("https://orders.example.test")); !errors.Is(err, ErrVerifiedDomainRequired) {
		t.Fatal("suspended domain", err)
	}
	child, err := m.CreateAPIResource(ctx, admin, org.ID, apiTestIssuer, apiTestInput("https://child.example.test"))
	if err != nil {
		t.Fatal(err)
	}
	decide("dismiss")
	if ownerRecord().TXTValue != "" || ownerRecord().Suspended {
		t.Fatal("review still active")
	}
	const uri = "https://orders.example.test"
	original, err := m.CreateAPIResource(ctx, admin, org.ID, apiTestIssuer, apiTestInput(uri))
	if err != nil {
		t.Fatal(err)
	}
	current, err = m.ReviewDomain(ctx, platform, org.ID, d.ID, nil)
	if err != nil || len(current.References) != 1 || !strings.Contains(current.References[0], original.ID) {
		t.Fatal(current, err)
	}
	decide("release")
	verify("expired")
	if _, err := m.ChangeDomain(ctx, foreign, other.ID, claim.ID, "discard"); err != nil {
		t.Fatal(err)
	}
	claim, err = m.StartDomain(ctx, foreign, other.ID, d.Name)
	if err != nil {
		t.Fatal(err)
	}
	verify("verified")
	replacement, err := m.CreateAPIResource(ctx, foreign, other.ID, apiTestIssuer, apiTestInput(uri))
	if err != nil || replacement.ID == original.ID {
		t.Fatal("reallocation", err)
	}
	if r, err := m.APIResource(ctx, admin, org.ID, child.ID); err != nil || r.ResourceURI != child.ResourceURI || r.Revision != child.Revision {
		t.Fatal("affected child", err)
	}
	events, err := s.ManagementEvents(ctx, org.ID, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range events {
		if strings.Contains(string(event.Changes), "memberid-verification=") {
			t.Fatal("challenge in history")
		}
		if event.Action == "domain.review.release" {
			found = strings.Contains(string(event.Changes), original.ID) && strings.Contains(string(event.Changes), "Reviewed DNS evidence")
		}
	}
	if !found {
		t.Fatal("missing release details")
	}
}
