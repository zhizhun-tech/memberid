//go:build integration

package identity

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
)

func TestOrganizationDomains(t *testing.T) {
	s, ctx := testStore(t), t.Context()
	m := NewManagementService(s, nil, nil, 0)
	org, _ := organizationAndMember(t, s)
	other, _ := organizationAndMember(t, s)
	admin := groupAdmin(t, s, org.ID, 41)
	platform := groupAdmin(t, s, s.SystemOrganizationID(), 42)
	foreign := groupAdmin(t, s, other.ID, 43)
	start := func(owner, name string) OrganizationDomain {
		t.Helper()
		d, err := m.StartDomain(ctx, platform, owner, name)
		if err != nil || d.Verified || d.ExpiresAt == nil || d.TXTValue == "" || d.TXTName != "_memberid."+d.Name {
			t.Fatal("start", err)
		}
		return d
	}
	change := func(owner string, d OrganizationDomain, operation, want string) DomainResult {
		t.Helper()
		result, err := m.ChangeDomain(ctx, platform, owner, d.ID, operation)
		if err != nil || result.Outcome != want {
			t.Fatal(d.Name, operation, result, err)
		}
		return result
	}
	d := start(org.ID, "Example.TEST.")
	if _, err := m.CreateAPIResource(ctx, admin, org.ID, apiTestIssuer, apiTestInput("https://orders.example.test")); !errors.Is(err, ErrVerifiedDomainRequired) {
		t.Fatal("pending domain allowed a registration", err)
	}
	if d.Name != "example.test" {
		t.Fatal(d.Name)
	}
	if _, err := m.StartDomain(ctx, admin, org.ID, d.Name); !errors.Is(err, ErrConflict) {
		t.Fatal("duplicate claim", err)
	}
	if _, err := m.Domains(ctx, foreign, org.ID); !errors.Is(err, ErrForbidden) {
		t.Fatal("foreign read", err)
	}
	if _, err := m.ChangeDomain(ctx, foreign, org.ID, d.ID, "verify"); !errors.Is(err, ErrForbidden) {
		t.Fatal("foreign verify", err)
	}
	if _, err := m.ChangeDomain(ctx, foreign, other.ID, d.ID, "discard"); !errors.Is(err, ErrNotFound) {
		t.Fatal("wrong organization", err)
	}
	if list, err := m.Domains(ctx, admin, org.ID); err != nil || len(list) != 1 || list[0].TXTValue != d.TXTValue {
		t.Fatal("owner read", err)
	}
	second := start(other.ID, d.Name)
	var answers []string
	var failure error
	m.lookupTXT = func(_ context.Context, fqdn string) ([]string, error) {
		if !strings.HasPrefix(fqdn, "_memberid.") || !strings.HasSuffix(fqdn, ".") {
			t.Errorf("relative or unexpected DNS query %s", fqdn)
		}
		return answers, failure
	}
	failure = &net.DNSError{IsNotFound: true}
	change(org.ID, d, "verify", "missing")
	failure = &net.DNSError{IsTimeout: true}
	change(org.ID, d, "verify", "unavailable")
	failure = nil
	answers = []string{d.TXTValue}
	change(other.ID, second, "verify", "missing")
	answers = append(answers, second.TXTValue)
	outcomes := make(chan string, 2)
	for _, entry := range []struct {
		p         Principal
		owner, id string
	}{{admin, org.ID, d.ID}, {foreign, other.ID, second.ID}} {
		go func() {
			out, err := m.ChangeDomain(ctx, entry.p, entry.owner, entry.id, "verify")
			if err != nil {
				t.Error(err)
			}
			outcomes <- out.Outcome
		}()
	}
	both := []string{<-outcomes, <-outcomes}
	slices.Sort(both)
	if !slices.Equal(both, []string{"conflict", "verified"}) {
		t.Fatal("concurrent verification", both)
	}
	list, err := m.Domains(ctx, platform, org.ID)
	if err != nil || len(list) != 1 {
		t.Fatal(err)
	}
	if !list[0].Verified {
		org, other = other, org
		d, second = second, d
	}
	input := apiTestInput("https://orders.example.test/v1")
	firstAPI, err := m.CreateAPIResource(ctx, platform, org.ID, apiTestIssuer, input)
	if err != nil {
		t.Fatal(err)
	}
	detach := func(owner string, api APIResource) {
		t.Helper()
		if _, err := m.UpdateAPIResource(ctx, platform, owner, api.ID, apiTestIssuer,
			APIResourceChange{ExpectedRevision: api.Revision, CustomURIs: []string{}}); err != nil {
			t.Fatal(err)
		}
	}
	detach(org.ID, firstAPI)
	change(org.ID, d, "remove", "removed")
	change(other.ID, second, "verify", "expired")
	change(other.ID, second, "discard", "removed")
	second = start(other.ID, d.Name)
	change(other.ID, second, "verify", "missing")
	if _, err := m.CreateAPIResource(ctx, platform, other.ID, apiTestIssuer, input); !errors.Is(err, ErrVerifiedDomainRequired) {
		t.Fatal("old TXT proof authorized a new owner", err)
	}
	answers = []string{second.TXTValue}
	change(other.ID, second, "verify", "verified")
	secondAPI, err := m.CreateAPIResource(ctx, platform, other.ID, apiTestIssuer, input)
	if err != nil || secondAPI.ID == firstAPI.ID || secondAPI.Scopes[0].ID == firstAPI.Scopes[0].ID {
		t.Fatal("expected an independent registration after verification", err)
	}
	detach(other.ID, secondAPI)
	change(other.ID, second, "remove", "removed")
	renewed := start(org.ID, d.Name)
	if renewed.ID == d.ID || renewed.TXTValue == d.TXTValue {
		t.Fatal("reused a challenge")
	}
	change(org.ID, renewed, "verify", "missing")
	answers = []string{renewed.TXTValue}
	change(org.ID, renewed, "verify", "verified")
	check := func(owner, name, want string) {
		t.Helper()
		key, err := verifiedDomainForHost(ctx, s.pool, owner, name)
		if err != nil || key == nil && want != "" || key != nil && key.String() != want {
			t.Fatal(name, key, err)
		}
	}
	check(org.ID, "api.EXAMPLE.test.", renewed.ID)
	check(org.ID, "notexample.test", "")
	check(other.ID, "api.example.test", "")
	child := start(other.ID, "team.example.test")
	answers = []string{child.TXTValue}
	change(other.ID, child, "verify", "verified")
	check(org.ID, "orders.team.example.test", "")
	check(other.ID, "orders.team.example.test", child.ID)
	check(org.ID, "other.example.test", renewed.ID)
	for _, host := range []string{"notexample.test", "orders.team.example.test", "a..example.test", "127.0.0.1"} {
		if _, err := m.CreateAPIResource(ctx, platform, org.ID, apiTestIssuer, apiTestInput("https://"+host)); !errors.Is(err, ErrVerifiedDomainRequired) {
			t.Fatal("expected a verified host for this owner", host, err)
		}
	}
	if _, err := m.CreateAPIResource(ctx, platform, other.ID, apiTestIssuer, apiTestInput("https://orders.team.example.test")); err != nil {
		t.Fatal("delegated child could not register", err)
	}
	api, err := m.CreateAPIResource(ctx, platform, org.ID, apiTestIssuer, apiTestInput("https://orders.api.example.test/v1"))
	if err != nil {
		t.Fatal(err)
	}
	off := false
	if _, err := m.UpdateAPIResource(ctx, platform, org.ID, api.ID, apiTestIssuer, APIResourceChange{ExpectedRevision: api.Revision, Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	conflict := start(other.ID, "api.example.test")
	answers = []string{conflict.TXTValue}
	change(other.ID, conflict, "verify", "conflict")
	if blocked := change(org.ID, renewed, "remove", "inUse"); !slices.Equal(blocked.References, []string{api.ResourceURI}) {
		t.Fatal(blocked)
	}
	change(other.ID, conflict, "discard", "removed")
	check(org.ID, "orders.api.example.test", renewed.ID)
	list, err = m.Domains(ctx, platform, org.ID)
	if err != nil || len(list) != 1 || !list[0].Verified || list[0].TXTValue != "" || list[0].ExpiresAt != nil {
		t.Fatal("verified record", err)
	}
	events, err := s.ManagementEvents(ctx, org.ID, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range events {
		if strings.Contains(string(event.Changes), "memberid-verification=") {
			t.Fatal("challenge in audit history")
		}
		if event.Action == "domain.verify" && event.Snapshot.TargetName == renewed.Name {
			found = true
		}
	}
	if !found {
		t.Fatal("missing verification audit event")
	}
}

func TestOrganizationDomainConcurrentRegistration(t *testing.T) {
	s, ctx := testStore(t), t.Context()
	m := NewManagementService(s, nil, nil, 0)
	org, _ := organizationAndMember(t, s)
	admin := groupAdmin(t, s, org.ID, 45)
	seedVerifiedDomain(t, s, org.ID, "example.test")
	domains, err := m.Domains(ctx, admin, org.ID)
	if err != nil || len(domains) != 1 {
		t.Fatal(err, domains)
	}
	uri := "https://Api.EXAMPLE.test:8443/reports"
	done := make(chan error, 1)
	go func() {
		_, err := m.CreateAPIResource(ctx, admin, org.ID, apiTestIssuer, apiTestInput(uri))
		done <- err
	}()
	result, removal := m.ChangeDomain(ctx, admin, org.ID, domains[0].ID, "remove")
	registration := <-done
	items, err := m.APIResources(ctx, admin, org.ID)
	if removal != nil || err != nil {
		t.Fatal(removal, err)
	}
	switch result.Outcome {
	case "inUse":
		if registration != nil || !slices.Equal(result.References, []string{uri}) || len(items) != 1 || items[0].ResourceURI != uri {
			t.Fatal("missing reservation", registration, result, items)
		}
	case "removed":
		if !errors.Is(registration, ErrVerifiedDomainRequired) || len(items) != 0 {
			t.Fatal("registration survived domain removal", registration, items)
		}
	default:
		t.Fatal(result)
	}
}

func TestOrganizationDomainSuperseded(t *testing.T) {
	s, ctx := testStore(t), t.Context()
	m := NewManagementService(s, nil, nil, 0)
	org, _ := organizationAndMember(t, s)
	admin := groupAdmin(t, s, org.ID, 44)
	start := func() OrganizationDomain {
		d, err := m.StartDomain(ctx, admin, org.ID, "example.test")
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	d := start()
	var next OrganizationDomain
	m.lookupTXT = func(context.Context, string) ([]string, error) {
		if _, err := m.ChangeDomain(ctx, admin, org.ID, d.ID, "discard"); err != nil {
			t.Fatal(err)
		}
		next = start()
		return []string{d.TXTValue}, nil
	}
	if _, err := m.ChangeDomain(ctx, admin, org.ID, d.ID, "verify"); !errors.Is(err, ErrNotFound) {
		t.Fatal("stale proof", err)
	}
	m.lookupTXT = func(context.Context, string) ([]string, error) {
		_, err := s.pool.Exec(ctx, "UPDATE organization_domains SET expires_at=now() WHERE id=$1", ParseKey[OrganizationDomain](next.ID))
		return []string{next.TXTValue}, err
	}
	if r, err := m.ChangeDomain(ctx, admin, org.ID, next.ID, "verify"); err != nil || r.Outcome != "expired" {
		t.Fatal("expiry during lookup", r, err)
	}
	if r, err := m.Domains(ctx, admin, org.ID); err != nil || len(r) != 1 || r[0].Verified {
		t.Fatal("expired challenge changed ownership", err)
	}
}
