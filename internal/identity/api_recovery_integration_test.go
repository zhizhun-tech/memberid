//go:build integration

package identity

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/testdb"
)

func TestAPIResourceRecovery(t *testing.T) {
	ctx, s := t.Context(), testStore(t)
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
	org, _ := organizationAndMember(t, s)
	other, _ := organizationAndMember(t, s)
	admin, foreign := groupAdmin(t, s, org.ID, 44), groupAdmin(t, s, other.ID, 45)
	seedVerifiedDomain(t, s, org.ID, "example.test")
	domains, err := m.Domains(ctx, admin, org.ID)
	if err != nil || len(domains) != 1 {
		t.Fatal(err)
	}
	const uri = "https://api.example.test/orders"
	original, err := m.CreateAPIResource(ctx, admin, org.ID, apiTestIssuer, apiTestInput(uri))
	if err != nil {
		t.Fatal(err)
	}
	r := original
	key := ParseKey[APIResource](r.ID)
	change := func(op string, want error) {
		t.Helper()
		input := APIResourceOperation{Operation: op, ExpectedRevision: r.Revision}
		if _, err := m.ChangeAPIResourceLifecycle(ctx, foreign, org.ID, r.ID, input); !errors.Is(err, ErrForbidden) {
			t.Fatal("cross-organization operation", op, err)
		}
		if _, err := m.ChangeAPIResourceLifecycle(ctx, foreign, other.ID, r.ID, input); !errors.Is(err, ErrNotFound) {
			t.Fatal("moved to another organization", op, err)
		}
		receipt, err := m.ChangeAPIResourceLifecycle(ctx, admin, org.ID, r.ID, input)
		if !errors.Is(err, want) {
			t.Fatal(op, err, want)
		}
		if err != nil {
			return
		}
		if receipt.ID != r.ID || receipt.Revision != r.Revision+1 || receipt.Operation != op {
			t.Fatal(receipt)
		}
		if op == "purge" {
			return
		}
		if _, err := m.ChangeAPIResourceLifecycle(ctx, admin, org.ID, r.ID, input); !errors.Is(err, ErrConflict) {
			t.Fatal("stale revision", err)
		}
		before := r.Enabled
		r, err = m.APIResource(ctx, admin, org.ID, r.ID)
		if err != nil || r.ID != original.ID || r.OwnerOrganizationID != org.ID || !slices.Equal(r.Scopes, original.Scopes) || r.ResourceURI != uri {
			t.Fatal("identity changed", r, err)
		}
		if op == "delete" {
			if r.Enabled || r.RecoverUntil == nil || r.RestoreEnabled == nil || *r.RestoreEnabled != before || receipt.RecoverUntil == nil || !receipt.RecoverUntil.Equal(*r.RecoverUntil) || time.Until(*r.RecoverUntil) < 719*time.Hour || time.Until(*r.RecoverUntil) > 721*time.Hour {
				t.Fatal("invalid deadline or prior state", r)
			}
			if _, err := m.UpdateAPIResource(ctx, admin, org.ID, r.ID, apiTestIssuer, APIResourceChange{ExpectedRevision: r.Revision, Enabled: &before}); !errors.Is(err, ErrConflict) {
				t.Fatal("edited recycled API", err)
			}
			if _, err := m.CreateAPIResource(ctx, admin, org.ID, apiTestIssuer, apiTestInput(uri)); !errors.Is(err, ErrConflict) {
				t.Fatal("released reserved URI", err)
			}
			if result, err := m.ChangeDomain(ctx, admin, org.ID, domains[0].ID, "remove"); err != nil || result.Outcome != "inUse" {
				t.Fatal(result, err)
			}
		} else if r.RecoverUntil != nil || r.RestoreEnabled != nil {
			t.Fatal("still deleted")
		}
	}
	change("purge", ErrConflict)
	change("delete", nil)
	change("delete", ErrConflict)
	if _, err = s.pool.Exec(ctx, "UPDATE oauth_api_resources SET recover_until=clock_timestamp()+interval '10 seconds' WHERE id=$1", key); err != nil {
		t.Fatal(err)
	}
	change("restore", nil)
	if !r.Enabled {
		t.Fatal("lost enabled state")
	}
	off := false
	r, err = m.UpdateAPIResource(ctx, admin, org.ID, r.ID, apiTestIssuer, APIResourceChange{ExpectedRevision: r.Revision, Enabled: &off})
	if err != nil {
		t.Fatal(err)
	}
	change("delete", nil)
	change("restore", nil)
	if r.Enabled {
		t.Fatal("restored a disabled API as enabled")
	}
	change("delete", nil)
	if _, err = s.pool.Exec(ctx, "UPDATE oauth_api_resources SET recover_until=clock_timestamp() WHERE id=$1", key); err != nil {
		t.Fatal(err)
	}
	change("restore", ErrConflict)
	// A failed audit write must roll back the purge and all released names.
	if _, err = s.pool.Exec(ctx, `ALTER TABLE management_events ADD CONSTRAINT simulate_audit_failure
 CHECK (action <> 'oauth.resource.expire') NOT VALID`); err != nil {
		t.Fatal(err)
	}
	if err = management.ExpireDeletedAPIResources(ctx); err == nil {
		t.Fatal("expected cleanup failure")
	}
	if _, err = m.CreateAPIResource(ctx, admin, org.ID, apiTestIssuer, apiTestInput(uri)); !errors.Is(err, ErrConflict) {
		t.Fatal("failed cleanup lost a reservation", err)
	}
	if _, err = s.pool.Exec(ctx, "ALTER TABLE management_events DROP CONSTRAINT simulate_audit_failure"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	for range 2 {
		go func() { done <- management.ExpireDeletedAPIResources(ctx) }()
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if err := management.ExpireDeletedAPIResources(ctx); err != nil {
		t.Fatal(err)
	}
	change("restore", ErrNotFound)
	if rows, err := m.APIResources(ctx, admin, org.ID); err != nil || len(rows) != 0 {
		t.Fatal("purged resource in list", rows, err)
	}
	var retired bool
	if err := s.pool.QueryRow(ctx, `SELECT k.retired AND r.scopes='[]' AND r.resource_uri='api://'||r.id::text
 AND NOT EXISTS(SELECT FROM oauth_api_scope_identities i WHERE i.resource_id=r.id AND NOT i.retired)
 FROM resource_ids k JOIN oauth_api_resources r USING(id) WHERE r.id=$1`, key).Scan(&retired); err != nil || !retired {
		t.Fatal("purge did not retire identifiers", err)
	}
	history, err := s.ManagementEvents(ctx, org.ID, "", 0)
	if err != nil || len(history) == 0 || history[0].Action != "oauth.resource.expire" || history[0].Actor != "memberid-management" {
		t.Fatal("missing automatic audit", err)
	}
	if result, err := m.ChangeDomain(ctx, admin, org.ID, domains[0].ID, "remove"); err != nil || result.Outcome != "removed" {
		t.Fatal(result, err)
	}
	seedVerifiedDomain(t, s, other.ID, "example.test")
	replacement, err := m.CreateAPIResource(ctx, foreign, other.ID, apiTestIssuer, apiTestInput(uri))
	if err != nil || replacement.ID == r.ID || replacement.Scopes[0].ID == r.Scopes[0].ID || replacement.OwnerOrganizationID != other.ID {
		t.Fatal("released name carried authority", err)
	}
}

func TestAPIResourceRecoveryRace(t *testing.T) {
	ctx, s := t.Context(), testStore(t)
	m := NewManagementService(s, nil, nil, 0)
	org, _ := organizationAndMember(t, s)
	admin := groupAdmin(t, s, org.ID, 46)
	seedVerifiedDomain(t, s, org.ID, "example.test")
	const uri = "https://api.example.test/orders"
	r, err := m.CreateAPIResource(ctx, admin, org.ID, apiTestIssuer, apiTestInput(uri))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.ChangeAPIResourceLifecycle(ctx, admin, org.ID, r.ID, APIResourceOperation{"delete", 1}); err != nil {
		t.Fatal(err)
	}
	domains, err := m.Domains(ctx, admin, org.ID)
	if err != nil || len(domains) != 1 {
		t.Fatal(err)
	}
	restore, purge, claim := make(chan error, 1), make(chan error, 1), make(chan error, 1)
	run := func(operation string, result chan error) {
		_, err := m.ChangeAPIResourceLifecycle(ctx, admin, org.ID, r.ID, APIResourceOperation{operation, 2})
		result <- err
	}
	go run("restore", restore)
	go run("purge", purge)
	go func() {
		_, err := m.CreateAPIResource(ctx, admin, org.ID, apiTestIssuer, apiTestInput(uri))
		claim <- err
	}()
	result, err := m.ChangeDomain(ctx, admin, org.ID, domains[0].ID, "remove")
	restored, purged, claimed := <-restore, <-purge, <-claim
	if err != nil || (restored == nil) == (purged == nil) {
		t.Fatal("inconsistent race", restored, purged, claimed, err)
	}
	rows, err := m.APIResources(ctx, admin, org.ID)
	if err != nil || len(rows) > 1 {
		t.Fatal(rows, err)
	}
	if restored == nil {
		if !errors.Is(purged, ErrConflict) || !errors.Is(claimed, ErrConflict) || result.Outcome != "inUse" || len(rows) != 1 || rows[0].ID != r.ID {
			t.Fatal("restore lost its reservation", purged, claimed, result)
		}
	} else if !errors.Is(restored, ErrNotFound) || claimed == nil && (len(rows) != 1 || rows[0].ID == r.ID || result.Outcome == "removed") || claimed != nil && (!errors.Is(claimed, ErrConflict) && !errors.Is(claimed, ErrVerifiedDomainRequired) || len(rows) != 0) {
		t.Fatal("incorrect state after purge", restored, claimed, result, rows)
	}
}
