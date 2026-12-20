//go:build integration

package identity

import (
	"errors"
	"testing"
	"time"
)

func TestServiceAccountConcurrency(t *testing.T) {
	ctx, s := t.Context(), testStore(t)
	api := NewManagementService(s, nil, nil, time.Hour)
	org, _ := organizationAndMember(t, s)
	admin := groupAdmin(t, s, org.ID, 67)
	type response struct {
		account ServiceAccount
		err     error
	}
	results := make(chan response, 2)
	const key = "33333333-3333-4333-8333-333333333333"
	for range 2 {
		go func() {
			a, err := api.CreateServiceAccount(ctx, admin, org.ID, "Inventory", key)
			results <- response{a, err}
		}()
	}
	a, b := <-results, <-results
	if a.err != nil || b.err != nil || a.account != b.account || a.account.ID == "" || a.account.ID == key {
		t.Fatalf("parallel creation: %+v %+v", a, b)
	}
	id := a.account.ID
	for _, name := range []string{"East", "West"} {
		go func() {
			v, err := api.UpdateServiceAccount(ctx, admin, org.ID, id, ServiceAccountChange{DisplayName: &name, ExpectedRevision: 1})
			results <- response{v, err}
		}()
	}
	a, b = <-results, <-results
	if a.err != nil {
		a, b = b, a
	}
	if a.err != nil || !errors.Is(b.err, ErrConflict) || a.account.Revision != 2 || a.account.LifecycleRevision != 1 {
		t.Fatalf("parallel edits: %+v %+v", a, b)
	}
	var events int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM management_events WHERE changes->>'id'=$1
 AND action IN ('serviceAccount.create','serviceAccount.update') AND snapshot->>'targetName' IN ('Inventory','East','West')`, id).Scan(&events); err != nil || events != 2 {
		t.Fatalf("events %d: %v", events, err)
	}
	if _, err := api.CreateServiceAccount(ctx, OperatorPrincipal(), org.ID, "Other", key); !errors.Is(err, ErrForbidden) {
		t.Fatal("non-Member administration", err)
	}
	other, _ := organizationAndMember(t, s)
	otherAdmin := groupAdmin(t, s, other.ID, 68)
	foreign, err := api.CreateServiceAccount(ctx, otherAdmin, other.ID, "Inventory", key)
	if err != nil || foreign.ID == id {
		t.Fatal("foreign creation key or display name collision", err)
	}
	if _, err := api.ServiceAccount(ctx, admin, org.ID, foreign.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("foreign subject in local organization", err)
	}
	groupAdmin(t, s, org.ID, 69)
	if err := s.SetAdministrator(ctx, OperatorPrincipal(), org.ID, admin.memberID.String(), false); err != nil {
		t.Fatal(err)
	}
	if _, err := api.CreateServiceAccount(ctx, admin, org.ID, "Inventory", key); err == nil {
		t.Fatal("removed administrator replayed a creation")
	}
}
