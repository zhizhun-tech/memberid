//go:build integration

package identity

import (
	"errors"
	"testing"
)

func TestLogoutDestinationConcurrentEdits(t *testing.T) {
	ctx, store := t.Context(), testStore(t)
	service := NewManagementService(store, nil, nil, 0)
	member, factor := administratorMember(t, store, store.SystemOrganizationID(), 78)
	admin := administratorActor(t, store, member, factor).Principal()
	enabled := true
	in := LogoutDestinationChange{Hostname: "gateway.example.test", Networks: []string{"192.168.10.11"}, Enabled: &enabled}
	rule, err := service.SaveLogoutDestination(ctx, admin, "", in)
	if err != nil {
		t.Fatal(err)
	}
	in.ExpectedRevision = rule.Revision
	done := make(chan error, 2)
	for _, note := range []string{"east", "west"} {
		update := in
		update.Note = note
		go func() {
			_, err := service.SaveLogoutDestination(ctx, admin, rule.ID, update)
			done <- err
		}()
	}
	a, b := <-done, <-done
	if !(a == nil && errors.Is(b, ErrConflict) || b == nil && errors.Is(a, ErrConflict)) {
		t.Fatal(a, b)
	}
	items, err := service.LogoutDestinations(ctx, admin)
	if err != nil || len(items) != 1 || items[0].Revision != 2 || items[0].Note == "" {
		t.Fatal("lost edit", err)
	}
}
