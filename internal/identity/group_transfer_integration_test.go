//go:build integration

package identity

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestGroupTransferBoundaries(t *testing.T) {
	ctx, s := t.Context(), testStore(t)
	api := NewManagementService(s, nil, nil, time.Hour)
	org, m := organizationAndMember(t, s)
	other, foreign := organizationAndMember(t, s)
	admin := groupAdmin(t, s, org.ID, 68)
	operator := groupAdmin(t, s, s.SystemOrganizationID(), 69)
	create := func(orgID string) GroupRevision {
		t.Helper()
		g, err := api.CreateGroup(ctx, operator, orgID, "Team", "")
		if err != nil {
			t.Fatal(err)
		}
		return GroupRevision{g.ID, g.Revision}
	}
	east, west, outside := create(org.ID), create(org.ID), create(other.ID)
	if _, err := api.SetGroupMember(ctx, admin, org.ID, east.ID, m.ID, 1, true); err != nil {
		t.Fatal(err)
	}
	east.Revision++
	plan := GroupTransfer{Add: []GroupRevision{west}, Remove: []GroupRevision{east}}
	test := func(p Principal, orgID, member string, change GroupTransfer, want error) {
		t.Helper()
		for _, preview := range []bool{true, false} {
			if _, err := api.TransferGroups(ctx, p, orgID, member, change, preview, nil); !errors.Is(err, want) {
				t.Fatalf("got %v want %v", err, want)
			}
		}
	}
	test(admin, other.ID, foreign.ID, plan, ErrForbidden)
	test(operator, org.ID, foreign.ID, plan, ErrNotFound)
	test(operator, org.ID, m.ID, GroupTransfer{Add: []GroupRevision{west, outside}}, ErrNotFound)
	test(admin, org.ID, m.ID, GroupTransfer{Add: plan.Add, Remove: plan.Add}, ErrInvalid)
	test(admin, org.ID, m.ID, GroupTransfer{Add: plan.Add, Remove: []GroupRevision{{east.ID, 1}}}, ErrConflict)
	test(admin, org.ID, m.ID, GroupTransfer{Add: plan.Remove, Remove: plan.Add}, nil)
	assertRoster := func(want string) {
		t.Helper()
		items, err := api.GroupsForMember(ctx, admin, org.ID, m.ID, false, "", "", 50)
		if err != nil || len(items.Items) != 1 || items.Items[0].ID != want {
			t.Fatal(items, err)
		}
	}
	history := func(want int) {
		t.Helper()
		events, err := s.ManagementEvents(ctx, org.ID, m.ID, 0)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, e := range events {
			if e.Action != "group.member.add" && e.Action != "group.member.remove" {
				continue
			}
			n++
			if n < want {
				var event struct {
					Transfer GroupTransfer `json:"transfer"`
				}
				if err := json.Unmarshal(e.Changes, &event); err != nil || len(event.Transfer.Add) != 1 || len(event.Transfer.Remove) != 1 || event.Transfer.Add[0] != west || event.Transfer.Remove[0] != east || e.Actor == "" {
					t.Fatal(e, err)
				}
			}
		}
		if n != want {
			t.Fatal("unexpected membership history", n)
		}
	}
	// Fail after the destination and its audit row have been written.
	if _, err := s.pool.Exec(ctx, `ALTER TABLE management_events ADD CONSTRAINT reject_removal CHECK (action<>'group.member.remove')`); err != nil {
		t.Fatal(err)
	}
	if _, err := api.TransferGroups(ctx, admin, org.ID, m.ID, plan, false, nil); err == nil {
		t.Fatal("expected write failure")
	}
	assertRoster(east.ID)
	history(1)
	if _, err := s.pool.Exec(ctx, "ALTER TABLE management_events DROP CONSTRAINT reject_removal"); err != nil {
		t.Fatal(err)
	}
	transfer := make(chan error, 1)
	edit := make(chan error, 1)
	go func() { _, err := api.TransferGroups(ctx, admin, org.ID, m.ID, plan, false, nil); transfer <- err }()
	go func() { _, err := api.UpdateGroup(ctx, admin, org.ID, west.ID, 1, "Edit", ""); edit <- err }()
	// Read both groups in a single snapshot while the two writers race.
	for range 5 {
		page, err := api.GroupsForMember(ctx, admin, org.ID, m.ID, false, "", "", 50)
		if err != nil || len(page.Items) != 1 || page.Items[0].ID != east.ID && page.Items[0].ID != west.ID {
			t.Fatal(page, err)
		}
	}
	a, b := <-transfer, <-edit
	if a != nil {
		if !errors.Is(a, ErrConflict) || b != nil {
			t.Fatal(a, b)
		}
		assertRoster(east.ID)
		history(1)
		west.Revision++
		plan.Add[0] = west
		if _, err := api.TransferGroups(ctx, admin, org.ID, m.ID, plan, false, nil); err != nil {
			t.Fatal(err)
		}
	} else if !errors.Is(b, ErrConflict) {
		t.Fatal(a, b)
	}
	assertRoster(west.ID)
	history(3)
}
