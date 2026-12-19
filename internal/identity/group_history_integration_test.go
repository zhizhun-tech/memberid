//go:build integration

package identity

import (
	"errors"
	"testing"
	"time"
)

func TestGroupHistoryFilters(t *testing.T) {
	ctx, s := t.Context(), testStore(t)
	api := NewManagementService(s, nil, nil, time.Hour)
	org, m := organizationAndMember(t, s)
	other, foreign := organizationAndMember(t, s)
	local := groupAdmin(t, s, org.ID, 71)
	remote := groupAdmin(t, s, other.ID, 72)
	platform := groupAdmin(t, s, s.SystemOrganizationID(), 73)
	create := func(orgID string) MemberGroup {
		t.Helper()
		g, err := api.CreateGroup(ctx, platform, orgID, "Team", "")
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	source, dest, outside := create(org.ID), create(org.ID), create(other.ID)
	edit := func(revision int64, include bool) {
		t.Helper()
		if _, err := api.SetGroupMember(ctx, local, org.ID, source.ID, m.ID, revision, include); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 51 {
		edit(int64(i+1), i%2 == 0)
	}
	edit(52, true)
	change := GroupTransfer{Add: []GroupRevision{{dest.ID, 1}}, Remove: []GroupRevision{{source.ID, 52}}}
	if _, err := api.TransferGroups(ctx, local, org.ID, m.ID, change, false, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := api.TransferGroups(ctx, local, org.ID, m.ID, change, false, nil); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO management_events(actor,organization_id,action,changes)
 SELECT 'operator',$1,'group.update',jsonb_build_object('id',$2::text) FROM generate_series(1,51)`, org.ID, source.ID); err != nil {
		t.Fatal(err)
	}
	history := func(p Principal, filter HistoryFilter, n int) []ManagementEvent {
		t.Helper()
		rows, err := api.History(ctx, p, filter)
		if err != nil || len(rows) != n {
			t.Fatal("history", filter, err, len(rows), n)
		}
		for _, e := range rows {
			if e.GroupID != filter.GroupID || e.OrganizationID != org.ID || e.Actor == "" || e.CreatedAt.IsZero() {
				t.Fatal(e)
			}
		}
		return rows
	}
	filter := HistoryFilter{GroupID: source.ID, MemberID: m.ID, Action: "group.member"}
	first := history(local, filter, 50)
	if first[0].Action != "group.member.remove" {
		t.Fatal(first[0])
	}
	filter.Before = first[49].ID
	tail := history(platform, filter, 2)
	if tail[0].ID >= filter.Before || tail[1].Action != "group.member.add" {
		t.Fatal(tail)
	}
	history(remote, filter, 0)
	history(local, HistoryFilter{GroupID: outside.ID}, 0)
	history(local, HistoryFilter{GroupID: source.ID, MemberID: foreign.ID}, 0)
	history(platform, HistoryFilter{OrganizationID: other.ID, GroupID: source.ID}, 0)
	history(platform, HistoryFilter{GroupID: source.ID, Action: "group.update"}, 0)
	history(local, HistoryFilter{GroupID: dest.ID, MemberID: m.ID, Action: "group.member.add"}, 1)
	history(local, HistoryFilter{GroupID: source.ID, Action: "group.member.remove"}, 26)
	if _, err := api.History(ctx, remote, HistoryFilter{OrganizationID: org.ID, GroupID: source.ID}); !errors.Is(err, ErrForbidden) {
		t.Fatal(err)
	}
}
