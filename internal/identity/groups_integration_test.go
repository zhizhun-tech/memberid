//go:build integration

package identity

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/testdb"
)

func groupAdmin(t *testing.T, s *Store, org string, n int) Principal {
	t.Helper()
	m, f := administratorMember(t, s, org, n)
	return administratorActor(t, s, m, f).Principal()
}

func TestGroupMembershipBoundaries(t *testing.T) {
	ctx, s := t.Context(), testStore(t)
	api := NewManagementService(s, nil, nil, time.Hour)
	org, person := organizationAndMember(t, s)
	other, foreign := organizationAndMember(t, s)
	local := groupAdmin(t, s, org.ID, 41)
	platform := groupAdmin(t, s, s.SystemOrganizationID(), 42)
	if _, err := api.CreateGroup(ctx, platform, s.SystemOrganizationID(), "Operations", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := api.CreateGroup(ctx, local, other.ID, "Foreign", ""); !errors.Is(err, ErrForbidden) {
		t.Fatal(err)
	}
	g, err := api.CreateGroup(ctx, local, org.ID, "On call", "West")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = api.Group(ctx, platform, other.ID, g.ID, "", 1); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, err = api.SetGroupMember(ctx, platform, org.ID, g.ID, foreign.ID, 1, true); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, err = s.pool.Exec(ctx, "INSERT INTO member_group_memberships VALUES($1,$2,$3)", org.ID, g.ID, foreign.ID); !errors.Is(storageError(err), ErrInvalid) {
		t.Fatal("foreign Member accepted", err)
	}
	if _, err = api.SetGroupMember(ctx, local, org.ID, g.ID, person.ID, 1, true); err != nil {
		t.Fatal(err)
	}
	if _, err = api.SetGroupMember(ctx, platform, org.ID, g.ID, person.ID, 2, true); err != nil {
		t.Fatal(err)
	}
	if page, err := api.GroupsForMember(ctx, platform, org.ID, person.ID, false, g.ID, "", 1); err != nil || len(page.Items) != 1 || page.Items[0].ID != g.ID {
		t.Fatal(page, err)
	}
	if _, err = api.SetGroupMember(ctx, local, org.ID, g.ID, person.ID, 2, false); err != nil {
		t.Fatal(err)
	}
	if err = api.DeleteGroup(ctx, platform, org.ID, g.ID, 1, 0, ""); !errors.Is(err, ErrConflict) {
		t.Fatal("stale size-matched deletion", err)
	}
	if _, err = api.UpdateGroup(ctx, local, org.ID, g.ID, 3, "Renamed", ""); err != nil {
		t.Fatal(err)
	}
	if err = api.DeleteGroup(ctx, platform, org.ID, g.ID, 4, 0, ""); err != nil {
		t.Fatal(err)
	}
	if _, err = s.pool.Exec(ctx, "INSERT INTO member_groups(id,organization_id,display_name) VALUES($1,$2,'Reused')", g.ID, org.ID); !errors.Is(storageError(err), ErrConflict) {
		t.Fatal("reassigned retired group", err)
	}
	events, err := s.ManagementEvents(ctx, org.ID, "", 0)
	if err != nil || len(events) < 5 {
		t.Fatal(len(events), err)
	}
	for i, want := range []string{"group.delete", "group.update", "group.member.remove", "group.member.add", "group.create"} {
		e := events[i]
		if e.Action != want || e.Snapshot.TargetName == "" || e.Actor == "" || e.OrganizationID != org.ID || (i == 2 || i == 3) && e.MemberID != person.ID {
			t.Fatalf("audit %d: %+v", i, e)
		}
	}
	if events[1].Snapshot.TargetName != "Renamed" || events[4].Snapshot.TargetName != "On call" {
		t.Fatal("historical names changed")
	}
}

func TestGroupPagesAndEligibility(t *testing.T) {
	ctx, s := t.Context(), testStore(t)
	api := NewManagementService(s, nil, nil, time.Hour)
	org, person := organizationAndMember(t, s)
	p := groupAdmin(t, s, org.ID, 46)
	second, err := s.CreateMember(ctx, OperatorPrincipal(), org.ID, person.DisplayName)
	if err != nil {
		t.Fatal(err)
	}
	boundPhone(t, s, org.ID, person.ID, "+12025550102")
	if _, err = s.SetManualBlock(ctx, OperatorPrincipal(), org.ID, person.ID, true); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		g, err := api.CreateGroup(ctx, p, org.ID, "Testers", "")
		if err != nil {
			t.Fatal(err)
		}
		for i, m := range []Member{person, second} {
			if _, err = api.SetGroupMember(ctx, p, org.ID, g.ID, m.ID, int64(i+1), true); err != nil {
				t.Fatal(err)
			}
		}
	}
	if ids, err := s.EligibleMemberIDs(ctx, org.ID, []string{person.ID, second.ID}); err != nil || len(ids) != 0 {
		t.Fatal("blocked or unbound Member gained eligibility", ids, err)
	}
	first, err := api.Groups(ctx, p, org.ID, "test", "", 1)
	if err != nil || len(first.Items) != 1 || first.NextAfter != first.Items[0].ID {
		t.Fatal(first, err)
	}
	next, err := api.Groups(ctx, p, org.ID, "test", first.NextAfter, 1)
	if err != nil || len(next.Items) != 1 || next.Items[0].ID <= first.NextAfter || next.NextAfter != "" {
		t.Fatal(next, err)
	}
	for _, cursor := range []string{"", first.NextAfter} {
		page, err := api.GroupsForMember(ctx, p, org.ID, person.ID, false, "TEST", cursor, 1)
		if err != nil || len(page.Items) != 1 || page.Items[0].Revision != 3 ||
			cursor == "" && page.NextAfter != first.NextAfter ||
			cursor != "" && (page.NextAfter != "" || page.Items[0].ID != next.Items[0].ID) {
			t.Fatal("unexpected membership page", page, err)
		}
	}
	if err = api.DeleteGroup(ctx, p, org.ID, first.Items[0].ID, 3, 2, ""); err != nil {
		t.Fatal(err)
	}
	remaining := next.Items[0].ID
	if candidates, err := api.GroupRoster(ctx, p, org.ID, remaining, "", "", 1, true); err != nil || len(candidates.Items) != 1 || candidates.NextAfter != "" || candidates.Items[0].ID == person.ID || candidates.Items[0].ID == second.ID {
		t.Fatal("picker included an assigned Member", candidates, err)
	}
	a, err := api.Group(ctx, p, org.ID, remaining, "", 1)
	if err != nil || a.MemberCount != 2 || len(a.Members.Items) != 1 || a.Members.NextAfter != a.Members.Items[0].ID {
		t.Fatal(a, err)
	}
	b, err := api.Group(ctx, p, org.ID, remaining, a.Members.NextAfter, 1)
	if err != nil || len(b.Members.Items) != 1 || b.Members.Items[0].ID <= a.Members.NextAfter || b.Members.NextAfter != "" {
		t.Fatal(b, err)
	}
}

func TestGroupRosterBatch(t *testing.T) {
	ctx, s := t.Context(), testStore(t)
	api := NewManagementService(s, nil, nil, time.Hour)
	org, m := organizationAndMember(t, s)
	_, foreign := organizationAndMember(t, s)
	p := groupAdmin(t, s, org.ID, 75)
	g, err := api.CreateGroup(ctx, p, org.ID, "Readers", "")
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{m.ID}
	for range 50 {
		other, err := s.CreateMember(ctx, OperatorPrincipal(), org.ID, "Reader")
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, other.ID)
	}
	change := func(revision int64, add, remove []string, want error) GroupRosterResult {
		t.Helper()
		got, err := api.ChangeGroupMembers(ctx, p, org.ID, g.ID, GroupRosterChange{Revision: revision, Add: add, Remove: remove})
		if !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
		return got
	}
	change(1, ids, nil, ErrInvalid)
	change(1, ids[:2], ids[:1], ErrInvalid)
	change(1, ids[:2], []string{foreign.ID}, ErrNotFound)
	r := change(1, append(ids[:50:50], m.ID), nil, nil)
	if len(r.Added) != 50 || r.Group.MemberCount != 50 || r.Group.Revision != 2 {
		t.Fatal(r)
	}
	change(1, nil, ids[:2], ErrConflict)
	r = change(2, ids[49:], ids[:2], nil)
	if len(r.Added) != 1 || len(r.Removed) != 2 || len(r.Unchanged) != 1 || r.Group.MemberCount != 49 || r.Group.Revision != 3 {
		t.Fatal(r)
	}
	r = change(3, ids[49:], ids[:2], nil)
	if r.Group.Revision != 3 || len(r.Unchanged) != 4 {
		t.Fatal(r)
	}
	groupAdmin(t, s, org.ID, 76)
	if err := s.SetAdministrator(ctx, OperatorPrincipal(), org.ID, p.memberID.String(), false); err != nil {
		t.Fatal(err)
	}
	change(3, ids[:2], nil, ErrForbidden)
	events, err := s.ManagementEvents(ctx, org.ID, m.ID, 0)
	if err != nil || len(events) < 2 || events[0].Action != "group.member.remove" || events[1].Action != "group.member.add" {
		t.Fatal(events, err)
	}
	for _, e := range events[2:] {
		if strings.HasPrefix(e.Action, "group.member.") {
			t.Fatal("extra membership event", e)
		}
	}
}

func TestGroupConcurrentChanges(t *testing.T) {
	ctx, s := t.Context(), testStore(t)
	api := NewManagementService(s, nil, nil, time.Hour)
	org, m := organizationAndMember(t, s)
	p := groupAdmin(t, s, org.ID, 44)
	g, err := api.CreateGroup(ctx, p, org.ID, "Launch", "")
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	go func() { _, err := api.SetGroupMember(ctx, p, org.ID, g.ID, m.ID, 1, true); results <- err }()
	go func() { _, err := api.UpdateGroup(ctx, p, org.ID, g.ID, 1, "Edit", ""); results <- err }()
	a, b := <-results, <-results
	if a != nil {
		a, b = b, a
	}
	if a != nil || !errors.Is(b, ErrConflict) {
		t.Fatal(a, b)
	}
	detail, err := api.Group(ctx, p, org.ID, g.ID, "", 10)
	if err != nil || detail.Revision != 2 || (detail.DisplayName == "Edit") == (detail.MemberCount == 1) {
		t.Fatal(detail, err)
	}
}

func TestSAMLConcurrentAdmissionEdits(t *testing.T) {
	ctx, s := t.Context(), testStore(t)
	api := NewManagementService(s, nil, nil, time.Hour)
	org, m := organizationAndMember(t, s)
	admin := groupAdmin(t, s, org.ID, 46)
	sp := nameIDProvider(t, s, org.ID, "concurrent", "")
	results := make(chan error, 2)
	for _, members := range [][]string{{}, {m.ID}} {
		go func() {
			_, err := api.ApplicationAdmission(ctx, admin, "saml", org.ID, sp.ID, &AdmissionChange{Mode: "selected", Revision: 1, MemberIDs: members, GroupIDs: []string{}})
			results <- err
		}()
	}
	a, b := <-results, <-results
	if a != nil {
		a, b = b, a
	}
	if a != nil || !errors.Is(b, ErrConflict) {
		t.Fatal(a, b)
	}
	current, err := api.ApplicationAdmission(ctx, admin, "saml", org.ID, sp.ID, nil)
	if err != nil || current.Revision != 2 || current.Mode != "selected" {
		t.Fatal(current, err)
	}
}

func TestGroupsEvidenceUpgradeConflict(t *testing.T) {
	ctx, dsn := t.Context(), schema53Database(t)
	db := recoveryConnection(t, dsn)
	var conflicting []string
	if err := db.QueryRow(ctx, `WITH org AS (INSERT INTO organizations(id,name) VALUES(gen_random_uuid(),'Example') RETURNING id),
 clients AS (INSERT INTO oidc_clients(client_id,display_name,enabled,system,revision,registration,owner_organization_id,login_organization_id)
 SELECT gen_random_uuid(),'Conflicting',enabled,false,1,'{"subjectKind":"member","redirect_uris":["https://example.test/callback"],"evidenceScope":"groups","evidenceAudience":"https://example.test/api"}',org.id,org.id
 FROM org CROSS JOIN (VALUES (true),(false)) AS flags(enabled) RETURNING client_id)
 SELECT array_agg(client_id::text) FROM clients`).Scan(&conflicting); err != nil || len(conflicting) != 2 {
		t.Fatal(err)
	}
	closeUpgradeFixture(t, db)
	assertConflict := func(err error) {
		t.Helper()
		for _, part := range append(conflicting, "groups", "evidenceScope", "existing version", "consumers", "retry") {
			if err == nil || !strings.Contains(err.Error(), part) {
				t.Fatal("incomplete remediation", err)
			}
		}
	}
	_, err := InspectDatabase(ctx, dsn)
	assertConflict(err)
	_, err = UpgradeDatabase(ctx, dsn, syntheticBackup)
	assertConflict(err)
	db = recoveryConnection(t, dsn)
	var unchanged bool
	if err := db.QueryRow(ctx, `SELECT version=53 AND to_regclass('member_groups') IS NULL AND
 (SELECT count(*) FROM oidc_clients WHERE registration->>'evidenceScope'='groups')=2 FROM memberid_schema`).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("partial upgrade", err)
	}
	if _, err := db.Exec(ctx, `UPDATE oidc_clients SET registration=jsonb_set(registration,'{evidenceScope}','"custom:groups"')`); err != nil {
		t.Fatal(err)
	}
	closeUpgradeFixture(t, db)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil {
		t.Fatal(err)
	}
}

func TestGroupUpgradeAndRecovery(t *testing.T) {
	ctx, dsn := t.Context(), schema53Database(t)
	source := recoveryConnection(t, dsn)
	var org, member string
	if err := source.QueryRow(ctx, `WITH org AS (INSERT INTO organizations(id,name) VALUES(gen_random_uuid(),'Original') RETURNING id)
 INSERT INTO members(id,organization_id,display_name) SELECT gen_random_uuid(),id,'Member' FROM org RETURNING organization_id,id`).Scan(&org, &member); err != nil {
		t.Fatal(err)
	}
	var client string
	if err := source.QueryRow(ctx, `INSERT INTO oidc_clients(client_id,display_name,enabled,system,revision,registration,owner_organization_id,login_organization_id)
 VALUES(gen_random_uuid(),'Existing',true,false,1,'{"subjectKind":"member","redirect_uris":["https://example.test/callback"]}',$1,$1)
 RETURNING client_id`, org).Scan(&client); err != nil {
		t.Fatal(err)
	}
	var sp string
	if err := source.QueryRow(ctx, "INSERT INTO saml_service_providers(id,entity_id,organization_id,revision,login_revision,data) VALUES(gen_random_uuid(),'urn:existing',$1,1,1,'{\"enabled\":true}') RETURNING id", org).Scan(&sp); err != nil {
		t.Fatal(err)
	}
	closeUpgradeFixture(t, source)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil {
		t.Fatal(err)
	}
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	api := NewManagementService(s, nil, nil, time.Hour)
	p := groupAdmin(t, s, org, 45)
	if v, err := api.OIDCGroupVisibility(ctx, p, org, client, nil); err != nil || len(v.Groups) != 0 || v.Revision != 1 {
		t.Fatal(v, err)
	}
	if before, err := api.ApplicationAdmission(ctx, p, "saml", org, sp, nil); err != nil || before.Mode != "all" || before.Revision != 1 {
		t.Fatal(before, err)
	}
	if before, err := api.ApplicationAdmission(ctx, p, "oidc", org, client, nil); err != nil || before.Mode != "all" || before.Revision != 1 {
		t.Fatal(before, err)
	}
	if err := CheckMemberAdmission(ctx, s.pool, org, client, member, 0); err != nil {
		t.Fatal(err)
	}
	if page, err := api.Groups(ctx, p, org, "", "", 1); err != nil || len(page.Items) != 0 {
		t.Fatal(page, err)
	}
	g, err := api.CreateGroup(ctx, p, org, "Migrated", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = api.SetGroupMember(ctx, p, org, g.ID, member, 1, true); err != nil {
		t.Fatal(err)
	}
	change := &AdmissionChange{Mode: "selected", Revision: 1, MemberIDs: []string{}, GroupIDs: []string{g.ID}}
	if _, err := api.ApplicationAdmission(ctx, p, "oidc", org, client, change); err != nil {
		t.Fatal(err)
	}
	if _, err := api.ApplicationAdmission(ctx, p, "saml", org, sp, change); err != nil {
		t.Fatal(err)
	}
	before, err := api.OIDCGroupVisibility(ctx, p, org, client, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := api.OIDCGroupVisibility(ctx, p, org, client, &GroupVisibilityChange{Revision: before.Revision, ActivationID: before.ActivationID, GroupIDs: []string{g.ID}}); err != nil {
		t.Fatal(err)
	}
	detail, err := api.Group(ctx, p, org, g.ID, "", 10)
	if err != nil || len(detail.Applications) != 2 {
		t.Fatal(detail, err)
	}
	for _, app := range detail.Applications {
		if !app.Admission || app.Visibility != (app.ID == client) {
			t.Fatal(app)
		}
	}
	upgraded := recoveryConnection(t, dsn)
	dump := recoveryTool(t, upgraded, nil, "pg_dump", "--format=custom", "--no-owner", "--no-acl")
	restored := recoveryConnection(t, testdb.Create(t))
	recoveryTool(t, restored, dump, "pg_restore", "--exit-on-error", "--no-owner", "--no-acl")
	script, err := os.ReadFile(filepath.Join("..", "..", "docs", "recovery-sessions.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = restored.Exec(ctx, string(script)); err != nil {
		t.Fatal(err)
	}
	var name string
	if err = restored.QueryRow(ctx, `SELECT g.display_name FROM member_groups g JOIN member_group_memberships m
 ON (g.organization_id,g.id)=(m.organization_id,m.group_id) WHERE g.id=$1 AND g.organization_id=$2 AND m.member_id=$3`, g.ID, org, member).Scan(&name); err != nil || name != "Migrated" {
		t.Fatal(name, err)
	}
	visibility, _, err := readGroupVisibility(ctx, restored, ParseKey[Organization](org), ParseKey[OIDCApplication](client))
	if err != nil || len(visibility.Groups) != 1 || visibility.Groups[0].ID != g.ID {
		t.Fatal(visibility, err)
	}
	samlPolicy, _, err := readAdmissionPolicy(ctx, restored, "saml", ParseKey[Organization](org), ParseKey[OIDCApplication](sp))
	if err != nil || samlPolicy.Mode != "selected" || len(samlPolicy.Groups) != 1 || samlPolicy.Groups[0].ID != g.ID {
		t.Fatal(samlPolicy, err)
	}
	policy, _, err := readAdmissionPolicy(ctx, restored, "oidc", ParseKey[Organization](org), ParseKey[OIDCApplication](client))
	if err != nil || policy.Mode != "selected" || len(policy.Groups) != 1 || policy.Groups[0].ID != g.ID {
		t.Fatal(policy, err)
	}
	if err := CheckMemberAdmission(ctx, restored, org, client, member, 0); err != nil {
		t.Fatal(err)
	}
}
