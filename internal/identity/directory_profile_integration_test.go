//go:build integration

package identity

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/directory"
	"github.com/zhizhun-tech/memberid/internal/testdb"
)

func directoryIdentityStore(t *testing.T, owner *Store) *Store {
	t.Helper()
	dsn, _ := testdb.RuntimeRoles(t, owner.pool.Config().ConnString(), owner.pool)
	if dsn == "" {
		return owner
	}
	issuer, err := Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(issuer.Close)
	return issuer
}

type profileDirectory struct {
	sampleDirectory
	email         *string
	name, english string
	work          directory.Fields
}

func (p *profileDirectory) Membership(_ context.Context, _, _, _ string, fields *directory.Fields) (bool, error) {
	if fields != nil {
		fields.Email = p.email
		fields.SelectName(p.name, p.english)
		fields.EmployeeID, fields.Department, fields.JobTitle, fields.HireDate = p.work.EmployeeID, p.work.Department, p.work.JobTitle, p.work.HireDate
	}
	return false, nil
}

func (p *profileDirectory) VerifyMember(_ context.Context, _, _, _ string, subject dingtalk.Subject, fields *directory.Fields) (dingtalk.Member, error) {
	if fields != nil {
		fields.Email = p.email
		fields.SelectName(p.name, p.english)
		fields.EmployeeID, fields.Department, fields.JobTitle, fields.HireDate = p.work.EmployeeID, p.work.Department, p.work.JobTitle, p.work.HireDate
	}
	return dingtalk.Member{UnionID: subject.UnionID, UserID: "example-employee"}, nil
}

type profileLogin struct{ *profileDirectory }

func (p profileLogin) Login(_ context.Context, _, _, _, _ string, fields *directory.Fields) (dingtalk.Member, error) {
	fields.Email = p.email
	fields.SelectName(p.name, p.english)
	fields.EmployeeID, fields.Department, fields.JobTitle, fields.HireDate = p.work.EmployeeID, p.work.Department, p.work.JobTitle, p.work.HireDate
	return dingtalk.Member{UnionID: "example-union", UserID: "example-employee", DisplayName: "Example person"}, nil
}

func profileEditor(t *testing.T, api *ManagementService, org string, source Provider) func(ProfileMapping, error) {
	t.Helper()
	actor, factor := administratorMember(t, api.store, org, 87)
	principal := administratorActor(t, api.store, actor, factor).Principal()
	return func(mapping ProfileMapping, want error) {
		t.Helper()
		input := ProviderInput{DisplayName: source.DisplayName, TenantID: source.TenantID, ClientID: source.ClientID, Enabled: &source.Enabled, ExpectedRevision: source.Revision, ProfileMapping: &mapping}
		updated, err := api.ConfigureProvider(t.Context(), principal, org, source.Type, source.ID, input)
		if !errors.Is(err, want) {
			t.Fatal("mapping update", err)
		}
		if want != nil {
			return
		}
		if updated.Revision != source.Revision || updated.ProfileMapping == nil || updated.ProfileMapping.Revision != mapping.Revision+1 {
			t.Fatal("mapping changed sign-in or lost revision")
		}
		items, err := api.Providers(t.Context(), principal, org)
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range items {
			if item.ID == source.ID && item.ProfileMapping != nil && reflect.DeepEqual(item.ProfileMapping, updated.ProfileMapping) {
				return
			}
		}
		t.Fatal("mapping missing on read")
	}
}

func checkEmail(t *testing.T, store *Store, org, id, source, address, status string) MemberEmail {
	t.Helper()
	value, err := store.MemberEmail(t.Context(), OperatorPrincipal(), org, id)
	if err != nil || value.Address != address || value.Source != source || value.SyncStatus != status || value.MailboxVerified {
		t.Fatal("email", value, err)
	}
	return value
}

func TestFeishuMappedEmail(t *testing.T) {
	ctx := t.Context()
	store, _, org, key := applicationFixture(t)
	provider := &profileDirectory{email: new("Shared@EXAMPLE.TEST")}
	apps, err := NewFeishuApplications(store, key, provider)
	if err != nil {
		t.Fatal(err)
	}
	source := sampleFeishuSource(t, apps, org, "cli_mapped")
	sampleBindings(t, store, org.ID, source.ID, "feishu", 2)
	var first, secondary string
	if err := store.pool.QueryRow(ctx, `SELECT max(b.member_id::text) FILTER(WHERE m.authority_binding_id=b.id),max(b.member_id::text) FILTER(WHERE m.authority_binding_id IS NULL) FROM member_auth_factor_bindings b JOIN members m ON m.id=b.member_id WHERE b.provider_id=$1`, source.ID).Scan(&first, &secondary); err != nil {
		t.Fatal(err)
	}
	local := func(id, address string, rev int64, want error) {
		t.Helper()
		if _, err := store.PutMemberEmail(ctx, OperatorPrincipal(), org.ID, id, MemberEmailInput{Address: address, Revision: rev}); !errors.Is(err, want) {
			t.Fatal("local edit", err)
		}
	}
	local(first, "local@example.test", 0, nil)
	local(secondary, "Shared@example.test", 0, nil)
	edit := profileEditor(t, NewManagementService(store, nil, apps, time.Hour), org.ID, source)
	edit(ProfileMapping{Email: "other"}, ErrInvalid)
	edit(ProfileMapping{Email: "email"}, nil)
	edit(ProfileMapping{Email: "none"}, ErrConflict)
	checkEmail(t, store, org.ID, first, "feishu", "local@example.test", "pending")
	local(first, "override@example.test", 1, ErrConflict)
	issuer := directoryIdentityStore(t, store)
	apps, err = NewFeishuApplications(issuer, key, provider)
	if err != nil {
		t.Fatal(err)
	}
	refresh := func() {
		t.Helper()
		if r, err := apps.ReconcileMemberships(ctx); err != nil || r.Present < 2 {
			t.Fatal(r, err)
		}
	}
	refresh()
	v := checkEmail(t, store, org.ID, first, "feishu", "Shared@example.test", "synced")
	events, err := store.ManagementEvents(ctx, org.ID, first, 0)
	if err != nil || len(events) < 2 || events[0].Action != "member.email.update" || events[0].Actor != "directory" {
		t.Fatal("directory audit", err)
	}
	if v.ProviderID != source.ID || v.SourceField != "email" || v.UpdatedBy != "directory" || v.Revision != 2 {
		t.Fatal("missing provenance")
	}
	refresh()
	if checkEmail(t, store, org.ID, first, "feishu", v.Address, "synced").Revision != v.Revision {
		t.Fatal("repeated write")
	}
	login := func(openID string) string {
		t.Helper()
		_, login, err := apps.LoginSource(ctx, org.ID, source.ID)
		if err != nil {
			t.Fatal(err)
		}
		proof, err := apps.Verify(ctx, login, "callback", openID, "verifier")
		if err != nil {
			t.Fatal(err)
		}
		var result MemberAdmission
		if err := pgx.BeginFunc(ctx, issuer.pool, func(tx pgx.Tx) error { var err error; result, err = apps.Admit(ctx, tx, proof); return err }); err != nil {
			t.Fatal(err)
		}
		return result.MemberID
	}
	provider.email = new("new@example.test")
	if login("sample-2") != secondary {
		t.Fatal("secondary identity changed")
	}
	checkEmail(t, store, org.ID, secondary, "administrator", "Shared@example.test", "")
	created := login("new-hire")
	checkEmail(t, store, org.ID, created, "feishu", "new@example.test", "synced")
	provider.email = nil
	refresh()
	checkEmail(t, store, org.ID, first, "feishu", v.Address, "unavailable")
	provider.email = new("bad")
	refresh()
	checkEmail(t, store, org.ID, first, "feishu", v.Address, "invalid")
	provider.email = new("")
	refresh()
	checkEmail(t, store, org.ID, first, "feishu", "", "synced")
	local(first, "override@example.test", 3, ErrConflict)
	provider.email = new("restored@example.test")
	login("sample-1")
	v = checkEmail(t, store, org.ID, first, "feishu", "restored@example.test", "synced")
	edit(ProfileMapping{Revision: 1, Email: "none"}, nil)
	checkEmail(t, store, org.ID, first, "administrator", v.Address, "")
	local(first, "override@example.test", v.Revision, nil)
	refresh()
	checkEmail(t, store, org.ID, first, "administrator", "override@example.test", "")
}

func TestDingTalkMappedEmail(t *testing.T) {
	ctx := t.Context()
	store, apps, verifier, app := verifierFixture(t)
	p := &profileDirectory{email: new("work@example.test"), name: "DingTalk Name", work: directory.Fields{EmployeeID: new("0009")}}
	verifier.provider = profileLogin{p}
	api := NewManagementService(store, apps, nil, time.Hour)
	edit := profileEditor(t, api, app.OrganizationID, app.Provider())
	edit(ProfileMapping{Email: "enterpriseEmail", DisplayName: "englishName"}, ErrInvalid)
	edit(ProfileMapping{Email: "enterpriseEmail", DisplayName: "name", WorkFields: []string{"employeeId"}}, nil)
	verified, err := admitLogin(ctx, verifier, verifiedLogin(t, verifier, app))
	if err != nil {
		t.Fatal(err)
	}
	members, err := store.EligibleMembers(ctx, verified.Factor.ID)
	if err != nil || len(members) != 1 {
		t.Fatal(err)
	}
	m := members[0]
	if work, err := readWorkProfile(ctx, store.pool, app.OrganizationID, m.ID); err != nil || work.EmployeeID != "0009" {
		t.Fatal("initial work profile", work, err)
	}
	checkProfileName(t, store, app.OrganizationID, m.ID, p.name)
	checkEmail(t, store, app.OrganizationID, m.ID, "dingtalk", "work@example.test", "synced")
	worker, err := NewDingTalkDirectory(apps, p)
	if err != nil {
		t.Fatal(err)
	}
	p.name = "Changed Name"
	p.email = new("changed@example.test")
	if result, err := worker.Reconcile(ctx, app.OrganizationID); err != nil || result.Present != 1 {
		t.Fatal(result, err)
	}
	v := checkEmail(t, store, app.OrganizationID, m.ID, "dingtalk", "changed@example.test", "synced")
	checkProfileName(t, store, app.OrganizationID, m.ID, p.name)
	old := verifiedLogin(t, verifier, app)
	edit(ProfileMapping{Email: "email", Revision: 1}, nil)
	p.email = new("recent@example.test")
	if _, err := admitLogin(ctx, verifier, old); err != nil {
		t.Fatal("mapping edit lost pending login", err)
	}
	checkEmail(t, store, app.OrganizationID, m.ID, "dingtalk", v.Address, "pending")
	if _, err := worker.Reconcile(ctx, app.OrganizationID); err != nil {
		t.Fatal(err)
	}
	checkEmail(t, store, app.OrganizationID, m.ID, "dingtalk", "recent@example.test", "synced")
	stale := selectedFields(ctx, store.pool, app.ProviderID)
	stale.Email = new("stale@example.test")
	stale.DisplayName = "Late Name"
	stale.EmployeeID = new("late")
	var binding string
	if err := store.pool.QueryRow(ctx, "UPDATE members SET authority_kind='local',authority_binding_id=NULL,eligibility_revision=eligibility_revision+1 WHERE id=$1 RETURNING (SELECT id::text FROM member_auth_factor_bindings WHERE member_id=$1 AND provider_id=$2)", m.ID, app.ProviderID).Scan(&binding); err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error { return applyDirectoryProfile(ctx, tx, binding, stale) }); err != nil {
		t.Fatal(err)
	}
	checkProfileName(t, store, app.OrganizationID, m.ID, p.name)
	if work, err := readWorkProfile(ctx, store.pool, app.OrganizationID, m.ID); err != nil || work.EmployeeID != "0009" {
		t.Fatal("late source write", work, err)
	}
	checkEmail(t, store, app.OrganizationID, m.ID, "administrator", "recent@example.test", "")
}

func checkProfileName(t *testing.T, store *Store, org, id, want string) {
	t.Helper()
	got, err := store.Member(t.Context(), ParseKey[Organization](org), ParseKey[Member](id))
	if err != nil || got.DisplayName != want {
		t.Fatal("display name", got.DisplayName, err)
	}
}

func TestMappedDisplayName(t *testing.T) {
	ctx := t.Context()
	store, _, org, key := applicationFixture(t)
	provider := &profileDirectory{name: "Default", english: "English"}
	apps, err := NewFeishuApplications(store, key, provider)
	if err != nil {
		t.Fatal(err)
	}
	source := sampleFeishuSource(t, apps, org, "cli_names")
	sampleBindings(t, store, org.ID, source.ID, "feishu", 2)
	var first, secondary string
	if err := store.pool.QueryRow(ctx, `SELECT max(b.member_id::text) FILTER(WHERE m.authority_binding_id=b.id),max(b.member_id::text) FILTER(WHERE m.authority_binding_id IS NULL) FROM member_auth_factor_bindings b JOIN members m ON m.id=b.member_id WHERE b.provider_id=$1`, source.ID).Scan(&first, &secondary); err != nil {
		t.Fatal(err)
	}
	local := func(id string, want error) {
		t.Helper()
		if _, err := store.UpdateMember(ctx, OperatorPrincipal(), org.ID, id, MemberChange{DisplayName: new("Local")}); !errors.Is(err, want) {
			t.Fatal("local name", err)
		}
	}
	local(first, nil)
	api := NewManagementService(store, nil, apps, time.Hour)
	edit := profileEditor(t, api, org.ID, source)
	edit(ProfileMapping{Email: "none", DisplayName: "englishName"}, nil)
	local(first, ErrConflict)
	local(secondary, nil)
	actor, factor := administratorMember(t, store, org.ID, 88)
	principal := administratorActor(t, store, actor, factor).Principal()
	issuer := directoryIdentityStore(t, store)
	apps, err = NewFeishuApplications(issuer, key, provider)
	if err != nil {
		t.Fatal(err)
	}
	refresh := func(want, status string) {
		t.Helper()
		if r, err := apps.ReconcileMemberships(ctx); err != nil || r.Present < 2 {
			t.Fatal(r, err)
		}
		detail, err := api.Member(ctx, principal, org.ID, first)
		if err != nil || detail.Member.DisplayName != want || detail.DisplayNameSync == nil || detail.DisplayNameSync.Status != status || detail.DisplayNameSync.ProviderID != source.ID || detail.Email.Source != "administrator" {
			t.Fatal("mapped detail", detail.DisplayNameSync, detail.Member.DisplayName, err)
		}
		checkProfileName(t, store, org.ID, secondary, "Local")
	}
	refresh("English", "synced")
	entries, err := store.ManagementEvents(ctx, org.ID, first, 0)
	if err != nil || len(entries) < 2 || entries[0].Actor != "directory" || entries[0].Action != "member.update" {
		t.Fatal("name audit", err)
	}
	provider.english = ""
	refresh("Default", "synced")
	provider.name = ""
	refresh("Default", "unavailable")
	provider.name = "bad\nname"
	refresh("Default", "invalid")
	provider.name = "Recovered"
	refresh("Recovered", "synced")
	edit(ProfileMapping{Revision: 1, Email: "none", DisplayName: "none"}, nil)
	checkProfileName(t, store, org.ID, first, "Recovered")
	local(first, nil)
}

func TestMappedWorkProfile(t *testing.T) {
	ctx := t.Context()
	store, _, org, key := applicationFixture(t)
	provider := &profileDirectory{work: directory.Fields{EmployeeID: new("0009"), Department: new("Design"), JobTitle: new("Designer"), HireDate: new("2025-01-02T09:30:00+08:00")}}
	apps, err := NewFeishuApplications(store, key, provider)
	if err != nil {
		t.Fatal(err)
	}
	source := sampleFeishuSource(t, apps, org, "cli_work")
	sampleBindings(t, store, org.ID, source.ID, "feishu", 2)
	var first, secondary string
	if err := store.pool.QueryRow(ctx, `SELECT max(b.member_id::text) FILTER(WHERE m.authority_binding_id=b.id),max(b.member_id::text) FILTER(WHERE m.authority_binding_id IS NULL) FROM member_auth_factor_bindings b JOIN members m ON m.id=b.member_id WHERE b.provider_id=$1`, source.ID).Scan(&first, &secondary); err != nil {
		t.Fatal(err)
	}
	api := NewManagementService(store, nil, apps, time.Hour)
	edit := profileEditor(t, api, org.ID, source)
	actor, factor := administratorMember(t, store, org.ID, 88)
	principal := administratorActor(t, store, actor, factor).Principal()
	edit(ProfileMapping{Email: "none", WorkFields: []string{"unknown"}}, ErrInvalid)
	edit(ProfileMapping{Email: "none", WorkFields: []string{"jobTitle", "jobTitle"}}, ErrInvalid)
	edit(ProfileMapping{Email: "none", WorkFields: []string{"employeeId", "department", "employeeHireDate"}}, nil)
	issuer := directoryIdentityStore(t, store)
	apps, err = NewFeishuApplications(issuer, key, provider)
	if err != nil {
		t.Fatal(err)
	}
	get := func(member string) WorkProfileDetails {
		t.Helper()
		v, err := api.MemberWorkProfile(ctx, principal, org.ID, member)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	refresh := func() WorkProfileDetails {
		t.Helper()
		if r, err := apps.ReconcileMemberships(ctx); err != nil || r.Present < 2 {
			t.Fatal(r, err)
		}
		return get(first)
	}
	if get(first).Sync["department"].Status != "pending" {
		t.Fatal("missing initial mapping")
	}
	v := refresh()
	if v.EmployeeID != "0009" || v.Department != "Design" || v.EmployeeHireDate != "2025-01-02T01:30:00Z" || v.JobTitle != "" || len(v.Sync) != 3 || v.Revision != 1 {
		t.Fatal(v)
	}
	entries, err := store.ManagementEvents(ctx, org.ID, first, 0)
	if err != nil || len(entries) < 1 || entries[0].Actor != "directory" || entries[0].Action != "member.workProfile.update" {
		t.Fatal("work audit", err)
	}
	if other := get(secondary); len(other.Sync) != 0 || other.Revision != 0 {
		t.Fatal("secondary write")
	}
	if _, err := api.PutMemberWorkProfile(ctx, principal, org.ID, secondary, MemberWorkProfile{EmployeeID: v.EmployeeID}); err != nil {
		t.Fatal("shared job number", err)
	}
	local := v.MemberWorkProfile
	local.JobTitle = "Local"
	if _, err := api.PutMemberWorkProfile(ctx, principal, org.ID, first, local); err != nil {
		t.Fatal(err)
	}
	local = get(first).MemberWorkProfile
	local.Department = "Override"
	if _, err := api.PutMemberWorkProfile(ctx, principal, org.ID, first, local); !errors.Is(err, ErrConflict) {
		t.Fatal("mapped write", err)
	}
	provider.work.Department = nil
	provider.work.EmployeeID = new("")
	provider.work.HireDate = new("invalid")
	v = refresh()
	if v.Sync["department"].Status != "unavailable" || v.Department != "Design" || v.EmployeeID != "" || v.JobTitle != "Local" || v.Sync["employeeHireDate"].Status != "invalid" || v.EmployeeHireDate == "" {
		t.Fatal(v)
	}
	edit(ProfileMapping{Email: "none", Revision: 1, WorkFields: directory.WorkKeys()}, nil)
	provider.work.Department = new("Engineering")
	provider.work.HireDate = new("")
	v = refresh()
	if v.Department != "Engineering" || v.JobTitle != "Designer" || v.EmployeeHireDate != "" || v.Sync["department"].Status != "synced" {
		t.Fatal(v)
	}
	edit(ProfileMapping{Email: "none", Revision: 2, WorkFields: []string{}}, nil)
	if v = refresh(); len(v.Sync) != 0 || v.Department != "Engineering" {
		t.Fatal(v)
	}
}
