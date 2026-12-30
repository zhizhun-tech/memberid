//go:build integration

package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/directory"
	"github.com/zhizhun-tech/memberid/internal/feishu"
)

type recoveryDirectory struct {
	profileDirectory
	job     string
	denied  bool
	during  func()
	failure error
}

func (p *recoveryDirectory) Membership(ctx context.Context, client, secret, id string, fields *directory.Fields) (bool, error) {
	if p.during != nil {
		p.during()
	}
	if p.failure != nil && fields != nil {
		return false, p.failure
	}
	if fields != nil {
		if fields.Source == "jobNumber" {
			fields.Value = p.job
		}
		if p.denied {
			fields.DeniedFields = []string{"email"}
		}
	}
	return p.profileDirectory.Membership(ctx, client, secret, id, fields)
}

func TestDirectorySyncRecovery(t *testing.T) {
	ctx := t.Context()
	store, _, org, key := applicationFixture(t)
	provider := new(recoveryDirectory)
	apps, err := NewFeishuApplications(store, key, provider)
	if err != nil {
		t.Fatal(err)
	}
	source := sampleFeishuSource(t, apps, org, "cli_recovery")
	api := NewManagementService(store, nil, apps, time.Hour)
	actor, factor := administratorMember(t, store, org.ID, 88)
	principal := administratorActor(t, store, actor, factor).Principal()
	source, err = api.ConfigureProvider(ctx, principal, org.ID, source.Type, source.ID, ProviderInput{DisplayName: source.DisplayName, TenantID: source.TenantID, ClientID: source.ClientID, Enabled: &source.Enabled, ExpectedRevision: source.Revision, UsernameSource: new("jobNumber")})
	if err != nil {
		t.Fatal(err)
	}
	sampleBindings(t, store, org.ID, source.ID, "feishu", 2)
	edit := profileEditor(t, api, org.ID, source)
	edit(ProfileMapping{Email: "email", WorkFields: []string{"jobTitle"}}, nil)
	if _, err := api.DirectorySync(ctx, principal, store.systemOrganizationID, ""); !errors.Is(err, ErrForbidden) {
		t.Fatal("wrong organization", err)
	}
	var local string
	review := func(want ...string) MemberSync {
		t.Helper()
		page, err := api.DirectorySync(ctx, principal, org.ID, "")
		if err != nil {
			t.Fatal(err)
		}
		var row MemberSync
		for _, item := range page.Items {
			if item.ProviderID == source.ID {
				row = item
			}
			if item.DisplayName == "Synthetic" && item.ProviderID == "" {
				if len(item.Problems) != 0 || item.Ready || item.BindingID != "" || !item.MissingUsername {
					t.Fatal("secondary binding", item)
				}
				local = item.MemberID
			}
		}
		if len(row.Problems) != len(want) {
			t.Fatal(row, want)
		}
		for i, reason := range want {
			if row.Problems[i].Reason != reason {
				t.Fatal(row, want)
			}
		}
		return row
	}
	row := review("pending", "pending")
	if !row.Ready || row.BindingID == "" || !row.MissingUsername || row.UsernameSource != "jobNumber" || row.Problems[0].Source != "email" || row.Problems[1].Field != "jobTitle" || local == "" {
		t.Fatal("source", row)
	}
	req := SyncRequest{Action: "retryProfile", BindingID: row.BindingID, MappingRevision: row.MappingRevision, UsernameSource: row.UsernameSource}
	run := func(outcome string, want error) {
		t.Helper()
		got, err := api.RecoverDirectorySync(ctx, principal, org.ID, row.MemberID, req)
		if !errors.Is(err, want) || got.Outcome != outcome {
			t.Fatal(req.Action, got, err)
		}
	}
	if _, err := api.RecoverDirectorySync(ctx, principal, org.ID, local, req); !errors.Is(err, ErrConflict) {
		t.Fatal("secondary recovery", err)
	}
	provider.failure = feishu.ErrPermissionDenied
	run("", ErrProviderUnavailable)
	review("permission_denied", "permission_denied")
	provider.failure = feishu.ErrRateLimited
	if counts, err := apps.ReconcileMemberships(ctx); !errors.Is(err, ErrFeishuReconciliationIncomplete) || counts.Unavailable != 1 || counts.Present != 1 {
		t.Fatal(counts, err)
	}
	review("rate_limited", "rate_limited")
	provider.failure = nil
	provider.denied = true
	provider.work.JobTitle = new("Engineer")
	run("retried", nil)
	review("permission_denied")
	if _, err := store.PutMemberEmail(ctx, OperatorPrincipal(), org.ID, row.MemberID, MemberEmailInput{Address: "local@example.test"}); !errors.Is(err, ErrConflict) {
		t.Fatal("local override", err)
	}
	provider.denied = false
	provider.email = new("")
	run("retried", nil)
	review("empty")
	provider.email = new("fixed@example.test")
	run("retried", nil)
	checkEmail(t, store, org.ID, row.MemberID, "feishu", "fixed@example.test", "synced")
	if !review().MissingUsername {
		t.Fatal("profile retry assigned a login")
	}
	req.Action = "fillUsername"
	run("missing", nil)
	provider.job = "!"
	run("invalid", nil)
	provider.job = "existing"
	if err := api.ChangeMemberLoginName(ctx, principal, org.ID, local, "", provider.job); err != nil {
		t.Fatal(err)
	}
	run("taken", nil)
	provider.job = "HIRE-001"
	provider.email = new("unrequested@example.test")
	run("assigned", nil)
	if review().MemberID != "" {
		t.Fatal("resolved row remained")
	}
	provider.job = "different"
	run("", ErrConflict)
	var login string
	if err := store.pool.QueryRow(ctx, "SELECT f.subject"+memberLoginBinding, org.ID, row.MemberID).Scan(&login); err != nil || login != "hire-001" {
		t.Fatal("login", login, err)
	}
	checkEmail(t, store, org.ID, row.MemberID, "feishu", "fixed@example.test", "synced")
	req.Action = "retryProfile"
	provider.during = func() { edit(ProfileMapping{Revision: 1, Email: "none", WorkFields: []string{}}, nil) }
	run("", ErrConflict)
	provider.during = nil
	run("", ErrConflict)
	checkEmail(t, store, org.ID, row.MemberID, "administrator", "fixed@example.test", "")
	edit(ProfileMapping{Revision: 2, Email: "enterpriseEmail"}, nil)
	row = review("pending")
	req.MappingRevision = row.MappingRevision
	provider.during = func() {
		if _, err := store.pool.Exec(ctx, "UPDATE members SET authority_kind='local',authority_binding_id=NULL,eligibility_revision=eligibility_revision+1 WHERE id=$1", row.MemberID); err != nil {
			t.Fatal(err)
		}
	}
	run("", ErrConflict)
	checkEmail(t, store, org.ID, row.MemberID, "administrator", "fixed@example.test", "")
	if review().MemberID != "" {
		t.Fatal("obsolete source still listed")
	}
}

func TestDirectorySyncPages(t *testing.T) {
	ctx := t.Context()
	store, _, org, key := applicationFixture(t)
	apps, err := NewFeishuApplications(store, key, new(profileDirectory))
	if err != nil {
		t.Fatal(err)
	}
	source := sampleFeishuSource(t, apps, org, "cli_pages")
	api := NewManagementService(store, nil, apps, time.Hour)
	actor, factor := administratorMember(t, store, org.ID, 88)
	principal := administratorActor(t, store, actor, factor).Principal()
	sampleBindings(t, store, org.ID, source.ID, "feishu", 53)
	seen := map[string]bool{}
	cursor := ""
	for {
		page, err := api.DirectorySync(ctx, principal, org.ID, cursor)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range page.Items {
			if seen[row.MemberID] {
				t.Fatal("repeated Member")
			}
			if row.DisplayName == "Synthetic" {
				seen[row.MemberID] = true
			}
		}
		if page.NextAfter == "" {
			break
		}
		if len(page.Items) != 50 || page.NextAfter <= cursor {
			t.Fatal("cursor")
		}
		cursor = page.NextAfter
	}
	if len(seen) != 53 {
		t.Fatal("missing Members", len(seen))
	}
}

type recoveryDingTalk struct {
	DingTalkAuthorizationChecker
	DingTalkDirectoryProvider
}

func TestDirectorySyncDingTalk(t *testing.T) {
	ctx := t.Context()
	store, apps, verifier, app := verifierFixture(t)
	provider := new(profileDirectory)
	verifier.provider = profileLogin{provider}
	apps.checker = recoveryDingTalk{apps.checker, provider}
	api := NewManagementService(store, apps, nil, time.Hour)
	edit := profileEditor(t, api, app.OrganizationID, app.Provider())
	edit(ProfileMapping{Email: "enterpriseEmail"}, nil)
	if _, err := admitLogin(ctx, verifier, verifiedLogin(t, verifier, app)); err != nil {
		t.Fatal(err)
	}
	actor, factor := administratorMember(t, store, app.OrganizationID, 88)
	principal := administratorActor(t, store, actor, factor).Principal()
	page, err := api.DirectorySync(ctx, principal, app.OrganizationID, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range page.Items {
		if item.ProviderID != app.ProviderID {
			continue
		}
		if len(item.Problems) != 1 || item.Problems[0].Reason != "unavailable" {
			t.Fatal(item)
		}
		provider.email = new("recovered@example.test")
		got, err := api.RecoverDirectorySync(ctx, principal, app.OrganizationID, item.MemberID, SyncRequest{Action: "retryProfile", BindingID: item.BindingID, MappingRevision: item.MappingRevision, UsernameSource: item.UsernameSource})
		if err != nil || got.Outcome != "retried" {
			t.Fatal(got, err)
		}
		checkEmail(t, store, app.OrganizationID, item.MemberID, "dingtalk", *provider.email, "synced")
		return
	}
	t.Fatal("missing DingTalk issue")
}
