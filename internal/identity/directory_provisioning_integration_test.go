//go:build integration

package identity

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/directory"
)

type provisioningProvider struct {
	DingTalkAuthorizationChecker
	search    func() error
	verify    func() error
	jobNumber string
}

func (p *provisioningProvider) SearchEmployees(_ context.Context, _, _, _, _ string, _ int, visit func(int, dingtalk.DirectoryEmployee) bool) error {
	if err := p.search(); err != nil {
		return err
	}
	visit(0, dingtalk.DirectoryEmployee{UserID: "example-employee", UnionID: "example-union", Name: "Example"})
	return nil
}
func (p *provisioningProvider) VerifyMember(_ context.Context, _, _, _ string, _ dingtalk.Subject, field *directory.Fields) (dingtalk.Member, error) {
	if field != nil && field.Source == "jobNumber" {
		field.Value = p.jobNumber
	}
	return dingtalk.Member{UserID: "example-employee", UnionID: "example-union", DisplayName: "Example"}, p.verify()
}

type provisioningFixture struct {
	service   *ManagementService
	actor     Principal
	app       DingTalkApplication
	directory *DingTalkDirectory
	provider  *provisioningProvider
}

func newProvisioningFixture(t *testing.T) provisioningFixture {
	t.Helper()
	store, apps, _, app := admissionFixture(t, false)
	member, factor := administratorMember(t, store, app.OrganizationID, 1)
	actor := administratorActor(t, store, member, factor)
	ok := func() error { return nil }
	provider := &provisioningProvider{DingTalkAuthorizationChecker: apps.checker, search: ok, verify: ok}
	apps.checker = provider
	directory, err := NewDingTalkDirectory(apps, provider)
	if err != nil {
		t.Fatal(err)
	}
	return provisioningFixture{NewManagementService(store, apps, nil, 90*24*time.Hour), actor.Principal(), app, directory, provider}
}

func (f provisioningFixture) pick(t *testing.T) string {
	t.Helper()
	page, err := f.service.SearchDingTalkEmployees(t.Context(), f.actor, f.app.OrganizationID, f.app.ProviderID, "Example", 0)
	if err != nil || len(page.Items) != 1 {
		t.Fatal("search", err)
	}
	return page.Items[0].Selection
}

func (f provisioningFixture) provision(ctx context.Context, pick string) (string, error) {
	result, err := f.service.ProvisionDingTalkEmployee(ctx, f.actor, f.app.OrganizationID, f.app.ProviderID, pick)
	return result.MemberID, err
}

func (f provisioningFixture) event(t *testing.T, id, kind, user string) {
	t.Helper()
	e := directoryEvent(f.app, id, kind, time.Now().UnixMilli())
	e.UserIDs = []string{user}
	if err := f.directory.acceptDirectoryEvent(t.Context(), f.app, e); err != nil {
		t.Fatal(err)
	}
}

func TestDirectoryProvisioningEmployeeEvents(t *testing.T) {
	for _, tc := range []struct {
		name  string
		calls int
		want  error
	}{
		{"unrelated", 1, nil},
		{"changed", 2, nil},
		{"change before confirmation", 1, nil},
		{"lost visibility", 2, ErrProviderUnavailable},
		{"continuous changes", 2, ErrConflict},
		{"leave during search", 0, ErrConflict},
		{"rehired", 0, ErrConflict},
		{"leave during verification", 1, ErrConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProvisioningFixture(t)
			const employee = "example-employee"
			f.provider.search = func() error {
				switch tc.name {
				case "unrelated":
					f.event(t, "search", "user_modify_org", "other")
				case "leave during search":
					f.event(t, "left", "user_leave_org", employee)
				}
				return nil
			}
			pick := f.pick(t)
			switch tc.name {
			case "unrelated":
				f.event(t, "wait", "user_leave_org", "other")
			case "change before confirmation":
				f.event(t, "rename", "user_modify_org", employee)
			case "rehired":
				f.event(t, "left", "user_leave_org", employee)
				f.event(t, "returned", "user_add_org", employee)
			}
			calls := 0
			f.provider.verify = func() error {
				calls++
				if calls == 1 {
					switch tc.name {
					case "unrelated":
						f.event(t, "verify", "user_add_org", "other")
					case "changed", "lost visibility", "continuous changes":
						f.event(t, "change", "user_modify_org", employee)
					case "leave during verification":
						f.event(t, "left", "user_leave_org", employee)
					}
				} else if tc.name == "lost visibility" {
					return dingtalk.ErrUnavailable
				} else if tc.name == "continuous changes" {
					f.event(t, "again", "user_modify_org", employee)
				}
				return nil
			}
			id, err := f.provision(t.Context(), pick)
			if !errors.Is(err, tc.want) || calls != tc.calls || (id == "") != (tc.want != nil) {
				t.Fatalf("calls=%d, id=%q, err=%v", calls, id, err)
			}
			wantCount := 0
			if tc.want == nil {
				wantCount = 1
			}
			var count int
			if err := f.service.store.pool.QueryRow(t.Context(), "SELECT count(*) FROM dingtalk_identities").Scan(&count); err != nil || count != wantCount {
				t.Fatal("unexpected identities", count, err)
			}
			if tc.name == "rehired" {
				if _, err := f.provision(t.Context(), f.pick(t)); err != nil {
					t.Fatal("new selection after rehire", err)
				}
			}
		})
	}
}

func TestDirectoryProvisioningDenial(t *testing.T) {
	for _, stage := range []string{"search", "verify", "stale denial", "outage"} {
		t.Run(stage, func(t *testing.T) {
			ctx := t.Context()
			f := newProvisioningFixture(t)
			pick := f.pick(t)
			apps := f.service.dingTalk
			denied := func() error { return dingtalk.ErrAuthorizationDenied }
			var err error
			want := dingtalk.ErrAuthorizationDenied
			switch stage {
			case "search":
				f.provider.search = denied
				_, err = f.service.SearchDingTalkEmployees(ctx, f.actor, f.app.OrganizationID, f.app.ProviderID, "Example", 0)
			default:
				f.provider.verify = denied
				if stage == "outage" {
					want = ErrProviderUnavailable
					f.provider.verify = func() error { return dingtalk.ErrUnavailable }
				}
				if stage == "stale denial" {
					want = ErrConflict
					f.provider.verify = func() error {
						if _, err := apps.SynchronizeSource(ctx, f.app.OrganizationID, f.app.ProviderID); err != nil {
							t.Fatal(err)
						}
						return dingtalk.ErrAuthorizationDenied
					}
				}
				_, err = f.provision(ctx, pick)
			}
			current, readErr := apps.InspectSource(ctx, f.app.OrganizationID, f.app.ProviderID)
			revoked := want == dingtalk.ErrAuthorizationDenied
			if !errors.Is(err, want) || readErr != nil || (current.AuthorizationStatus == "revoked") != revoked {
				t.Fatal("denial handling", err, current.AuthorizationStatus, readErr)
			}
			if _, err := apps.SynchronizeSource(ctx, f.app.OrganizationID, f.app.ProviderID); err != nil {
				t.Fatal(err)
			}
			f.provider.verify = func() error { return nil }
			_, err = f.provision(ctx, pick)
			if revoked && !errors.Is(err, ErrConflict) || !revoked && err != nil {
				t.Fatal("selection after recovery", err)
			}
		})
	}
}

func TestDirectoryProvisioningConcurrentChange(t *testing.T) {
	f := newProvisioningFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	pick := f.pick(t)
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	f.provider.verify = func() error {
		if calls.Add(1) == 1 {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}
	type result struct {
		id  string
		err error
	}
	done := make(chan result, 1)
	go func() { id, err := f.provision(ctx, pick); done <- result{id, err} }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	f.event(t, "change", "user_modify_org", "example-employee")
	id, err := f.provision(ctx, pick)
	close(release)
	first := <-done
	if err != nil || first.err != nil || id == "" || id != first.id || calls.Load() != 3 {
		t.Fatal("only the superseded verification should repeat", calls.Load(), err, first.err)
	}
}

func TestDirectoryProvisioningGuardScopeAndExpiry(t *testing.T) {
	f := newProvisioningFixture(t)
	ctx := t.Context()
	store := f.service.store
	pick := f.pick(t)
	f.event(t, "edit", "user_modify_org", "example-employee")
	f.event(t, "add", "user_add_org", "someone-else")
	var n int
	if err := store.pool.QueryRow(ctx, "SELECT count(*) FROM dingtalk_provisioning_guards").Scan(&n); err != nil || n != 0 {
		t.Fatal("ordinary events retained employee data", n, err)
	}
	other, err := store.CreateOrganization(ctx, OperatorPrincipal(), "Other organization")
	if err != nil {
		t.Fatal(err)
	}
	source, err := f.service.dingTalk.Configure(ctx, OperatorPrincipal(), other.ID, DingTalkApplicationInput{CorpID: "second-corp", ClientID: "second-client", ClientSecret: "synthetic-secret"})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.directory.acceptDirectoryEvent(ctx, source, directoryEvent(source, "leave", "user_leave_org", time.Now().UnixMilli())); err != nil {
		t.Fatal(err)
	}
	if _, err := f.provision(ctx, pick); err != nil {
		t.Fatal("other source invalidated selection", err)
	}
	f.provider.verify = func() error {
		_, err := store.pool.Exec(ctx, "UPDATE dingtalk_provisioning_guards SET expires_at=now()-interval '1 second' WHERE provider_id=$1", f.app.ProviderID)
		return err
	}
	if _, err := f.provision(ctx, pick); !errors.Is(err, ErrConflict) {
		t.Fatal("expired verification accepted", err)
	}
	f.provider.verify = func() error { t.Fatal("expired selection contacted provider"); return nil }
	expired, _ := json.Marshal(directorySelection{User: "example-employee", Union: "example-union", Expires: time.Now().Add(-time.Hour)})
	aad, err := selectionAAD(f.app)
	if err != nil {
		t.Fatal(err)
	}
	token := base64.RawURLEncoding.EncodeToString(f.service.dingTalk.cipher.Seal(nil, nil, expired, aad))
	if _, err := f.provision(ctx, token); !errors.Is(err, ErrConflict) {
		t.Fatal("expired selection accepted", err)
	}
}

func TestProvisionInitialUsername(t *testing.T) {
	for _, reject := range []bool{true, false} {
		f := newProvisioningFixture(t)
		ctx := t.Context()
		f.provider.jobNumber = "A-045"
		on, source := true, "jobNumber"
		org, id := f.app.OrganizationID, f.app.ProviderID
		_, err := f.service.ConfigureProvider(ctx, f.actor, org, "dingtalk", id, ProviderInput{TenantID: f.app.CorpID, ClientID: f.app.ClientID, DisplayName: "Directory", ExpectedRevision: f.app.Revision, Enabled: &on, UsernameSource: &source, RejectMissingUsername: &reject})
		if err != nil {
			t.Fatal(err)
		}
		pick := f.pick(t)
		preview, err := f.service.PreviewDingTalkEmployee(ctx, f.actor, org, id, pick)
		if err != nil || preview.Username != "a-045" {
			t.Fatal("preview", preview, err)
		}
		// Another Member claims the name between review and creation.
		member, _ := administratorMember(t, f.service.store, org, 2)
		if err := f.service.ChangeMemberLoginName(ctx, f.actor, org, member.ID, "", "a-045"); err != nil {
			t.Fatal(err)
		}
		created, err := f.service.ProvisionDingTalkEmployee(ctx, f.actor, org, id, pick)
		if reject {
			if !errors.Is(err, ErrIneligible) {
				t.Fatal("conflict accepted", err)
			}
			f.provider.jobNumber = "B-045"
			created, err = f.service.ProvisionDingTalkEmployee(ctx, f.actor, org, id, pick)
		} else if created.UsernameIssue != "taken" {
			t.Fatal("missing warning", err)
		}
		if err != nil || !created.Created {
			t.Fatal("expected single creation", err)
		}
		f.provider.jobNumber = "NEW"
		again, err := f.service.ProvisionDingTalkEmployee(ctx, f.actor, org, id, pick)
		if err != nil || again.Created || again.MemberID != created.MemberID {
			t.Fatal("reuse", err)
		}
		details, err := f.service.Member(ctx, f.actor, org, again.MemberID)
		want := ""
		if reject {
			want = "b-045"
		}
		if err != nil || details.LoginUsername != want || details.PasswordUsername != "" {
			t.Fatal("incorrect username or password", err)
		}
	}
}

func TestDirectoryBindingConcurrentClaims(t *testing.T) {
	f := newProvisioningFixture(t)
	ctx, s, org := t.Context(), f.service.store, f.app.OrganizationID
	selection := f.pick(t)
	type outcome struct {
		b   Binding
		err error
	}
	ready, release := make(chan struct{}, 2), make(chan struct{})
	f.provider.verify = func() error {
		ready <- struct{}{}
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	out := make(chan outcome, 2)
	for _, name := range []string{"First", "Second"} {
		m, err := s.CreateMember(ctx, OperatorPrincipal(), org, name)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			b, err := f.service.BindDirectoryEmployee(ctx, f.actor, org, m.ID, "dingtalk", f.app.ProviderID, selection)
			out <- outcome{b, err}
		}()
	}
	for range 2 {
		select {
		case <-ready:
		case r := <-out:
			close(release)
			t.Fatal("claim failed before verification", r.err)
		case <-time.After(15 * time.Second):
			close(release)
			t.Fatal("provider call under lock")
		}
	}
	close(release)
	winner, loser := <-out, <-out
	if winner.err != nil {
		winner, loser = loser, winner
	}
	if winner.err != nil || !errors.Is(loser.err, ErrConflict) {
		t.Fatal("expected one winner", winner.err, loser.err)
	}
	b := winner.b
	member, err := s.Member(ctx, ParseKey[Organization](org), ParseKey[Member](b.MemberID))
	if err != nil {
		t.Fatal(err)
	}
	factor, err := s.Factor(ctx, ParseKey[Factor](b.FactorID))
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SetAdministrator(ctx, OperatorPrincipal(), org, member.ID, true); err != nil {
		t.Fatal(err)
	}
	actor := administratorActor(t, s, member, factor)
	var pending string
	if err = s.pool.QueryRow(ctx, `WITH client AS (
 INSERT INTO oidc_clients(client_id,display_name,enabled,system,revision,registration,owner_organization_id,login_organization_id)
 VALUES(gen_random_uuid(),'Test',true,false,1,'{"subjectKind":"member","redirect_uris":["https://example.test/callback"]}',$2,$2)
 RETURNING client_id)
 INSERT INTO authentication_requests(id,client_id,data,code_hash,expires_at)
 SELECT gen_random_uuid(),client.client_id,g.data,gen_random_uuid()::text,now()+interval '1 minute'
 FROM oidc_grants g,client WHERE g.id=$1 RETURNING id`, actor.GrantID, org).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	var impact *AdministratorImpact
	if err = f.service.RevokeBinding(ctx, actor.Principal(), org, member.ID, factor.ID); !errors.As(err, &impact) || !impact.LosesOwnAccess {
		t.Fatal("no access impact", err)
	}
	if err = f.service.RevokeBinding(ctx, actor.Principal().WithImpactConfirmation(impact.Confirmation), org, member.ID, factor.ID); err != nil {
		t.Fatal(err)
	}
	f.provider.verify = func() error { return nil }
	fresh, err := f.service.BindDirectoryEmployee(ctx, f.actor, org, member.ID, "dingtalk", f.app.ProviderID, f.pick(t))
	if err != nil || fresh.ID == b.ID {
		t.Fatal("rebind", err)
	}
	var retired bool
	if err = s.pool.QueryRow(ctx, `SELECT g.revoked_at IS NOT NULL AND s.revoked_at IS NOT NULL AND r.consumed_at IS NOT NULL
 FROM oidc_grants g JOIN authentication_sessions s ON g.session_id=s.id,authentication_requests r
 WHERE g.id=$1 AND r.id=$2`, actor.GrantID, pending).Scan(&retired); err != nil || !retired {
		t.Fatal("prior access survived", err)
	}
	if _, err = f.service.Actor(ctx, member.ID, actor.GrantID); !errors.Is(err, ErrManagementSession) {
		t.Fatal("old grant revived", err)
	}
	if _, err = f.service.Actor(ctx, f.actor.memberID.String(), f.actor.grantID); err != nil {
		t.Fatal("independent access lost", err)
	}
}
