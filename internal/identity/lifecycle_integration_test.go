//go:build integration

package identity

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/dingtalk"
)

func TestLifecycleReturnOnDemand(t *testing.T) {
	for _, kind := range []string{"dingtalk", "feishu"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			store, ding, org, key := applicationFixture(t)
			provider := &sampleDirectory{}
			ding.checker = testDingTalkChecks{ding.checker, provider}
			fs, err := NewFeishuApplications(store, key, provider)
			if err != nil {
				t.Fatal(err)
			}
			var source string
			var poll func() error
			var reconnect func()
			if kind == "dingtalk" {
				app, err := ding.Configure(ctx, OperatorPrincipal(), org.ID, DingTalkApplicationInput{CorpID: "sample", ClientID: "sample", ClientSecret: "synthetic-secret"})
				if err != nil {
					t.Fatal(err)
				}
				source = app.ProviderID
				dir, err := NewDingTalkDirectory(ding, provider)
				if err != nil {
					t.Fatal(err)
				}
				poll = func() error { return dir.reconcileAll(ctx, nil) }
				reconnect = func() {
					scan := dingTalkScan{organization: org.ID, provider: source, stream: true, gap: true}
					for dir.nextPage(ctx, &scan) {
					}
					if scan.err != nil || provider.lookups.Load() != 1 {
						t.Fatal("reconnect checked departed employees", scan.err, provider.lookups.Load())
					}
				}
			} else {
				source = sampleFeishuSource(t, fs, org, "cli_first").ID
				poll = func() error { _, err := fs.ReconcileMemberships(ctx); return err }
			}
			sampleBindings(t, store, org.ID, source, kind, 3)
			var member string
			if err := store.pool.QueryRow(ctx, `SELECT b.member_id::text FROM member_auth_factor_bindings b
 JOIN authentication_factors f ON f.id=b.authentication_factor_id WHERE b.provider_id=$1 AND f.subject='sample-1'`, source).Scan(&member); err != nil {
				t.Fatal(err)
			}
			api := NewManagementService(store, ding, fs, time.Hour)
			admin := groupAdmin(t, store, org.ID, 70)
			checkPoll := func(want int64) {
				t.Helper()
				provider.lookups.Store(0)
				if err := poll(); err != nil || provider.lookups.Load() != want {
					t.Fatal("periodic lookups", provider.lookups.Load(), "want", want, err)
				}
				provider.lookups.Store(0)
			}
			provider.visible.Store(true)
			checkPoll(3)
			// Both the departed authority and the departed secondary binding leave the queue.
			checkPoll(1)
			input := LifecycleChange{Action: "rehire"}
			review, err := api.ChangeLifecycle(ctx, admin, org.ID, member, input, false)
			if err != nil || review.Confirmation == "" || !review.Departed || provider.lookups.Load() != 0 {
				t.Fatal("preview required prior confirmation or checked the directory", err)
			}
			input.Confirmation = "obsolete"
			if _, err := api.ChangeLifecycle(ctx, admin, org.ID, member, input, true); !errors.Is(err, ErrConflict) || provider.lookups.Load() != 0 {
				t.Fatal("stale confirmation", err)
			}
			input.Confirmation = review.Confirmation
			if _, err := api.ChangeLifecycle(ctx, admin, org.ID, member, input, true); !errors.Is(err, ErrIneligible) || provider.lookups.Load() != 1 {
				t.Fatal("still departed", err)
			}
			provider.visible.Store(false)
			provider.lookups.Store(0)
			if reconnect != nil {
				reconnect()
			}
			checkPoll(1)
			provider.onLookup = func(context.Context) error { return errors.New("offline") }
			if _, err := api.ChangeLifecycle(ctx, admin, org.ID, member, input, true); !errors.Is(err, ErrProviderUnavailable) || provider.lookups.Load() != 1 {
				t.Fatal("provider outage", err)
			}
			// A management update during the lookup must neither wait on our
			// transaction nor let the old review commit.
			provider.onLookup = func(call context.Context) error {
				_, err := store.SetManualBlock(call, OperatorPrincipal(), org.ID, member, true)
				return err
			}
			if _, err := api.ChangeLifecycle(ctx, admin, org.ID, member, input, true); !errors.Is(err, ErrConflict) {
				t.Fatal("changed review", err)
			}
			provider.onLookup = nil
			checkPoll(1)
			input.Confirmation = ""
			review, err = api.ChangeLifecycle(ctx, admin, org.ID, member, input, false)
			if err != nil || !review.ManualBlock || !review.Departed || review.current(review.Authority) {
				t.Fatal("failed verification changed employment", err)
			}
			input.Confirmation = review.Confirmation
			if _, err := api.ChangeLifecycle(ctx, admin, org.ID, member, input, true); err != nil || provider.lookups.Load() != 1 {
				t.Fatal("return without event or prior login", err)
			}
			state, err := api.MemberLifecycle(ctx, admin, org.ID, member)
			if err != nil || state.Departed || !state.ManualBlock || !state.current(state.Authority) {
				t.Fatal("return missing", err)
			}
			checkPoll(2)
		})
	}
}

func TestLifecycleDingTalkChangedUserID(t *testing.T) {
	ctx := t.Context()
	store, apps, dir, verifier, app, member := reconciliationFixture(t)
	org := member.OrganizationID
	api := NewManagementService(store, apps, nil, time.Hour)
	admin := groupAdmin(t, store, org, 70)
	group, err := api.CreateGroup(ctx, admin, org, "Field", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := api.SetGroupMember(ctx, admin, org, group.ID, member.ID, 1, true); err != nil {
		t.Fatal(err)
	}
	stale := verifiedLogin(t, verifier, app)
	if err := dir.acceptDirectoryEvent(ctx, app, directoryEvent(app, "leave", "user_leave_org", time.Now().UnixMilli())); err != nil {
		t.Fatal(err)
	}
	returning := verifiedLogin(t, verifier, app)
	returning.member.UserID = "new-employee"
	if _, err := admitLogin(ctx, verifier, returning); !errors.Is(err, ErrNotFound) {
		t.Fatal("automatic reactivation disabled", err)
	}
	dir.provider = directoryDingTalkFunc(func(_ context.Context, _, _, _, union string) (dingtalk.Member, error) {
		if union != returning.member.UnionID {
			t.Fatal("wrong UnionID", union)
		}
		return returning.member, nil
	})
	apps.checker = testDingTalkChecks{apps.checker, dir.provider}
	change := LifecycleChange{Action: "rehire"}
	review, err := api.ChangeLifecycle(ctx, admin, org, member.ID, change, false)
	if err != nil {
		t.Fatal(err)
	}
	change.Confirmation = review.Confirmation
	if _, err := api.ChangeLifecycle(ctx, admin, org, member.ID, change, true); err != nil {
		t.Fatal("confirm return with new UserID", err)
	}
	var assigned bool
	if err := store.pool.QueryRow(ctx, "SELECT EXISTS(SELECT FROM member_group_memberships WHERE member_id=$1 AND group_id=$2)", member.ID, group.ID).Scan(&assigned); err != nil || !assigned {
		t.Fatal("group selection", assigned, err)
	}
	if result, err := dir.Reconcile(ctx, org); err != nil || result.Present != 1 {
		t.Fatal("current mapping unavailable to reconciliation", result, err)
	}
	stale.member.UserID = returning.member.UserID
	if _, err := admitLogin(ctx, verifier, stale); !errors.Is(err, ErrStaleVerification) {
		t.Fatal("revived pre-departure proof", err)
	}
	fresh := verifiedLogin(t, verifier, app)
	fresh.member.UserID = returning.member.UserID
	verified, err := admitLogin(ctx, verifier, fresh)
	if err != nil {
		t.Fatal(err)
	}
	members, err := store.EligibleMembers(ctx, verified.Factor.ID)
	if err != nil || len(members) != 1 || members[0].ID != member.ID {
		t.Fatal("changed Member or subject", members, err)
	}
}

func TestLifecycleDingTalkReturnConflict(t *testing.T) {
	ctx := t.Context()
	store, apps, dir, verifier, app, member := reconciliationFixture(t)
	org := member.OrganizationID
	api := NewManagementService(store, apps, nil, time.Hour)
	admin := groupAdmin(t, store, org, 70)
	other := verifiedLogin(t, verifier, app)
	other.member.UserID, other.member.UnionID = "occupied", "other-union"
	verified, err := admitLogin(ctx, verifier, other)
	if err != nil {
		t.Fatal(err)
	}
	if err := dir.acceptDirectoryEvent(ctx, app, directoryEvent(app, "leave", "user_leave_org", time.Now().UnixMilli())); err != nil {
		t.Fatal(err)
	}
	change := LifecycleChange{Action: "rehire"}
	review, err := api.ChangeLifecycle(ctx, admin, org, member.ID, change, false)
	if err != nil {
		t.Fatal(err)
	}
	change.Confirmation = review.Confirmation
	for _, employee := range []dingtalk.Member{
		{UnionID: "different", UserID: "example-employee"},
		{UnionID: "example-union"},
		{UnionID: "example-union", UserID: "occupied"},
		{UnionID: "example-union", UserID: "departing"},
	} {
		apps.checker = testDingTalkChecks{apps.checker, directoryDingTalkFunc(func(call context.Context, _, _, _, _ string) (dingtalk.Member, error) {
			if employee.UserID == "departing" {
				leave := directoryEvent(app, "next", "user_leave_org", time.Now().UnixMilli()+1)
				leave.UserIDs = []string{employee.UserID}
				if err := dir.acceptDirectoryEvent(call, app, leave); err != nil {
					t.Fatal(err)
				}
			}
			return employee, nil
		})}
		if _, err := api.ChangeLifecycle(ctx, admin, org, member.ID, change, true); !errors.Is(err, ErrConflict) {
			t.Fatal("expected conflicting evidence", employee, err)
		}
		state, err := readDirectorySnapshot(ctx, store.pool, org, member.ID)
		if err != nil || !state.departed || !state.externalDeparture || state.employeeID != "example-employee" {
			t.Fatal("failed confirmation changed the binding", state, err)
		}
	}
	members, err := store.EligibleMembers(ctx, verified.Factor.ID)
	if err != nil || len(members) != 1 || members[0].ID == member.ID {
		t.Fatal("unrelated Member affected", members, err)
	}
}

func TestLifecycleAssignmentRetention(t *testing.T) {
	ctx := t.Context()
	s, apps, dir, _, app, m := reconciliationFixture(t)
	org := m.OrganizationID
	api := NewManagementService(s, apps, nil, time.Hour)
	p := groupAdmin(t, s, s.SystemOrganizationID(), 68)
	if err := s.SetAdministrator(ctx, OperatorPrincipal(), org, m.ID, true); err != nil {
		t.Fatal(err)
	}
	state := func() LifecycleState {
		t.Helper()
		got, err := api.MemberLifecycle(ctx, p, org, m.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	before := state()
	if before.CreationSource != "external" || before.CreationProviderID != app.ProviderID || !before.current(before.Authority) {
		t.Fatal(before)
	}
	group := func(name string) string {
		g, err := api.CreateGroup(ctx, p, org, name, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = api.SetGroupMember(ctx, p, org, g.ID, m.ID, 1, true); err != nil {
			t.Fatal(err)
		}
		return g.ID
	}
	keep, drop := group("Field"), group("Old")
	application := func(name string) string {
		var client string
		if err := s.pool.QueryRow(ctx, `INSERT INTO oidc_clients(client_id,display_name,enabled,system,revision,registration,owner_organization_id,login_organization_id)
 VALUES(gen_random_uuid(),$2,true,false,1,'{"subjectKind":"member","redirect_uris":["https://example.test/callback"]}',$1,$1)
 RETURNING client_id`, org, name).Scan(&client); err != nil {
			t.Fatal(err)
		}
		current, err := api.ApplicationAdmission(ctx, p, "oidc", org, client, nil)
		if err != nil {
			t.Fatal(err)
		}
		change := &AdmissionChange{Mode: "selected", Revision: current.Revision, ActivationID: current.ActivationID, MemberIDs: []string{m.ID}, GroupIDs: []string{keep}}
		if _, err := api.ApplicationAdmission(ctx, p, "oidc", org, client, change); err != nil {
			t.Fatal(err)
		}
		return client
	}
	client := application("Current")
	sp := nameIDProvider(t, s, org, "current", "")
	original, err := allocateNameID(t, s, sp, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	shared := nameIDProvider(t, s, s.SystemOrganizationID(), "shared", "")
	shared.EnrollmentMode = SAMLOpen
	shared, err = s.PutSAMLServiceProvider(ctx, OperatorPrincipal(), shared, false)
	if err != nil {
		t.Fatal(err)
	}
	enroll := func(enabled bool) {
		t.Helper()
		if err := s.SetSAMLEnablement(ctx, OperatorPrincipal(), org, shared.ID, enabled); err != nil {
			t.Fatal(err)
		}
	}
	enroll(true)
	selectSAML := func(id string, members, groups []string) {
		t.Helper()
		current, err := api.ApplicationAdmission(ctx, p, "saml", org, id, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := api.ApplicationAdmission(ctx, p, "saml", org, id, &AdmissionChange{Revision: current.Revision, ActivationID: current.ActivationID, Mode: "selected", MemberIDs: members, GroupIDs: groups}); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{sp.ID, shared.ID} {
		selectSAML(id, []string{m.ID}, []string{keep})
	}
	var order int64
	if err := s.pool.QueryRow(ctx, "SELECT nextval('authentication_order')").Scan(&order); err != nil {
		t.Fatal(err)
	}
	leave := directoryEvent(app, "first", "user_leave_org", time.Now().UnixMilli())
	if err := dir.acceptDirectoryEvent(ctx, app, leave); err != nil {
		t.Fatal(err)
	}
	available := func(want int) {
		t.Helper()
		status, err := s.AdministratorStatus(ctx, OperatorPrincipal(), org)
		if err != nil || status.Available != want {
			t.Fatal("administrator availability", status, err)
		}
	}
	available(0)
	if err := dir.acceptDirectoryEvent(ctx, app, leave); err != nil || !state().Departed {
		t.Fatal("duplicate departure", err)
	}
	var groups, admissions, admins, events int
	if err := s.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM member_group_memberships WHERE member_id=$1),
 (SELECT count(*) FROM admission_members WHERE member_id=$1),(SELECT count(*) FROM administrators WHERE member_id=$1),
 (SELECT count(*) FROM management_events WHERE member_id=$1::uuid::text AND action='member.departure')`, m.ID).Scan(&groups, &admissions, &admins, &events); err != nil || groups != 2 || admissions != 3 || admins != 1 || events != 1 {
		t.Fatal(groups, admissions, admins, events, err)
	}
	change := LifecycleChange{Action: "rehire"}
	review, err := api.ChangeLifecycle(ctx, p, org, m.ID, change, false)
	if err != nil || len(review.AdmissionAfter) != 3 {
		t.Fatal(review, err)
	}
	if _, err := api.SetGroupMember(ctx, p, org, drop, m.ID, 2, false); err != nil {
		t.Fatal("remove a retained membership", err)
	}
	enroll(false)
	enroll(true)
	selectSAML(shared.ID, []string{}, []string{})
	change.Confirmation = review.Confirmation
	if _, err := api.ChangeLifecycle(ctx, p, org, m.ID, change, true); !errors.Is(err, ErrConflict) {
		t.Fatal("stale admission preview", err)
	}
	change.Confirmation = ""
	review, err = api.ChangeLifecycle(ctx, p, org, m.ID, change, false)
	if err != nil || len(review.AdmissionAfter) != 2 {
		t.Fatal(review, err)
	}
	change.Confirmation = review.Confirmation
	if _, err := api.ChangeLifecycle(ctx, p, org, m.ID, change, true); err != nil {
		t.Fatal(err)
	}
	available(1)
	if got := state(); got.Departed || got.Authority != before.Authority {
		t.Fatal(got)
	}
	if err := CheckMemberAdmission(ctx, s.pool, org, client, m.ID, 0); err != nil {
		t.Fatal(err)
	}
	if err := CheckSAMLAdmission(ctx, s.pool, org, sp.ID, m.ID, order); !errors.Is(err, ErrIneligible) {
		t.Fatal("pre-departure request survived", err)
	}
	if err := s.pool.QueryRow(ctx, "SELECT nextval('authentication_order')").Scan(&order); err != nil {
		t.Fatal(err)
	}
	if err := CheckSAMLAdmission(ctx, s.pool, org, sp.ID, m.ID, order); err != nil {
		t.Fatal(err)
	}
	if restored, err := allocateNameID(t, s, sp, m.ID); err != nil || restored != original {
		t.Fatal("changed pairwise NameID", err)
	}
	if err := CheckSAMLAdmission(ctx, s.pool, org, shared.ID, m.ID, order); !errors.Is(err, ErrIneligible) {
		t.Fatal("return ignored current admission", err)
	}
}

func TestLifecycleReturningAdministrator(t *testing.T) {
	ctx := t.Context()
	s, apps, dir, verifier, app, m := reconciliationFixture(t)
	org := m.OrganizationID
	admin := groupAdmin(t, s, org, 68)
	service := NewManagementService(s, apps, nil, time.Hour)
	if err := service.SetAdministrator(ctx, admin, org, m.ID, true); err != nil {
		t.Fatal(err)
	}
	verified, err := admitLogin(ctx, verifier, verifiedLogin(t, verifier, app))
	if err != nil {
		t.Fatal(err)
	}
	actor := administratorActor(t, s, m, verified.Factor)
	if _, err := s.pool.Exec(ctx, "UPDATE dingtalk_applications SET auto_reactivate_members=true WHERE provider_id=$1", app.ProviderID); err != nil {
		t.Fatal(err)
	}
	for i, revoke := range []bool{false, true} {
		if err := dir.acceptDirectoryEvent(ctx, app, directoryEvent(app, string(rune('a'+i)), "user_leave_org", time.Now().UnixMilli()+int64(i))); err != nil {
			t.Fatal(err)
		}
		detail, err := service.Member(ctx, admin, org, m.ID)
		if err != nil || !detail.Lifecycle.Departed || !slices.Contains(detail.AdministratorIDs, m.ID) {
			t.Fatal("departure", detail, err)
		}
		if _, err := service.Actor(ctx, m.ID, actor.GrantID); !errors.Is(err, ErrManagementSession) {
			t.Fatal("departed administrator retained access", err)
		}
		if revoke {
			if err := service.SetAdministrator(ctx, admin, org, m.ID, false); err != nil {
				t.Fatal("revoke during absence", err)
			}
		}
		if _, err := admitLogin(ctx, verifier, verifiedLogin(t, verifier, app)); err != nil {
			t.Fatal(err)
		}
		status, err := s.AdministratorStatus(ctx, OperatorPrincipal(), org)
		if err != nil || status.Available != 2-i {
			t.Fatal("current roles on automatic reactivation", status, err)
		}
		if _, err := service.Actor(ctx, m.ID, actor.GrantID); !errors.Is(err, ErrManagementSession) {
			t.Fatal("return revived a management grant", err)
		}
	}
}

func TestLifecycleAPIScopeSelections(t *testing.T) {
	ctx := t.Context()
	s, apps, dir, _, app, m := reconciliationFixture(t)
	org := m.OrganizationID
	p := groupAdmin(t, s, org, 76)
	service := NewManagementService(s, apps, nil, time.Hour)
	client, err := service.CreateOIDCApplication(ctx, p, org, OIDCApplication{DisplayName: "Reader", RedirectURIs: []string{"https://app.example.test/callback"}, Audience: OIDCOwnerOnly}, strings.Repeat("a", 64), OIDCURLPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	id := client.ClientID
	seedVerifiedDomain(t, s, org, "example.test")
	api, err := service.CreateAPIResource(ctx, p, org, apiTestIssuer, apiTestInput("https://reports.example.test"))
	if err != nil {
		t.Fatal(err)
	}
	view, err := service.APIAccess(ctx, p, org, id, api.ID)
	if err != nil {
		t.Fatal(err)
	}
	change := APIAccessChange{ExpectedReview: view.Review}
	for _, role := range []string{"resource", "client", "consumer"} {
		change.Decisions = append(change.Decisions, APIDecision{Authority: role, Scopes: []string{"read"}})
	}
	g, err := service.CreateGroup(ctx, p, org, "Readers", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.SetGroupMember(ctx, p, org, g.ID, m.ID, 1, true); err != nil {
		t.Fatal(err)
	}
	change.Decisions[2].Selections = []APIScopeSelection{{Scope: "read", Mode: "selected", MemberIDs: []string{m.ID}, GroupIDs: []string{g.ID}}}
	if err := service.SetAPIAccess(ctx, p, org, id, api.ID, change); err != nil {
		t.Fatal(err)
	}
	paths := func(want int) string {
		t.Helper()
		var rev string
		var n int
		if err := s.pool.QueryRow(ctx, `SELECT p.revision,count(a.member_id)
 FROM oauth_api_scope_policies p LEFT JOIN oauth_api_scope_paths a USING(organization_id,client_id,resource_id,scope)
 WHERE p.organization_id=$1 AND p.client_id=$2 AND p.resource_id=$3 AND p.selected
 GROUP BY p.revision`, org, id, api.ID).Scan(&rev, &n); err != nil || n != want {
			t.Fatal("API paths", n, err)
		}
		return rev
	}
	rev := paths(2)
	for _, pause := range []bool{true, false} {
		if _, err := s.SetManualBlock(ctx, OperatorPrincipal(), org, m.ID, pause); err != nil || paths(2) != rev {
			t.Fatal("pause changed selection", err)
		}
	}
	var grant, pending string
	if err := s.pool.QueryRow(ctx, `WITH session AS (
 INSERT INTO authentication_sessions(id,secret_hash,verification,expires_at,absolute_expires_at)
 VALUES(gen_random_uuid(),gen_random_uuid()::text,'{}',now()+interval '1 hour',now()+interval '2 hours') RETURNING id)
 INSERT INTO oidc_grants(id,client_id,session_id,data,expires_at,absolute_expires_at)
 SELECT gen_random_uuid(),$1,id,jsonb_build_object('organizationId',$2::uuid,'memberId',$3::uuid,'scopes',
 jsonb_build_array($4::text)),now()+interval '1 hour',now()+interval '2 hours' FROM session RETURNING id`, id, org, m.ID, api.ScopeToken("read")).Scan(&grant); err != nil {
		t.Fatal(err)
	}
	if err := s.pool.QueryRow(ctx, `INSERT INTO authentication_requests(id,client_id,data,code_hash,expires_at)
 SELECT gen_random_uuid(),client_id,data,gen_random_uuid()::text,now()+interval '1 minute'
 FROM oidc_grants WHERE id=$1 RETURNING id`, grant).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if err := dir.acceptDirectoryEvent(ctx, app, directoryEvent(app, "departure", "user_leave_org", time.Now().UnixMilli())); err != nil {
		t.Fatal(err)
	}
	if paths(2) != rev {
		t.Fatal("departure changed assignments")
	}
	if _, err := dir.Reconcile(ctx, org); err != nil {
		t.Fatal(err)
	}
	rehire := LifecycleChange{Action: "rehire"}
	review, err := service.ChangeLifecycle(ctx, p, org, m.ID, rehire, false)
	if err != nil {
		t.Fatal(err)
	}
	rehire.Confirmation = review.Confirmation
	if _, err = service.ChangeLifecycle(ctx, p, org, m.ID, rehire, true); err != nil {
		t.Fatal(err)
	}
	paths(2)
	if _, err := service.SetGroupMember(ctx, p, org, g.ID, m.ID, 2, false); err != nil {
		t.Fatal(err)
	}
	paths(1)
	var revoked bool
	if err := s.pool.QueryRow(ctx, `SELECT g.revoked_at IS NOT NULL AND r.consumed_at IS NOT NULL
 FROM oidc_grants g, authentication_requests r WHERE g.id=$1 AND r.id=$2`, grant, pending).Scan(&revoked); err != nil || !revoked {
		t.Fatal("rehire revived grant or code", err)
	}
}

func TestAdministratorLocalAuthorityDeparture(t *testing.T) {
	ctx := t.Context()
	s, apps, dir, verifier, app, m := reconciliationFixture(t)
	org := m.OrganizationID
	api := NewManagementService(s, apps, nil, time.Hour)
	if err := s.SetAdministrator(ctx, OperatorPrincipal(), org, m.ID, true); err != nil {
		t.Fatal(err)
	}
	verified, err := admitLogin(ctx, verifier, verifiedLogin(t, verifier, app))
	if err != nil {
		t.Fatal(err)
	}
	actor := administratorActor(t, s, m, verified.Factor)
	phone := boundPhone(t, s, org, m.ID, "+12025550103")
	move := LifecycleChange{Action: "assign", Authority: "local"}
	review, err := api.ChangeLifecycle(ctx, actor.Principal(), org, m.ID, move, false)
	if err != nil {
		t.Fatal(err)
	}
	move.Confirmation = review.Confirmation
	if _, err = api.ChangeLifecycle(ctx, actor.Principal(), org, m.ID, move, true); err != nil {
		t.Fatal(err)
	}
	if _, err = api.Actor(ctx, m.ID, actor.GrantID); err != nil {
		t.Fatal("switch retired eligible access", err)
	}
	if err := dir.acceptDirectoryEvent(ctx, app, directoryEvent(app, "secondary", "user_leave_org", time.Now().UnixMilli())); err != nil {
		t.Fatal(err)
	}
	if _, err := api.Actor(ctx, m.ID, actor.GrantID); !errors.Is(err, ErrManagementSession) {
		t.Fatal("DingTalk grant survived departure", err)
	}
	if status, err := s.AdministratorStatus(ctx, OperatorPrincipal(), org); err != nil || status.Available != 1 {
		t.Fatal(status, err)
	}
	if phoneAccess, err := s.Eligibility(ctx, org, m.ID, phone.ID, "phone"); err != nil || !phoneAccess.Eligible {
		t.Fatal(phoneAccess, err)
	}
}

func TestLifecycleAuthorityAndExpiry(t *testing.T) {
	ctx := t.Context()
	s, apps, dir, _, app, m := reconciliationFixture(t)
	org := m.OrganizationID
	api := NewManagementService(s, apps, nil, time.Hour)
	p := groupAdmin(t, s, org, 70)
	phone := boundPhone(t, s, org, m.ID, "+12025550102")
	eligible := func(want bool) {
		t.Helper()
		v, err := s.Eligibility(ctx, org, m.ID, phone.ID, "phone")
		if err != nil || v.Eligible != want {
			t.Fatal(v, err)
		}
	}
	var before, exact, absent bool
	if err := s.pool.QueryRow(ctx, `SELECT employment_current(now()-interval '72 hours'+interval '1 microsecond',now()),
 employment_current(now()-interval '72 hours',now()),employment_current(NULL,now())`).Scan(&before, &exact, &absent); err != nil || !before || exact || absent {
		t.Fatal(before, exact, absent, err)
	}
	eligible(true)
	for _, value := range []string{"clock_timestamp()-interval '72 hours'", "NULL"} {
		if _, err := s.pool.Exec(ctx, "UPDATE member_auth_factor_bindings SET employment_confirmed_at="+value+" WHERE provider_id=$1", app.ProviderID); err != nil {
			t.Fatal(err)
		}
		eligible(false)
	}
	if _, err := dir.Reconcile(ctx, org); err != nil {
		t.Fatal(err)
	}
	eligible(true)
	snap, err := readDirectorySnapshot(ctx, s.pool, org, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	creds, err := apps.loadSource(ctx, org, app.ProviderID)
	if err != nil {
		t.Fatal(err)
	}
	move := LifecycleChange{Action: "assign", Authority: "local"}
	if _, err := api.ChangeLifecycle(ctx, Principal{kind: accountPrincipal}, org, m.ID, move, false); !errors.Is(err, ErrForbidden) {
		t.Fatal("self reassignment", err)
	}
	r, err := api.ChangeLifecycle(ctx, p, org, m.ID, move, false)
	if err != nil {
		t.Fatal(err)
	}
	move.Confirmation = r.Confirmation
	if _, err = api.ChangeLifecycle(ctx, p, org, m.ID, move, true); err != nil {
		t.Fatal(err)
	}
	if err := dir.persistObservation(ctx, creds, m.ID, snap, dingtalk.Member{}, true, nil); !errors.Is(err, ErrConflict) {
		t.Fatal("delayed evidence committed", err)
	}
	if err := dir.acceptDirectoryEvent(ctx, app, directoryEvent(app, "secondary", "user_leave_org", time.Now().UnixMilli())); err != nil {
		t.Fatal(err)
	}
	eligible(true)
	state, err := api.MemberLifecycle(ctx, p, org, m.ID)
	if err != nil || state.Departed || state.Authority != "local" || state.CreationSource != "external" || !state.Sources[0].Departed {
		t.Fatal(state, err)
	}
	move = LifecycleChange{Action: "assign", Authority: snap.bindingID}
	if _, err = api.ChangeLifecycle(ctx, p, org, m.ID, move, false); !errors.Is(err, ErrIneligible) {
		t.Fatal("assigned departed source", err)
	}
	if _, err := dir.Reconcile(ctx, org); err != nil {
		t.Fatal(err)
	}
	r, err = api.ChangeLifecycle(ctx, p, org, m.ID, move, false)
	if err != nil {
		t.Fatal(err)
	}
	move.Confirmation = r.Confirmation
	if _, err = api.ChangeLifecycle(ctx, p, org, m.ID, move, true); err != nil {
		t.Fatal(err)
	}
	impact, err := api.PreviewProviderDeletion(ctx, p, org, "dingtalk", app.ProviderID)
	if err != nil || impact.LosingLastSignIn != 1 {
		t.Fatal(impact, err)
	}
	if err := api.DeleteProvider(ctx, p.WithImpactConfirmation(impact.Confirmation), org, "dingtalk", app.ProviderID, impact.Revision, 1, 1); err != nil {
		t.Fatal(err)
	}
	eligible(false)
	state, err = api.MemberLifecycle(ctx, p, org, m.ID)
	if err != nil || state.Authority != "local" || !state.ManualBlock || len(state.Sources) != 0 {
		t.Fatal(state, err)
	}
}

func TestLifecycleUpgrade(t *testing.T) {
	ctx, dsn := t.Context(), schema53Database(t)
	db := recoveryConnection(t, dsn)
	var org string
	if err := db.QueryRow(ctx, "INSERT INTO organizations(id,name) VALUES(gen_random_uuid(),'Legacy') RETURNING id").Scan(&org); err != nil {
		t.Fatal(err)
	}
	source := func(name string) string {
		var id string
		if err := db.QueryRow(ctx, `INSERT INTO feishu_applications(organization_id,provider_id,display_name,enabled,tenant_key,client_id,revision,secret_ciphertext,auto_create_members)
 VALUES($1,gen_random_uuid(),$2,true,'example',$2,1,'synthetic',true) RETURNING provider_id`, org, name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	first, second := source("primary"), source("secondary")
	type expectation struct {
		id, authority, creation string
		manual, departed        bool
	}
	var expected []expectation
	for _, name := range []string{"none", "one", "multiple", "local", "external", "revoked", "blocked", "departed", "conflicting", "unchecked"} {
		e := expectation{authority: "local", creation: "unknown", manual: name == "blocked", departed: name == "departed"}
		if err := db.QueryRow(ctx, "INSERT INTO members(id,organization_id,display_name,manual_block) VALUES(gen_random_uuid(),$1,$2,$3) RETURNING id", org, name, e.manual).Scan(&e.id); err != nil {
			t.Fatal(err)
		}
		evidence := func(action, provider string) {
			if _, err := db.Exec(ctx, `INSERT INTO management_events(actor,organization_id,member_id,action,changes) VALUES('operator',$1,$2,$3,jsonb_build_object('providerId',$4::text))`, org, e.id, action, provider); err != nil {
				t.Fatal(err)
			}
		}
		if name == "local" {
			evidence("member.create", "")
			e.creation = "local"
		}
		if name == "external" || name == "conflicting" {
			evidence("member.directoryProvision", first)
			e.creation = "external"
		}
		if name == "conflicting" {
			evidence("member.directoryProvision", second)
			e.creation = "unknown"
		}
		bind := func(provider string) string {
			var b string
			err := db.QueryRow(ctx, `WITH f AS (INSERT INTO authentication_factors(id,type,provider_id,subject) VALUES(gen_random_uuid(),'feishu',$1,$2) RETURNING id)
 INSERT INTO member_auth_factor_bindings(id,member_id,organization_id,authentication_factor_id,factor_type,provider_id)
 SELECT gen_random_uuid(),$3,$4,id,'feishu',$1 FROM f RETURNING id`, provider, name, e.id, org).Scan(&b)
			if err != nil {
				t.Fatal(err)
			}
			if name != "unchecked" {
				if _, err = db.Exec(ctx, "INSERT INTO feishu_memberships(binding_id,departed,checked_at) VALUES($1,$2,now())", b, e.departed); err != nil {
					t.Fatal(err)
				}
			}
			if name == "revoked" {
				if _, err = db.Exec(ctx, "UPDATE member_auth_factor_bindings SET status='revoked',revoked_at=now() WHERE id=$1", b); err != nil {
					t.Fatal(err)
				}
			}
			return b
		}
		if name != "none" {
			b := bind(first)
			if name == "multiple" || name == "external" {
				bind(second)
			}
			if name == "one" || name == "external" || e.manual || e.departed {
				e.authority = b
			}
		}
		expected = append(expected, e)
	}
	closeUpgradeFixture(t, db)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil {
		t.Fatal(err)
	}
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, want := range expected {
		got, err := readLifecycle(ctx, s.pool, ParseKey[Organization](org), ParseKey[Member](want.id))
		if err != nil || got.CreationSource != want.creation || got.Authority != want.authority || got.ManualBlock != want.manual || got.Departed != want.departed {
			t.Fatal(want, got, err)
		}
	}
	providers, err := s.Providers(ctx, org)
	if err != nil || len(providers) != 2 {
		t.Fatal(err)
	}
	for _, app := range providers {
		if !app.AutoCreateMembers || app.AutoReactivateMembers {
			t.Fatal(app)
		}
	}
}

func TestDirectoryBindingUpgrade(t *testing.T) {
	ctx, dsn := t.Context(), schema53Database(t)
	db := recoveryConnection(t, dsn)
	for _, step := range []string{upgrade54, upgrade55, upgrade56, upgrade57, upgrade58, upgrade59, upgrade60, upgrade61, upgrade62} {
		if _, err := db.Exec(ctx, step); err != nil {
			t.Fatal(err)
		}
	}
	var org, member, ding, fei string
	if err := db.QueryRow(ctx, `INSERT INTO organizations(id,display_name) VALUES(gen_random_uuid(),'Previous') RETURNING id`).Scan(&org); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `INSERT INTO members(id,organization_id,display_name,external_departure)
 VALUES(gen_random_uuid(),$1,'Former',true) RETURNING id`, org).Scan(&member); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `INSERT INTO dingtalk_applications(organization_id,provider_id,corp_id,client_id,revision,secret_ciphertext)
 VALUES($1,gen_random_uuid(),'example-corp','example-client',1,'synthetic') RETURNING provider_id`, org).Scan(&ding); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `INSERT INTO feishu_applications(organization_id,provider_id,display_name,enabled,tenant_key,client_id,revision,secret_ciphertext)
 VALUES($1,gen_random_uuid(),'Feishu',true,'example','example',1,'synthetic') RETURNING provider_id`, org).Scan(&fei); err != nil {
		t.Fatal(err)
	}
	sources := map[string]string{"dingtalk": ding, "feishu": fei}
	for kind, id := range sources {
		if _, err := db.Exec(ctx, `WITH f AS (INSERT INTO authentication_factors(id,type,provider_id,subject)
 VALUES(gen_random_uuid(),$3,$4,'former') RETURNING id)
 INSERT INTO member_auth_factor_bindings(id,member_id,organization_id,authentication_factor_id,factor_type,provider_id)
 SELECT gen_random_uuid(),$1,$2,f.id,$3,$4 FROM f`, member, org, kind, id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(ctx, `INSERT INTO dingtalk_identities(member_id,organization_id,provider_id,union_id,external_member_id,verified_at)
 VALUES($1,$2,$3,'former','previous-user',now())`, member, org, ding); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `UPDATE member_auth_factor_bindings SET status='revoked',revoked_at=now() WHERE member_id=$1`, member); err != nil {
		t.Fatal(err)
	}
	closeUpgradeFixture(t, db)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil {
		t.Fatal(err)
	}
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var preserved bool
	if err = s.pool.QueryRow(ctx, `SELECT (SELECT count(*)=1 AND bool_and(external_departure) FROM members WHERE organization_id=$1)
 AND (SELECT count(*)=2 AND bool_and(b.status='revoked' AND b.revoked_at IS NOT NULL AND f.status='disabled' AND f.subject='former')
 FROM member_auth_factor_bindings b JOIN authentication_factors f ON f.id=b.authentication_factor_id WHERE b.member_id=$2)
 AND NOT EXISTS(SELECT FROM dingtalk_identities WHERE member_id=$2)`, org, member).Scan(&preserved); err != nil || !preserved {
		t.Fatal("history or access changed", err)
	}
	for kind, id := range sources {
		factor, err := s.EnsureFactor(ctx, kind, id, "former")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.BindFactor(ctx, OperatorPrincipal(), org, member, factor.ID); err != nil {
			t.Fatal("slot not released", err)
		}
		if access, err := s.Eligibility(ctx, org, member, factor.ID, kind); err != nil || access.Eligible {
			t.Fatal("binding reactivated departed Member", err)
		}
	}
}

func TestLifecyclePendingDepartureUpgrade(t *testing.T) {
	ctx, dsn := t.Context(), schema53Database(t)
	db := recoveryConnection(t, dsn)
	for _, step := range []string{upgrade54, upgrade55, upgrade56, upgrade57, upgrade58, upgrade59, upgrade60, upgrade61} {
		if _, err := db.Exec(ctx, step); err != nil {
			t.Fatal(err)
		}
	}
	// A pending correction in the previous release has already lost its assignments.
	if _, err := db.Exec(ctx, `DO $$
 DECLARE org uuid := gen_random_uuid(); employee uuid := gen_random_uuid();
 source uuid := gen_random_uuid(); factor uuid := gen_random_uuid();
 binding uuid := gen_random_uuid(); team uuid := gen_random_uuid();
 BEGIN
 INSERT INTO organizations(id,display_name) VALUES(org,'Previous');
 INSERT INTO feishu_applications(organization_id,provider_id,display_name,enabled,tenant_key,client_id,revision,secret_ciphertext)
 VALUES(org,source,'Directory',true,'example','example',1,'synthetic');
 INSERT INTO members(id,organization_id,display_name,external_departure) VALUES(employee,org,'Former',true);
 INSERT INTO authentication_factors(id,type,provider_id,subject) VALUES(factor,'feishu',source,'example');
 INSERT INTO member_auth_factor_bindings(id,member_id,organization_id,authentication_factor_id,factor_type,provider_id,employment_departed)
 VALUES(binding,employee,org,factor,'feishu',source,true);
 UPDATE members SET authority_kind='external',authority_binding_id=binding WHERE id=employee;
 INSERT INTO member_groups(id,organization_id,display_name) VALUES(team,org,'Former team');
 INSERT INTO member_departures(member_id,organization_id,binding_id,administrator,group_count,application_count)
 VALUES(employee,org,binding,true,1,0);
 INSERT INTO departed_group_memberships VALUES(employee,org,team);
 INSERT INTO management_events(actor,organization_id,member_id,action,changes)
 VALUES('employment',org,employee,'member.departure',jsonb_build_object('groupIds',jsonb_build_array(team)));
 END $$`); err != nil {
		t.Fatal(err)
	}
	closeUpgradeFixture(t, db)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil {
		t.Fatal(err)
	}
	db = recoveryConnection(t, dsn)
	var preserved bool
	if err := db.QueryRow(ctx, `SELECT m.external_departure AND b.employment_departed
 AND to_regclass('member_departures') IS NULL
 AND NOT EXISTS(SELECT FROM administrators WHERE member_id=m.id)
 AND NOT EXISTS(SELECT FROM member_group_memberships WHERE member_id=m.id)
 AND EXISTS(SELECT FROM management_events WHERE member_id=m.id::text AND action='member.departure' AND changes ? 'groupIds')
 FROM members m JOIN member_auth_factor_bindings b ON b.id=m.authority_binding_id WHERE m.display_name='Former'`).Scan(&preserved); err != nil || !preserved {
		t.Fatal("lost departure evidence or revived an assignment", err)
	}
}

func TestLifecycleSwitchesAndPause(t *testing.T) {
	ctx := t.Context()
	s, apps, dir, v, app, m := reconciliationFixture(t)
	org := m.OrganizationID
	p := groupAdmin(t, s, org, 73)
	api := NewManagementService(s, apps, nil, time.Hour)
	f := boundPhone(t, s, org, m.ID, "+12025550103")
	configure := func(enabled, create, reactivate bool) {
		t.Helper()
		input := ProviderInput{DisplayName: app.DisplayName, TenantID: app.CorpID, ClientID: app.ClientID, Enabled: &enabled, AutoCreateMembers: &create, AutoReactivateMembers: &reactivate, ExpectedRevision: app.Revision}
		updated, err := api.ConfigureProvider(ctx, p, org, "dingtalk", app.ProviderID, input)
		var impact *AdministratorImpact
		if errors.As(err, &impact) {
			updated, err = api.ConfigureProvider(ctx, p.WithImpactConfirmation(impact.Confirmation), org, "dingtalk", app.ProviderID, input)
		}
		if err != nil || updated.Enabled != enabled || updated.AutoCreateMembers != create || updated.AutoReactivateMembers != reactivate {
			t.Fatal(updated, err)
		}
		app, err = apps.Inspect(ctx, org)
		if err != nil {
			t.Fatal(err)
		}
	}
	eligible := func(want bool) {
		t.Helper()
		got, err := s.Eligibility(ctx, org, m.ID, f.ID, "phone")
		if err != nil || got.Eligible != want {
			t.Fatal(got, err)
		}
	}
	configure(false, true, false)
	eligible(false)
	configure(true, true, false)
	eligible(false)
	if _, err := dir.Reconcile(ctx, org); err != nil {
		t.Fatal(err)
	}
	eligible(true)
	for i, combo := range []struct{ create, reactivate bool }{{false, false}, {false, true}, {true, false}, {true, true}} {
		configure(true, combo.create, combo.reactivate)
		id := string(rune('A' + i))
		proof := verifiedLogin(t, v, app)
		proof.member.UnionID = "union-" + id
		proof.member.UserID = "employee-" + id
		_, err := admitLogin(ctx, v, proof)
		if combo.create && err != nil || !combo.create && !errors.Is(err, ErrMemberCreationDisabled) {
			t.Fatal(combo, err)
		}
		if err = dir.acceptDirectoryEvent(ctx, app, directoryEvent(app, id, "user_leave_org", time.Now().UnixMilli())); err != nil {
			t.Fatal(err)
		}
		eligible(false)
		app, err = apps.Inspect(ctx, org)
		if err != nil {
			t.Fatal(err)
		}
		_, err = admitLogin(ctx, v, verifiedLogin(t, v, app))
		if (err == nil) != combo.reactivate {
			t.Fatal(combo, err)
		}
		eligible(combo.reactivate)
	}
}

func TestLifecycleDepartureDuringRosterChange(t *testing.T) {
	ctx := t.Context()
	s, apps, dir, _, app, m := reconciliationFixture(t)
	api := NewManagementService(s, apps, nil, time.Hour)
	p := groupAdmin(t, s, m.OrganizationID, 77)
	group, err := api.CreateGroup(ctx, p, m.OrganizationID, "Concurrent", "")
	if err != nil {
		t.Fatal(err)
	}

	// A concurrent departure must block access without losing the roster edit.
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err = managementLock(ctx, tx); err != nil {
		t.Fatal(err)
	}
	leave := directoryEvent(app, "concurrent", "user_leave_org", time.Now().UnixMilli())
	done := make(chan error, 1)
	go func() { done <- dir.acceptDirectoryEvent(ctx, app, leave) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted
   AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-done:
			t.Fatal("departure bypassed an uncommitted roster change", err)
		case <-time.After(10 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatal("departure did not reach the roster change")
		}
	}
	if _, err = tx.Exec(ctx, "INSERT INTO member_group_memberships(organization_id,group_id,member_id) VALUES($1,$2,$3)", m.OrganizationID, group.ID, m.ID); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	state, err := api.MemberLifecycle(ctx, p, m.OrganizationID, m.ID)
	if err != nil || !state.Departed {
		t.Fatal(state, err)
	}
	var retained bool
	if err := s.pool.QueryRow(ctx, "SELECT EXISTS(SELECT FROM member_group_memberships WHERE member_id=$1 AND group_id=$2)", m.ID, group.ID).Scan(&retained); err != nil || !retained {
		t.Fatal("lost concurrent membership", err)
	}
}
