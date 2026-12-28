//go:build integration

package oidcprovider

import (
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/feishu"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestManagementLifecycle(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	if err := f.store.SetAdministrator(ctx, identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server := adminFixture(t, f)
	server.signIn(f, f.member.ID)
	org := f.member.OrganizationID
	m, err := f.store.CreateMember(ctx, identity.OperatorPrincipal(), org, "Local")
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/organizations/" + org + "/members/" + m.ID
	got := server.request("GET", path+"?view=detail", "", 200)["lifecycle"].(map[string]any)
	if got["authority"] != "local" {
		t.Fatal(got)
	}
	if _, err = f.store.Database().Exec(ctx, "UPDATE members SET external_departure=true WHERE id=$1", m.ID); err != nil {
		t.Fatal(err)
	}
	path += "/lifecycle"
	change := `{"action":"rehire"}`
	server.call("POST", path+"/preview", "invalid", change, 401)
	server.request("POST", "/api/v1/organizations/"+f.otherMember.OrganizationID+"/members/"+f.otherMember.ID+"/lifecycle/preview", change, 403)
	review := server.request("POST", path+"/preview", change, 200)
	server.request("PUT", path, `{"action":"rehire","confirmation":"`+review["confirmation"].(string)+`"}`, 200)
	ageManagementLogin(t, f)
	result := server.request("POST", path+"/preview", change, 401)
	if result["code"] != "insufficient_user_authentication" {
		t.Fatal("missing recent authentication challenge")
	}
}

func TestLifecycleConflictingSources(t *testing.T) {
	for _, authority := range []string{"local", "dingtalk", "feishu"} {
		t.Run(authority, func(t *testing.T) {
			ctx := t.Context()
			f, fs, id, page := feishuAccountFixture(t)
			f.status(f.call(f.browser, "GET", startFeishuAccount(f, page, id), nil, nil), 200)
			dt, apps := enableDingTalk(t, f, true)
			org := f.member.OrganizationID
			app, err := apps.Inspect(ctx, org)
			if err != nil {
				t.Fatal(err)
			}
			factor, err := f.store.EnsureFactor(ctx, "dingtalk", app.ProviderID, "example-union")
			if err != nil {
				t.Fatal(err)
			}
			if _, err = f.store.BindFactor(ctx, identity.OperatorPrincipal(), org, f.member.ID, factor.ID); err != nil {
				t.Fatal(err)
			}
			proof, err := f.service.dingtalk.Verify(ctx, app.LoginContext(), "synthetic-code")
			if err != nil {
				t.Fatal(err)
			}
			if err = pgx.BeginFunc(ctx, f.store.Database(), func(tx pgx.Tx) error { _, err := f.service.dingtalk.Admit(ctx, tx, proof); return err }); err != nil {
				t.Fatal(err)
			}
			var kind string
			if err = f.store.Database().QueryRow(ctx, "SELECT authority_kind FROM members WHERE id=$1", f.member.ID).Scan(&kind); err != nil || kind != "local" {
				t.Fatal("link transferred authority", err)
			}
			if authority != "local" {
				if _, err = f.store.Database().Exec(ctx, `UPDATE members m SET authority_kind='external',authority_binding_id=b.id FROM member_auth_factor_bindings b WHERE m.id=$1 AND m.id=b.member_id AND b.factor_type=$2`, f.member.ID, authority); err != nil {
					t.Fatal(err)
				}
			}
			login, v := f.loginPage(exampleClientID, "openid offline_access")
			r := f.exchange(exampleClientID, f.complete(login, f.member.ID), v)
			f.status(r, 200)
			tokens := jsonObject(t, r)
			observe := func(source string, left bool) {
				t.Helper()
				if source == "dingtalk" {
					dt.directoryError = nil
					if left {
						dt.directoryError = dingtalk.ErrNotMember
					}
					if _, err := f.directory.Reconcile(ctx, org); err != nil {
						t.Fatal(err)
					}
				} else {
					fs.membershipDeparted.Store(left)
					if !left {
						if err := verifyFeishuReturn(t, f, f.service.feishu, id); err != nil {
							t.Fatal(err)
						}
					} else if _, err := f.service.feishu.ReconcileMemberships(ctx); err != nil {
						t.Fatal(err)
					}
				}
			}
			primary, secondary := "dingtalk", "feishu"
			if authority == "feishu" {
				primary, secondary = secondary, primary
			}
			observe(secondary, true)
			assertFeishuDeparture(t, f, false)
			r = f.refresh(exampleClientID, tokens["refresh_token"].(string), "")
			f.status(r, 200)
			tokens = jsonObject(t, r)
			observe(secondary, false)
			start := time.Now()
			observe(primary, true)
			assertFeishuDeparture(t, f, authority != "local")
			if authority == "local" {
				f.status(f.refresh(exampleClientID, tokens["refresh_token"].(string), ""), 200)
			} else {
				f.invalidRefresh(exampleClientID, tokens["refresh_token"].(string))
				f.status(f.userinfo(tokens["access_token"].(string)), 401)
				t.Logf("synthetic reconciliation through online rejection took %s", time.Since(start))
				observe(secondary, false)
				assertFeishuDeparture(t, f, true)
			}
		})
	}
}

func TestLifecycleOutageAcrossProtocols(t *testing.T) {
	f, provider, id := admittedFeishuFixture(t)
	sp := enableSAML(t, f)
	checks := provider.membershipCalls.Load()
	login, v := f.loginPage(exampleClientID, "openid offline_access")
	r := f.exchange(exampleClientID, f.complete(login, f.member.ID), v)
	f.status(r, 200)
	tokens := jsonObject(t, r)
	login, v = f.loginPage(exampleClientID, "openid offline_access")
	code := f.complete(login, f.member.ID)
	saml := samlPage(t, f, sp)
	if provider.membershipCalls.Load() != checks {
		t.Fatal("SSO or code redemption queried Feishu")
	}
	provider.membershipError = feishu.ErrUnavailable
	if _, err := f.service.feishu.ReconcileMemberships(t.Context()); !errors.Is(err, identity.ErrFeishuReconciliationIncomplete) {
		t.Fatal(err)
	}
	f.status(f.userinfo(tokens["access_token"].(string)), 200)
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE member_auth_factor_bindings SET employment_confirmed_at=now()-interval '72 hours' WHERE provider_id=$1", id); err != nil {
		t.Fatal(err)
	}
	restarted, err := identity.NewFeishuApplications(f.store, providerKey(t, f), provider)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = restarted.ReconcileMemberships(t.Context()); !errors.Is(err, identity.ErrFeishuReconciliationIncomplete) {
		t.Fatal(err)
	}
	f.status(f.userinfo(tokens["access_token"].(string)), 401)
	f.status(f.exchange(exampleClientID, code, v), 400)
	f.invalidRefresh(exampleClientID, tokens["refresh_token"].(string))
	assertion := f.submit(saml.body, "continue", url.Values{"member": {f.member.ID}, "consent": {"yes"}})
	if strings.Contains(assertion.body, "SAMLResponse") {
		t.Fatal("issued while suspended")
	}
	reused, _ := f.loginPage(exampleClientID, "openid")
	if strings.Contains(reused.body, `value="`+f.member.ID+`"`) {
		t.Fatal("SSO reused stale authority")
	}
	assertFeishuDeparture(t, f, false)
	provider.membershipError = nil
	if _, err = restarted.ReconcileMemberships(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.status(f.userinfo(tokens["access_token"].(string)), 200)
}
