//go:build integration

package oidcprovider

import (
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/directory"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

type testDingTalk struct {
	jobNumber          string
	calls              atomic.Int64
	before             func()
	fail               bool
	authorizationError error
	directoryError     error
	searchBefore       func()
	searchError        error
	directoryBefore    func()
	directoryCalls     atomic.Int64
}

func (provider *testDingTalk) CheckAuthorization(context.Context, string, string, string) error {
	return provider.authorizationError
}
func (provider *testDingTalk) Login(_ context.Context, corp, client, secret, code string, field *directory.Username) (dingtalk.Member, error) {
	provider.calls.Add(1)
	if field != nil && field.Source == "jobNumber" {
		field.Value = provider.jobNumber
	}
	if provider.before != nil {
		provider.before()
	}
	if provider.fail || code != "synthetic-code" || corp != "example-corp" || secret == "" {
		return dingtalk.Member{}, errors.New("private provider diagnostic")
	}
	return dingtalk.Member{UnionID: "example-union", UserID: "example-employee", DisplayName: "Example Member", DepartmentIDs: []string{"17"}}, nil
}

func (provider *testDingTalk) VerifyMember(context.Context, string, string, string, string, *directory.Username) (dingtalk.Member, error) {
	provider.directoryCalls.Add(1)
	if provider.directoryBefore != nil {
		provider.directoryBefore()
	}
	if provider.directoryError != nil {
		return dingtalk.Member{}, provider.directoryError
	}
	return dingtalk.Member{UnionID: "example-union", UserID: "example-employee"}, provider.authorizationError
}

func enableDingTalk(t *testing.T, f *fixture, phone bool) (*testDingTalk, *identity.DingTalkApplications) {
	t.Helper()
	return configureDingTalk(t, f, phone, true)
}

func configureDingTalk(t *testing.T, f *fixture, phone, autoCreate bool) (*testDingTalk, *identity.DingTalkApplications) {
	t.Helper()
	key, _ := base64.StdEncoding.DecodeString(f.service.configuration.Secrets.ProviderKey)
	provider := new(testDingTalk)
	apps, err := identity.NewDingTalkApplications(f.store, key, provider)
	if err != nil {
		t.Fatal(err)
	}
	for index, organization := range []string{f.member.OrganizationID, f.otherMember.OrganizationID} {
		client := "example-client"
		if index == 1 {
			client = "second-client"
		}
		if _, err := apps.Configure(t.Context(), identity.OperatorPrincipal(), organization, identity.DingTalkApplicationInput{CorpID: "example-corp", ClientID: client, ClientSecret: config.RandomSecret()}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE dingtalk_applications SET auto_create_members=$3 WHERE organization_id IN (resource_uuid($1,'org'),resource_uuid($2,'org'))", f.member.OrganizationID, f.otherMember.OrganizationID, autoCreate); err != nil {
		t.Fatal(err)
	}
	verifier, err := identity.NewDingTalkVerifier(apps, provider)
	if err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDingTalkDirectory(apps, provider)
	if err != nil {
		t.Fatal(err)
	}
	f.service.directory = directory
	f.service.dingtalk = verifier
	if !phone {
		f.service.phone = nil
	}
	return provider, apps
}

func beginDingTalk(t *testing.T, f *fixture, client, scopes, organization string) (reply, string, string) {
	t.Helper()
	page, verifier := f.loginPage(client, scopes)
	page = f.selectOrganization(page, organization)
	started := f.submit(page.body, "dingtalk", url.Values{"organization": {organization}})
	f.status(started, 303)
	location, err := url.Parse(started.header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	query := location.Query()
	if location.Scheme != "https" || location.Host != "login.dingtalk.com" || location.Path != "/oauth2/auth" || query.Get("redirect_uri") != f.server.URL+"/auth/dingtalk/callback" || query.Get("scope") != "openid corpid" || query.Get("response_type") != "code" || query.Get("prompt") != "consent" || len(query.Get("state")) != 43 || query.Get("client_secret") != "" {
		t.Fatal("incorrect upstream authorization")
	}
	return page, verifier, "/auth/dingtalk/callback?" + url.Values{"state": {query.Get("state")}, "authCode": {"synthetic-code"}}.Encode()
}

func admittedMember(t *testing.T, f *fixture, organization string) string {
	t.Helper()
	var id string
	if err := f.store.Database().QueryRow(t.Context(), "SELECT resource_id(member_id,'mbr') FROM dingtalk_identities WHERE organization_id=resource_uuid($1,'org')", organization).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestDingTalkOnlyOIDCLoginRefreshAndIndependentSubjects(t *testing.T) {
	f := newConfiguredFixture(t, true)
	provider, _ := enableDingTalk(t, f, false)
	f.updateClient(exampleClientID, func(c *config.Client) { c.EvidenceScope = "identity" })
	f.updateClient(exampleClientID, func(c *config.Client) { c.EvidenceAudience = "https://resource.example.invalid" })
	page, verifier, callbackPath := beginDingTalk(t, f, exampleClientID, "openid profile email phone offline_access identity", f.member.OrganizationID)
	if strings.Contains(page.body, `id="phone"`) || !strings.Contains(page.body, "Sign in with DingTalk") {
		t.Fatal("disabled phone provider rendered")
	}
	csp := page.header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "form-action 'self' http://127.0.0.1:8484 https://login.dingtalk.com;") || strings.Contains(csp, "unsafe-inline") {
		t.Fatal("form policy cannot complete controlled OAuth redirects")
	}
	// The live provider returns both names. A conflict must leave the state unused.
	f.status(f.call(f.browser, "GET", callbackPath+"&code=conflicting-code", nil, nil), 400)
	if provider.calls.Load() != 0 {
		t.Fatal("conflicting callback reached the provider")
	}
	callbackPath += "&code=synthetic-code"
	response := f.call(f.browser, "GET", callbackPath, nil, nil)
	f.status(response, 303)
	f.status(f.call(f.browser, "GET", callbackPath, nil, nil), 400)
	page = f.call(f.browser, "GET", response.header.Get("Location"), nil, nil)
	f.status(page, 200)
	memberID := admittedMember(t, f, f.member.OrganizationID)
	// A different login hint excludes this Member from the selector. The
	// verified account must still be recognizable without exposing a binding.
	withHint := func() reply {
		start, _ := f.authorization(exampleClientID, "openid", url.Values{"login_hint": {f.member.ID}})
		f.status(start, 302)
		result := f.call(f.browser, "GET", start.header.Get("Location"), nil, nil)
		f.status(result, 200)
		return result
	}
	reused := withHint()
	for _, result := range []reply{page, reused} {
		if !strings.Contains(result.body, "DingTalk verified") || !strings.Contains(result.body, "Example Member") || strings.Contains(result.body, "example-union") {
			t.Fatal("expected the verified DingTalk name without the provider identifier")
		}
	}
	if strings.Contains(reused.body, memberID) || strings.Contains(reused.body, `name="member"`) {
		t.Fatal("login hint exposed an unrelated binding")
	}
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE authentication_sessions SET verification=verification-'providerName'"); err != nil {
		t.Fatal(err)
	}
	legacy := withHint()
	if !strings.Contains(legacy.body, "DingTalk verified") || strings.Contains(legacy.body, "Example Member") || strings.Contains(legacy.body, "example-union") {
		t.Fatal("session without a verified name must show only the provider")
	}
	if memberID == f.member.ID {
		t.Fatal("contact information implicitly linked a Member")
	}
	code := f.complete(page, memberID)
	tokensResponse := f.exchange(exampleClientID, code, verifier)
	f.status(tokensResponse, 200)
	tokens := jsonObject(t, tokensResponse)
	claims := f.signedClaims(tokens["access_token"].(string))
	idClaims := f.signedClaims(tokens["id_token"].(string))
	if claims["sub"] != memberID || idClaims["sub"] != memberID || claims["org_id"] != f.member.OrganizationID || claims["authentication"].(map[string]any)["factorType"] != "dingtalk" {
		t.Fatal("incorrect independent Member evidence")
	}
	for _, name := range []string{"providerName", "departments", "departmentIds", "email", "phone_number", "roles", "owner"} {
		if claims[name] != nil || idClaims[name] != nil {
			t.Fatal("unverified or business attributes became authentication claims")
		}
	}
	info := f.userinfo(tokens["access_token"].(string))
	f.status(info, 200)
	if user := jsonObject(t, info); user["sub"] != memberID || user["email"] != nil || user["phone_number"] != nil {
		t.Fatal("UserInfo invented contact evidence")
	}
	refreshed := f.refresh(exampleClientID, tokens["refresh_token"].(string), "")
	f.status(refreshed, 200)
	next := jsonObject(t, refreshed)
	nextClaims := f.signedClaims(next["id_token"].(string))
	if nextClaims["sub"] != memberID || nextClaims["auth_time"] != idClaims["auth_time"] || next["refresh_token"] == tokens["refresh_token"] {
		t.Fatal("DingTalk refresh changed original authentication")
	}
	page, verifier, callbackPath = beginDingTalk(t, f, secondClientID, "openid profile", f.otherMember.OrganizationID)
	callbackPath = strings.Replace(callbackPath, "authCode=", "code=", 1)
	response = f.call(f.browser, "GET", callbackPath, nil, nil)
	f.status(response, 303)
	page = f.call(f.browser, "GET", response.header.Get("Location"), nil, nil)
	f.status(page, 200)
	secondID := admittedMember(t, f, f.otherMember.OrganizationID)
	if secondID == memberID {
		t.Fatal("same provider person merged across organizations")
	}
	code = f.complete(page, secondID)
	f.status(f.exchange(secondClientID, code, verifier), 200)
	if provider.calls.Load() != 2 {
		t.Fatal("unexpected upstream exchanges")
	}
	// A DingTalk SSO session cannot serve the phone-only factor registration profile.
	page, _ = f.loginPage(registrationClientID, "openid registration_identity")
	if strings.Contains(page.body, "Sign in with DingTalk") || !strings.Contains(page.body, "No sign-in methods have been configured.") {
		t.Fatal("factor client offered an unavailable login method")
	}
	if strings.Contains(page.body, `value="continue"`) {
		t.Fatal("unverified factor client offered continuation")
	}
	if _, err := f.store.SetManualBlock(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, memberID, true); err != nil {
		t.Fatal(err)
	}
	f.invalidRefresh(exampleClientID, next["refresh_token"].(string))
}

func TestDingTalkCallbackBrowserBindingExpiryAndFailures(t *testing.T) {
	for _, kind := range []string{"browser", "expired", "provider", "denied", "wrong organization", "factor client"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t)
			provider, _ := enableDingTalk(t, f, true)
			if kind == "wrong organization" || kind == "factor client" {
				client := exampleClientID
				organization := f.otherMember.OrganizationID
				scopes := "openid"
				if kind == "factor client" {
					client = registrationClientID
					scopes = "openid registration_identity"
					organization = f.member.OrganizationID
				}
				page, _ := f.loginPage(client, scopes)
				f.status(f.submit(page.body, "dingtalk", url.Values{"organization": {organization}}), 400)
				if provider.calls.Load() != 0 {
					t.Fatal("rejected selection reached provider")
				}
				return
			}
			_, _, callbackPath := beginDingTalk(t, f, exampleClientID, "openid", f.member.OrganizationID)
			switch kind {
			case "browser":
				f.status(f.call(browserClient(), "GET", callbackPath, nil, nil), 400)
				f.status(f.call(f.browser, "GET", callbackPath, nil, nil), 303)
			case "expired":
				now := time.Now()
				f.service.now = func() time.Time { return now.Add(30 * time.Minute) }
				f.status(f.call(f.browser, "GET", callbackPath, nil, nil), 400)
			case "provider":
				provider.fail = true
				response := f.call(f.browser, "GET", callbackPath, nil, nil)
				f.status(response, 200)
				if strings.Contains(response.body, "private provider diagnostic") {
					t.Fatal("provider diagnostic disclosed")
				}
				f.status(f.call(f.browser, "GET", callbackPath, nil, nil), 400)
			case "denied":
				parsed, _ := url.Parse(callbackPath)
				query := parsed.Query()
				query.Del("authCode")
				query.Set("error", "access_denied")
				query.Set("error_description", "private provider diagnostic")
				response := f.call(f.browser, "GET", parsed.Path+"?"+query.Encode(), nil, nil)
				f.status(response, 200)
				if strings.Contains(response.body, "private provider diagnostic") {
					t.Fatal("upstream error rendered")
				}
				f.status(f.call(f.browser, "GET", callbackPath, nil, nil), 400)
			}
			if kind == "expired" || kind == "denied" {
				if provider.calls.Load() != 0 {
					t.Fatal("rejected callback exchanged code")
				}
			}
		})
	}
}

func TestConcurrentDingTalkCallbackConsumesStateOnce(t *testing.T) {
	f := newFixture(t)
	provider, _ := enableDingTalk(t, f, true)
	_, _, callbackPath := beginDingTalk(t, f, exampleClientID, "openid", f.member.OrganizationID)
	results := make(chan reply, 8)
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() { results <- f.call(f.browser, "GET", callbackPath, nil, nil) })
	}
	group.Wait()
	close(results)
	accepted := 0
	for response := range results {
		if response.status == 303 {
			accepted++
		} else {
			f.status(response, 400)
		}
	}
	if accepted != 1 || provider.calls.Load() != 1 {
		t.Fatal("callback replay exchanged multiple codes")
	}
}

func TestDingTalkCallbackAfterReauthorization(t *testing.T) {
	f := newFixture(t)
	provider, apps := enableDingTalk(t, f, true)
	org := f.member.OrganizationID
	_, _, callback := beginDingTalk(t, f, exampleClientID, "openid", org)
	for _, denial := range []error{dingtalk.ErrAuthorizationDenied, nil} {
		provider.authorizationError = denial
		if _, err := apps.SynchronizeAuthorization(t.Context(), org); err != nil {
			t.Fatal(err)
		}
	}
	recorder := enableAuthenticationEvents(t, f)
	result := f.call(f.browser, "GET", callback, nil, nil)
	recorder.Close(time.Second)
	events := authenticationEvents(t, f)
	if provider.calls.Load() != 0 || len(events) != 1 || events[0].CallbackReason != "stateChanged" || result.header.Get("Set-Cookie") != "" {
		t.Fatal("old callback survived reauthorization or lost the reason for rejection")
	}
	_, _, fresh := beginDingTalk(t, f, exampleClientID, "openid", org)
	if _, err := apps.SynchronizeAuthorization(t.Context(), org); err != nil {
		t.Fatal(err)
	}
	f.status(f.call(f.browser, "GET", fresh, nil, nil), 303)
}

func TestDingTalkCallbackRejectsInvalidationDuringProviderIO(t *testing.T) {
	for _, kind := range []string{"cancel", "rotate", "disable", "reenable", "reauthorize"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t)
			provider, apps := enableDingTalk(t, f, true)
			page, _, callbackPath := beginDingTalk(t, f, exampleClientID, "openid", f.member.OrganizationID)
			started := make(chan struct{})
			release := make(chan struct{})
			provider.before = func() { close(started); <-release }
			result := make(chan reply, 1)
			go func() { result <- f.call(f.browser, "GET", callbackPath, nil, nil) }()
			<-started
			switch kind {
			case "cancel":
				f.status(f.submit(page.body, "cancel", nil), 200)
			case "rotate":
				_, err := apps.Configure(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, identity.DingTalkApplicationInput{CorpID: "example-corp", ClientID: "example-client", ClientSecret: config.RandomSecret(), ExpectedRevision: 1})
				if err != nil {
					t.Fatal(err)
				}
			case "reauthorize":
				provider.authorizationError = dingtalk.ErrAuthorizationDenied
				if _, err := apps.SynchronizeAuthorization(t.Context(), f.member.OrganizationID); err != nil {
					t.Fatal(err)
				}
				provider.authorizationError = nil
				if _, err := apps.SynchronizeAuthorization(t.Context(), f.member.OrganizationID); err != nil {
					t.Fatal(err)
				}
			case "disable", "reenable":
				status := "disabled"
				if _, err := f.store.UpdateOrganization(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, identity.OrganizationChange{Status: &status}); err != nil {
					t.Fatal(err)
				}
				if kind == "reenable" {
					status = "enabled"
					if _, err := f.store.UpdateOrganization(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, identity.OrganizationChange{Status: &status}); err != nil {
						t.Fatal(err)
					}
				}
			}
			close(release)
			response := <-result
			f.status(response, 403)
			if len(response.header.Values("Set-Cookie")) != 0 {
				t.Fatal("failed callback installed a session cookie")
			}
			var count int
			for _, table := range []string{"dingtalk_identities", "authentication_sessions"} {
				if err := f.store.Database().QueryRow(t.Context(), "SELECT count(*) FROM "+table).Scan(&count); err != nil || count != 0 {
					t.Fatal("invalidated callback left identity or session state", err)
				}
			}
		})
	}
}

func TestDingTalkRevocationPreservesPhoneOIDCGrants(t *testing.T) {
	f := newConfiguredFixture(t, true)
	provider, apps := enableDingTalk(t, f, true)
	tokens := f.refreshTokens()
	provider.authorizationError = dingtalk.ErrUnavailable
	if _, err := apps.SynchronizeAuthorization(t.Context(), f.member.OrganizationID); !errors.Is(err, identity.ErrProviderUnavailable) {
		t.Fatal(err)
	}
	refreshed := f.refresh(exampleClientID, tokens["refresh_token"].(string), "")
	f.status(refreshed, 200)
	tokens = jsonObject(t, refreshed)
	provider.authorizationError = dingtalk.ErrAuthorizationDenied
	if _, err := apps.SynchronizeAuthorization(t.Context(), f.member.OrganizationID); err != nil {
		t.Fatal(err)
	}
	f.status(f.userinfo(tokens["access_token"].(string)), 200)
	f.status(f.refresh(exampleClientID, tokens["refresh_token"].(string), ""), 200)
	page, verifier := f.loginPage(exampleClientID, "openid")
	code := f.complete(page, f.member.ID)
	f.status(f.exchange(exampleClientID, code, verifier), 200)
	// Independently configured organizations and factor-only registration remain available.
	page, verifier = f.loginPage(registrationClientID, "openid registration_identity")
	code = f.complete(page, "")
	f.status(f.exchange(registrationClientID, code, verifier), 200)
	provider.authorizationError = nil
	if _, err := apps.SynchronizeAuthorization(t.Context(), f.member.OrganizationID); err != nil {
		t.Fatal(err)
	}
	page, verifier = f.loginPage(exampleClientID, "openid")
	code = f.complete(page, f.member.ID)
	f.status(f.exchange(exampleClientID, code, verifier), 200)
}
