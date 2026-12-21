//go:build integration

package oidcprovider

import (
	"context"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestManagementFirstLoginAndMemberPasswordManagement(t *testing.T) {
	var password string
	f := newFixtureWithInitializer(t, false, func(ctx context.Context, databaseURL string) error {
		return identity.InitializeWithRoot(ctx, databaseURL, func(initialPassword string) error {
			password = initialPassword
			return nil
		})
	})
	server := adminFixture(t, f)
	var verifier string
	loginPage := func(organizationID string) reply {
		t.Helper()
		auth, pkce := f.authorization(server.clientID, "openid "+identity.ManagementScope, url.Values{"resource": {f.server.URL + identity.ManagementResourcePath}})
		verifier = pkce
		f.status(auth, 302)
		page := f.call(f.browser, "GET", auth.header.Get("Location"), nil, nil)
		f.status(page, 200)
		return f.selectOrganization(page, organizationID)
	}
	approved := map[string]bool{}
	finishLogin := func(response reply, member string) {
		t.Helper()
		var code string
		if approved[member] {
			code = f.rememberedCode(response)
		} else {
			f.status(response, 200)
			code = f.complete(response, member)
			approved[member] = true
		}
		tokens := f.exchange(server.clientID, code, verifier)
		f.status(tokens, 200)
		server.access = jsonObject(t, tokens)["access_token"].(string)
	}
	fields := url.Values{"username": {"ROOT@SYSTEM"}, "password": {"incorrect"}}
	login := f.submit(loginPage(f.store.SystemOrganizationID()).body, "password", fields)
	f.status(login, 200)
	if !strings.Contains(login.body, "password is incorrect") {
		t.Fatal("wrong password was not rejected")
	}
	fields.Set("password", password)
	finishLogin(f.submit(login.body, "password", fields), f.store.RootMemberID())
	who := server.request("GET", "/api/v1/me", "", 200)
	if who["memberId"] != f.store.RootMemberID() || who["displayName"] != "root" ||
		who["organizationId"] != f.store.SystemOrganizationID() || who["platform"] != true {
		t.Fatal("root did not reach the API as platform administrator")
	}

	rootMemberID := who["memberId"].(string)
	target := "/api/v1/organizations/" + f.otherMember.OrganizationID + "/members/" + f.otherMember.ID
	server.call("POST", target+"/password", "invalid", `{"username":"example"}`, 401)
	server.request("POST", target+"/password", `{"username":"example","password":"caller-supplied"}`, 400)
	server.request("POST", "/api/v1/organizations/"+f.member.OrganizationID+"/members/"+f.otherMember.ID+"/password", `{"username":"example"}`, 404)
	created := server.request("POST", target+"/password", `{"username":"Example"}`, 200)
	server.request("POST", target+"/password", `{"username":"other"}`, 409)
	generated, ok := created["password"].(string)
	if !ok || len(generated) != 32 || created["username"] != "example" {
		t.Fatal("the API did not return the generated Member credential")
	}
	detail := server.request("GET", target+"?view=detail", "", 200)
	if len(detail["bindings"].([]any)) != 2 || detail["passwordUsername"] != "example" {
		t.Fatal("password setup did not preserve the Member's existing phone binding")
	}
	server.call("PUT", target+"/login-name", "invalid", `{"expectedUsername":"example","username":"member-login"}`, 401)
	server.request("PUT", target+"/login-name", `{"expectedUsername":"EXAMPLE","username":"Member-Login"}`, 200)
	if result := server.request("PUT", target+"/login-name", `{"expectedUsername":"MEMBER-LOGIN","username":"MEMBER-LOGIN"}`, 200); result["username"] != "member-login" {
		t.Fatal("case-only rename returned a noncanonical username", result)
	}
	renamed := server.request("GET", target+"?view=detail", "", 200)
	if renamed["passwordUsername"] != "member-login" || !reflect.DeepEqual(renamed["bindings"], detail["bindings"]) {
		t.Fatal("changing a username changed the Member's bindings")
	}
	server.request("PUT", target+"/administrator", `{"enabled":true}`, 200)
	rootBrowser, rootToken := f.browser, server.access
	f.browser = browserClient()
	memberFields := url.Values{"username": {"example"}, "password": {generated}}
	memberLogin := f.submit(loginPage(f.otherMember.OrganizationID).body, "password", memberFields)
	f.status(memberLogin, 200)
	if !strings.Contains(memberLogin.body, "password is incorrect") {
		t.Fatal("the old Member username was accepted")
	}
	memberFields.Set("username", "Member-LOGIN")
	finishLogin(f.submit(memberLogin.body, "password", memberFields), f.otherMember.ID)
	memberActor := server.request("GET", "/api/v1/me", "", 200)
	if memberActor["memberId"] != f.otherMember.ID || memberActor["platform"] != false {
		t.Fatal("new credential did not sign in as the intended organization administrator")
	}
	f.browser, server.access = rootBrowser, rootToken

	base := "/api/v1/organizations/" + f.store.SystemOrganizationID() + "/members"
	rootCredential := base + "/" + rootMemberID + "/password"
	server.request("PUT", base+"/"+rootMemberID+"/login-name", `{"expectedUsername":"root","username":"platform-login"}`, 403)
	other := server.request("POST", base, `{"displayName":"Other system Member"}`, 201)
	otherCredential := base + "/" + other["id"].(string) + "/password"
	server.request("POST", otherCredential, `{"username":"Root"}`, 403)

	rootReset := rootCredential + "/reset"
	server.request("POST", rootReset, `{"username":"another-root"}`, 400)
	rotated := server.request("POST", rootReset, `{}`, 200)
	next, ok := rotated["password"].(string)
	if !ok || len(next) != 32 || next == password || rotated["username"] != "root" {
		t.Fatal("root password was not rotated under its existing username")
	}
	server.request("GET", "/api/v1/me", "", 401)
	f.browser = browserClient()
	login = f.submit(loginPage(f.store.SystemOrganizationID()).body, "password", fields)
	f.status(login, 200)
	if !strings.Contains(login.body, "password is incorrect") {
		t.Fatal("old root password was accepted after rotation")
	}
	fields.Set("password", next)
	finishLogin(f.submit(login.body, "password", fields), f.store.RootMemberID())
	for _, expected := range []struct{ organizationID, memberID, action string }{
		{f.otherMember.OrganizationID, f.otherMember.ID, "password.create"},
		{f.otherMember.OrganizationID, f.otherMember.ID, "password.username.update"},
		{f.store.SystemOrganizationID(), rootMemberID, "password.reset"},
	} {
		events := server.request("GET", "/api/v1/events?organizationId="+expected.organizationID+"&memberId="+expected.memberID, "", 200)["items"].([]any)
		found := false
		for _, item := range events {
			event := item.(map[string]any)
			if event["action"] == expected.action {
				found = event["actor"] == rootMemberID && len(event["changes"].(map[string]any)) == 0 && len(event["previous"].(map[string]any)) == 0
				break
			}
		}
		if !found {
			t.Fatal("password mutation was not attributed to the API actor with an empty audit payload")
		}
	}
	recovered, err := f.store.ResetRootPassword(t.Context(), identity.OperatorPrincipal())
	if err != nil || recovered.Username != "root" || len(recovered.Password) != 32 || recovered.Password == next {
		t.Fatal("local recovery did not rotate the original root account", err)
	}
	f.browser = browserClient()
	fields.Set("password", recovered.Password)
	finishLogin(f.submit(loginPage(f.store.SystemOrganizationID()).body, "password", fields), f.store.RootMemberID())
	who = server.request("GET", "/api/v1/me", "", 200)
	if who["memberId"] != rootMemberID || who["platform"] != true {
		t.Fatal("local recovery changed the selected administrator")
	}
}

func TestPasswordLoginOrganizationIsolationAndRefreshRevocation(t *testing.T) {
	f := newConfiguredFixture(t, true)
	operator := identity.OperatorPrincipal()
	first, err := f.store.SetMemberPassword(t.Context(), operator, f.member.OrganizationID, f.member.ID, "Example")
	if err != nil {
		t.Fatal(err)
	}
	second, err := f.store.SetMemberPassword(t.Context(), operator, f.otherMember.OrganizationID, f.otherMember.ID, "example")
	if err != nil {
		t.Fatal(err)
	}
	page, verifier := f.loginPage(secondClientID, "openid offline_access")
	form := url.Values{"username": {"example"}, "password": {first}}
	page = f.submit(page.body, "password", form)
	f.status(page, 200)
	if !strings.Contains(page.body, "password is incorrect") {
		t.Fatal("credential from another organization was accepted")
	}
	form.Set("password", second)
	login := f.submit(page.body, "password", form)
	f.status(login, 200)
	if !strings.Contains(login.body, "while you are away") {
		t.Fatal("missing disclosure after password authentication")
	}
	tokens := f.exchange(secondClientID, f.complete(login, f.otherMember.ID), verifier)
	f.status(tokens, 200)
	issued := jsonObject(t, tokens)
	claims := f.signedClaims(issued["id_token"].(string))
	methods, ok := claims["amr"].([]any)
	if claims["sub"] != f.otherMember.ID || !ok || len(methods) != 1 || methods[0] != "pwd" {
		t.Fatal("issued token did not identify the password-authenticated Member")
	}
	refresh := issued["refresh_token"].(string)
	rotated := f.refresh(secondClientID, refresh, "")
	f.status(rotated, 200)
	activeRefresh := jsonObject(t, rotated)["refresh_token"].(string)
	if _, err = f.store.SetMemberPassword(t.Context(), operator, f.otherMember.OrganizationID, f.otherMember.ID, "example"); err != nil {
		t.Fatal(err)
	}
	f.invalidRefresh(secondClientID, activeRefresh)
	f.status(f.userinfo(issued["access_token"].(string)), 401)
}
