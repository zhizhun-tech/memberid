//go:build integration

package oidcprovider

import (
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestOIDCConsumerOnboarding(t *testing.T) {
	f := newFixture(t)
	ctx, op := t.Context(), identity.OperatorPrincipal()
	a, b := f.member, f.otherMember
	if err := f.store.SetAdministrator(ctx, op, a.OrganizationID, a.ID, true); err != nil {
		t.Fatal(err)
	}
	server := consoleFixture(t, f)
	owned := "/api/organizations/" + a.OrganizationID + "/oidc-applications"
	app, err := f.store.CreateOIDCClient(ctx, op, identity.OIDCClientRegistration{OwnerOrganizationID: a.OrganizationID, DisplayName: "Onboarding", Client: identity.OIDCClient{SubjectKind: "member", OrganizationID: a.OrganizationID, RedirectURIs: []string{callback}, SecretSHA256: config.SecretHash(f.secret)}}, f.service.configuration.OIDCURLPolicy())
	if err != nil {
		t.Fatal(err)
	}
	id := app.ClientID
	used := func(org string) string { return "/api/organizations/" + org + "/oidc-application-uses" }
	preview := used(b.OrganizationID) + "/" + id
	link := "/oidc-applications?join=" + id
	f.status(f.call(f.browser, "GET", server.URL+link, nil, nil), 200)
	consoleJSON(t, f, server, "GET", preview, "", "", 401)
	r := consoleLoginTo(t, f, server, b.ID, link)
	dest, err := url.Parse(r.header.Get("Location"))
	if err != nil || dest.Path != "/oidc-applications" || dest.Query().Get("join") != id || dest.Query().Get("error") != "not_administrator" {
		t.Fatal("ordinary Member return path", err)
	}
	consoleJSON(t, f, server, "GET", preview, "", "", 401)
	if err := f.store.SetAdministrator(ctx, op, b.OrganizationID, b.ID, true); err != nil {
		t.Fatal(err)
	}
	if got := consoleLoginTo(t, f, server, b.ID, link).header.Get("Location"); got != link {
		t.Fatal("lost onboarding destination", got)
	}
	consoleJSON(t, f, server, "GET", preview, "", "", 404)
	consoleLogin(t, f, server, a.ID)
	if got := consoleJSON(t, f, server, "GET", used(a.OrganizationID)+"/"+id, "", "", 200)["use"]; got != "included" {
		t.Fatal(got)
	}
	consoleJSON(t, f, server, "GET", preview, "", "", 403)
	csrf := consoleJSON(t, f, server, "GET", "/api/session", "", "", 200)["csrf"].(string)
	consoleJSON(t, f, server, "PUT", owned+"/"+id+"/audience", csrf, `{"expectedRevision":1,"audience":"enrollable"}`, 200)
	consoleLoginTo(t, f, server, b.ID, link)
	csrf = consoleJSON(t, f, server, "GET", "/api/session", "", "", 200)["csrf"].(string)
	check := func(want string) {
		t.Helper()
		value := consoleJSON(t, f, server, "GET", preview, "", "", 200)
		fields := 6
		if want == "enabled" {
			fields = 9
			if value["policy"] != "inherit" || value["signInAllowed"] != true || value["memberAdmission"] != "all" {
				t.Fatal("incorrect default policy", value)
			}
		}
		if len(value) != fields || value["ownerOrganizationId"] != a.OrganizationID || value["ownerName"] == "" || value["clientId"] != id || value["displayName"] != "Onboarding" || value["enabled"] != true || value["use"] != want {
			t.Fatal("unsafe or incorrect consumer preview", value)
		}
		list := consoleJSON(t, f, server, "GET", used(b.OrganizationID), "", "", 200)["items"].([]any)
		found := false
		for _, item := range list {
			v := item.(map[string]any)
			if v["clientId"] == id {
				found = true
				if len(v) != fields || v["memberAdmission"] != "all" {
					t.Fatal("unsafe directory fields")
				}
			}
		}
		if found != (want == "enabled") {
			t.Fatal("incorrect membership in used directory", want)
		}
	}
	check("available")
	enable := "/api/organizations/" + b.OrganizationID + "/oidc-applications/" + id + "/enablement"
	consoleJSON(t, f, server, "PUT", enable, csrf, `{"enabled":true}`, 200)
	check("enabled")
	consoleJSON(t, f, server, "PUT", enable, csrf, `{"enabled":false}`, 200)
	check("withdrawn")
	// Audit retention cannot change the consumer's enrollment preview.
	if _, err := f.store.Database().Exec(ctx, "DELETE FROM management_events WHERE action='oidc.application.enablement.update' AND organization_id=$1", b.OrganizationID); err != nil {
		t.Fatal(err)
	}
	check("withdrawn")
	consoleJSON(t, f, server, "PUT", enable, csrf, `{"enabled":true}`, 200)
	check("enabled")
	service := identity.NewManagementService(f.store, nil, nil, 0)
	ownerOnly, err := service.SetOIDCAudience(ctx, op, a.OrganizationID, id, identity.OIDCOwnerOnly, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.SetOIDCAudience(ctx, op, a.OrganizationID, id, identity.OIDCEnrollable, ownerOnly.Revision); err != nil {
		t.Fatal(err)
	}
	check("available")
	consoleJSON(t, f, server, "GET", used(a.OrganizationID), "", "", 403)
}

func TestOIDCSharingWithdrawal(t *testing.T) {
	f := newFixture(t)
	ctx, operator := t.Context(), identity.OperatorPrincipal()
	owner, b := f.member, f.otherMember
	org, err := f.store.CreateOrganization(ctx, operator, "Third team")
	if err != nil {
		t.Fatal(err)
	}
	c, err := f.store.CreateMember(ctx, operator, org.ID, "Third administrator")
	if err != nil {
		t.Fatal(err)
	}
	factor, err := f.store.EnsureFactor(ctx, "phone", "", "+8619900000001")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.BindFactor(ctx, operator, org.ID, c.ID, factor.ID); err != nil {
		t.Fatal(err)
	}
	for _, m := range []identity.Member{owner, b, c} {
		if err := f.store.SetAdministrator(ctx, operator, m.OrganizationID, m.ID, true); err != nil {
			t.Fatal(err)
		}
	}
	server := consoleFixture(t, f)
	login := func(m identity.Member) string {
		t.Helper()
		consoleLogin(t, f, server, m.ID)
		return consoleJSON(t, f, server, "GET", "/api/session", "", "", 200)["csrf"].(string)
	}
	base := func(m identity.Member) string { return "/api/organizations/" + m.OrganizationID + "/oidc-applications" }
	csrf := login(owner)
	created := consoleJSON(t, f, server, "POST", base(owner), csrf, fmt.Sprintf(`{"displayName":"Shared app","redirectUris":[%q],"refresh":true}`, callback), 200)
	id := created["application"].(map[string]any)["clientId"].(string)
	f.secret = created["clientSecret"].(string)
	put := func(target identity.Member, action string, enabled bool, status int) {
		t.Helper()
		consoleJSON(t, f, server, "PUT", base(target)+"/"+id+"/"+action, csrf, fmt.Sprintf(`{"enabled":%t}`, enabled), status)
	}
	audience := func(value string, revision, status int) {
		t.Helper()
		consoleJSON(t, f, server, "PUT", base(owner)+"/"+id+"/audience", csrf, fmt.Sprintf(`{"expectedRevision":%d,"audience":%q}`, revision, value), status)
	}
	page := func(m identity.Member) (reply, string) {
		t.Helper()
		r, verifier := f.authorization(id, "openid profile offline_access", nil)
		f.status(r, 302)
		r = f.call(f.browser, "GET", r.header.Get("Location"), nil, nil)
		f.status(r, 200)
		return f.selectOrganization(r, m.OrganizationID), verifier
	}
	code := func(m identity.Member) (string, string) {
		t.Helper()
		r, verifier := page(m)
		if strings.Contains(r.body, `id="phone"`) {
			r = f.verifyPhone(r)
		}
		return f.complete(r, m.ID), verifier
	}
	grant := func(m identity.Member) (string, string) {
		t.Helper()
		v, pkce := code(m)
		r := f.exchange(id, v, pkce)
		f.status(r, 200)
		tokens := jsonObject(t, r)
		if f.signedClaims(tokens["id_token"].(string))["sub"] != m.ID {
			t.Fatal("wrong Member subject")
		}
		return tokens["access_token"].(string), tokens["refresh_token"].(string)
	}
	_, ownerToken := grant(owner)
	put(b, "enablement", true, 403)
	csrf = login(b)
	put(b, "enablement", true, 404)
	consoleJSON(t, f, server, "PUT", base(b)+"/"+id+"/sign-in-policy", csrf, `{"policy":"allow"}`, 404)
	audience("enrollable", 1, 403)
	csrf = login(owner)
	audience("enrollable", 1, 200)
	csrf = login(b)
	r, _ := page(b)
	if !strings.Contains(r.body, "Enter a valid organization login name or ID.") {
		t.Fatal("unsubscribed consumer selected")
	}
	var duplicate sync.WaitGroup
	for range 2 {
		duplicate.Go(func() { put(b, "enablement", true, 200) })
	}
	duplicate.Wait()
	bAccess, bRefresh := grant(b)
	pending, pkce := code(b)
	interaction, _ := page(b)
	csrf = login(c)
	put(c, "enablement", true, 200)
	_, cRefresh := grant(c)
	// Keep one code pending in C across B's policy changes.
	cCode, cVerifier := code(c)
	policy := func(m identity.Member, value string, status int) {
		t.Helper()
		consoleJSON(t, f, server, "PUT", base(m)+"/"+id+"/sign-in-policy", csrf, fmt.Sprintf(`{"policy":%q}`, value), status)
	}
	defaultPath := func(m identity.Member) string {
		return "/api/organizations/" + m.OrganizationID + "/oidc-sign-in-policy"
	}
	setDefault := func(m identity.Member, value bool, status int) {
		t.Helper()
		consoleJSON(t, f, server, "PUT", defaultPath(m), csrf, fmt.Sprintf(`{"allowEnrolledExternal":%t}`, value), status)
	}
	denied := func(m identity.Member) {
		t.Helper()
		r, _ := page(m)
		if !strings.Contains(r.body, "Enter a valid organization login name or ID.") {
			t.Fatal("blocked organization accepted")
		}
	}
	csrf = login(b)
	policy(c, "block", 403)
	setDefault(c, false, 403)
	policy(b, "block", 200)
	denied(b)
	list := consoleJSON(t, f, server, "GET", "/api/organizations/"+b.OrganizationID+"/oidc-application-uses", "", "", 200)["items"].([]any)
	foundBlocked := false
	for _, item := range list {
		app := item.(map[string]any)
		if app["clientId"] == id && app["use"] == "enabled" && app["policy"] == "block" && app["signInAllowed"] == false {
			foundBlocked = true
		}
	}
	if !foundBlocked {
		t.Fatal("local block removed enrollment or showed incorrect policy", list)
	}
	f.status(f.userinfo(bAccess), 401)
	f.invalidRefresh(id, bRefresh)
	f.status(f.exchange(id, pending, pkce), 400)
	policy(b, "inherit", 200)
	f.status(f.submit(interaction.body, "continue", url.Values{"member": {b.ID}, "consent": {"yes"}}), 400)
	f.invalidRefresh(id, bRefresh)
	_, bRefresh = grant(b)
	pending, pkce = code(b)
	rotating := make(chan reply, 1)
	go func(token string) { rotating <- f.refresh(id, token, "") }(bRefresh)
	setDefault(b, false, 200)
	switch result := <-rotating; result.status {
	case 200:
		f.invalidRefresh(id, jsonObject(t, result)["refresh_token"].(string))
	case 400:
		if jsonObject(t, result)["error"] != "invalid_grant" {
			t.Fatal("unexpected refresh failure during default change")
		}
	default:
		t.Fatal("concurrent policy change and refresh", result.status)
	}
	denied(b)
	policy(b, "allow", 200)
	f.status(f.exchange(id, pending, pkce), 400)
	f.invalidRefresh(id, bRefresh)
	_, bRefresh = grant(b)
	setDefault(b, true, 200)
	setDefault(b, false, 200)
	result := f.refresh(id, bRefresh, "")
	f.status(result, 200)
	bRefresh = jsonObject(t, result)["refresh_token"].(string)
	setDefault(b, true, 200)
	policy(b, "inherit", 200)
	f.status(f.refresh(id, bRefresh, ""), 200)
	f.status(f.exchange(id, cCode, cVerifier), 200)
	csrf = login(owner)
	policy(owner, "allow", 400)
	policy(owner, "block", 200)
	denied(owner)
	f.invalidRefresh(id, ownerToken)
	grant(c)
	policy(owner, "inherit", 200)
	_, ownerToken = grant(owner)
	csrf = login(b)
	bAccess, bRefresh = grant(b)
	pending, pkce = code(b)
	interaction, _ = page(b)
	rotated := make(chan reply, 1)
	go func(token string) { rotated <- f.refresh(id, token, "") }(bRefresh)
	put(b, "enablement", false, 200)
	switch result := <-rotated; result.status {
	case 200:
		f.invalidRefresh(id, jsonObject(t, result)["refresh_token"].(string))
	case 400:
		if jsonObject(t, result)["error"] != "invalid_grant" {
			t.Fatal("unexpected refresh failure")
		}
	default:
		t.Fatal("unexpected concurrent refresh status", result.status)
	}
	put(b, "enablement", false, 200)
	f.status(f.userinfo(bAccess), 401)
	f.invalidRefresh(id, bRefresh)
	put(b, "enablement", true, 200)
	f.status(f.exchange(id, pending, pkce), 400)
	f.status(f.submit(interaction.body, "continue", url.Values{"member": {b.ID}, "consent": {"yes"}}), 400)
	f.invalidRefresh(id, bRefresh)
	r = f.refresh(id, cRefresh, "")
	f.status(r, 200)
	cRefresh = jsonObject(t, r)["refresh_token"].(string)
	_, bRefresh = grant(b)
	csrf = login(owner)
	audience("ownerOnly", 2, 200)
	f.invalidRefresh(id, bRefresh)
	f.invalidRefresh(id, cRefresh)
	f.status(f.refresh(id, ownerToken, ""), 200)
	policy(owner, "block", 200)
	response, _ := f.authorization(id, "openid", nil)
	f.status(response, 302)
	denialURL, err := url.Parse(response.header.Get("Location"))
	if err != nil || denialURL.Query().Get("error") != "access_denied" {
		t.Fatal("owner-only authorization was not denied", err, denialURL.Path)
	}
	policy(owner, "inherit", 200)
	grant(owner)
	audience("enrollable", 3, 200)
	for _, m := range []identity.Member{b, c} {
		r, _ := page(m)
		if !strings.Contains(r.body, "Enter a valid organization login name or ID.") {
			t.Fatal("republishing restored a consumer")
		}
	}
	csrf = login(c)
	put(c, "enablement", true, 200)
	_, cRefresh = grant(c)
	_, ownerToken = grant(owner)
	csrf = login(owner)
	reg, err := f.store.OIDCClient(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	consoleJSON(t, f, server, "PATCH", base(owner)+"/"+id, csrf, fmt.Sprintf(`{"enabled":false,"expectedRevision":%d}`, reg.Revision), 200)
	f.status(f.refresh(id, cRefresh, ""), 401)
	f.status(f.refresh(id, ownerToken, ""), 401)
	var count int
	if err := f.store.Database().QueryRow(ctx, "SELECT count(*) FROM management_events WHERE organization_id=$1 AND actor=$2 AND action='oidc.application.enablement.update'", b.OrganizationID, b.ID).Scan(&count); err != nil || count != 3 {
		t.Fatal("consumer audit", count, err)
	}
}
