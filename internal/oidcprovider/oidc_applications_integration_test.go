//go:build integration

package oidcprovider

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestLoopbackLoginRedirectRegistration(t *testing.T) {
	f := newFixture(t)
	ctx, operator := t.Context(), identity.OperatorPrincipal()
	service := identity.NewManagementService(f.store, nil, nil, 0)
	settings := *f.service.configuration
	settings.IssuerValidation.AllowLoopbackHTTP = false
	settings.OIDC.LoginRedirectURIs.AllowLoopbackHTTPRegistration = true
	server := httptest.NewUnstartedServer(nil)
	t.Cleanup(server.Close)
	settings.Issuer = "https://" + server.Listener.Addr().String()
	create := func(redirects ...string) (identity.OIDCApplication, error) {
		return service.CreateOIDCApplication(ctx, operator, f.member.OrganizationID, identity.OIDCApplication{
			DisplayName: "Local web app", RedirectURIs: redirects,
		}, config.SecretHash(f.secret), settings.OIDCURLPolicy())
	}
	const local = "http://127.0.0.1:8080/auth/callback"
	const named = "http://app.localhost:8080/auth/callback"
	const secure = "https://app.example.test/callback"
	app, err := create(local, named, secure)
	if err != nil {
		t.Fatal(err)
	}
	settings.OIDC.LoginRedirectURIs.AllowLoopbackHTTPRegistration = false
	update := func(redirects ...string) error {
		updated, err := service.UpdateOIDCApplication(ctx, operator, f.member.OrganizationID, app.ClientID, identity.OIDCApplicationChange{
			DisplayName: "Renamed local app", RedirectURIs: redirects, ExpectedRevision: app.Revision,
		}, settings.OIDCURLPolicy())
		if err == nil {
			app = updated
		}
		return err
	}
	if err := update(local, named, secure); err != nil {
		t.Fatal(err)
	}
	for _, addition := range []string{"http://127.0.0.1:8081/auth/callback", local + "/changed", "http://localhost:8080/auth/callback"} {
		if err := update(local, named, secure, addition); !errors.Is(err, identity.ErrInvalid) {
			t.Fatalf("added %s: %v", addition, err)
		}
	}
	if _, err := create(local); !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("registered existing URI on another client", err)
	}
	if _, err := create(secure); err != nil {
		t.Fatal(err)
	}

	server.Config.Handler, err = New(&settings, f.store, f.service.phone, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	server.StartTLS()
	f.server = server
	f.browser.Transport = server.Client().Transport
	for _, redirect := range []string{local, named} {
		start, verifier := f.authorization(app.ClientID, "openid", url.Values{"redirect_uri": {redirect}})
		f.status(start, 302)
		page := f.call(f.browser, "GET", start.header.Get("Location"), nil, nil)
		f.status(page, 200)
		page = f.selectOrganization(page, f.member.OrganizationID)
		if strings.Contains(page.body, `id="phone"`) {
			page = f.verifyPhone(page)
		}
		code := f.completeAt(page, f.member.ID, redirect)
		exchange := url.Values{
			"grant_type": {"authorization_code"}, "code": {code},
			"redirect_uri": {redirect}, "code_verifier": {verifier},
		}
		basic := base64.StdEncoding.EncodeToString([]byte(app.ClientID + ":" + f.secret))
		tokens := f.call(f.browser, "POST", "/oauth/token", exchange, map[string]string{"Authorization": "Basic " + basic})
		f.status(tokens, 200)
		if jsonObject(t, tokens)["id_token"] == nil {
			t.Fatal("missing ID Token")
		}
	}
	rejectLogin := func(redirect string) {
		t.Helper()
		r, _ := f.authorization(app.ClientID, "openid", url.Values{"redirect_uri": {redirect}})
		if r.status != 400 || r.header.Get("Location") != "" {
			t.Fatalf("unregistered redirect admitted: %s (HTTP %d)", redirect, r.status)
		}
	}
	rejectLogin(named + "/changed")
	if err := update(secure); err != nil {
		t.Fatal(err)
	}
	rejectLogin(local)
	if err := update(secure, local); !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("re-added removed URI", err)
	}
}

func TestManageOIDCApplicationWithoutRestart(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	operator := identity.OperatorPrincipal()
	admin, err := f.store.CreateMember(ctx, operator, f.store.SystemOrganizationID(), "Platform operator")
	if err != nil {
		t.Fatal(err)
	}
	factor, err := f.store.EnsureFactor(ctx, "phone", "", "+8619900000001")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.BindFactor(ctx, operator, admin.OrganizationID, admin.ID, factor.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetAdministrator(ctx, operator, admin.OrganizationID, admin.ID, true); err != nil {
		t.Fatal(err)
	}
	server := adminFixture(t, f)
	server.signIn(f, admin.ID)
	const base = "/api/v1/oidc-applications"
	server.request("PATCH", base+"/"+server.clientID, `{"expectedRevision":1,"enabled":false}`, 403)
	server.request("POST", base+"/"+server.clientID+"/rotate-secret", `{"expectedRevision":1}`, 403)
	payload := fmt.Sprintf(`{"displayName":"Managed application","audience":"enrollable","redirectUris":[%q],"refresh":true}`, callback)
	server.call("POST", base, "invalid", payload, 401)
	created := server.request("POST", base, payload, 200)
	platformOwned := created["application"].(map[string]any)
	if _, ok := platformOwned["allowOrganizationScope"]; ok {
		t.Fatal("registration returned the retired organization scope toggle")
	}
	managed := platformOwned["clientId"].(string)
	if platformOwned["ownerOrganizationId"] != f.store.SystemOrganizationID() || platformOwned["audience"] != "enrollable" {
		t.Fatal("wrong owner or login organization in registration")
	}
	service := identity.NewManagementService(f.store, nil, nil, 0)
	if err := service.SetOIDCEnablement(ctx, operator, f.member.OrganizationID, managed, true); err != nil {
		t.Fatal(err)
	}
	ownedClient := identity.OIDCClientRegistration{
		DisplayName: "Organization-owned application", OwnerOrganizationID: f.member.OrganizationID,
		Client: identity.OIDCClient{SubjectKind: "member", OrganizationID: f.member.OrganizationID,
			SecretSHA256: config.SecretHash(config.RandomSecret()), RedirectURIs: []string{callback}},
	}
	owned, err := f.store.CreateOIDCClient(ctx, operator, ownedClient, f.service.configuration.OIDCURLPolicy())
	if err != nil {
		t.Fatal(err)
	}
	directory := server.request("GET", base, "", 200)
	foundOwner := false
	for _, item := range directory["items"].([]any) {
		app := item.(map[string]any)
		if app["clientId"] == owned.ClientID {
			foundOwner = app["ownerOrganizationId"] == f.member.OrganizationID && app["audience"] == "ownerOnly"
		}
	}
	if !foundOwner {
		t.Fatal("organization-owned registration missing from directory or has the wrong owner")
	}
	ownerDirectory := "/api/v1/organizations/" + f.member.OrganizationID + "/oidc-applications"
	foreignDirectory := "/api/v1/organizations/" + f.otherMember.OrganizationID + "/oidc-applications"
	checkDirectory := func(path string, expected string) {
		t.Helper()
		items := server.request("GET", path, "", 200)["items"].([]any)
		if expected == "" && len(items) == 0 {
			return
		}
		for _, item := range items {
			id := item.(map[string]any)["clientId"]
			if id == expected {
				return
			}
			if id == managed || id == owned.ClientID {
				t.Fatal("foreign registration in owner directory", id)
			}
		}
		if expected != "" {
			t.Fatal("unexpected owner-scoped directory", path, items)
		}
	}
	checkDirectory(ownerDirectory, owned.ClientID)
	checkDirectory(foreignDirectory, "")
	changed := server.request("PATCH", base+"/"+owned.ClientID,
		fmt.Sprintf(`{"expectedRevision":1,"displayName":"Organization-owned application","redirectUris":[%q]}`, callback), 200)["application"].(map[string]any)
	if changed["ownerOrganizationId"] != f.member.OrganizationID || changed["audience"] != "ownerOnly" {
		t.Fatal("editing the login scope changed the owner")
	}
	firstSecret := created["clientSecret"].(string)
	list, err := json.Marshal(directory)
	if err != nil || !strings.Contains(string(list), managed) || strings.Contains(string(list), firstSecret) || strings.Contains(string(list), config.SecretHash(firstSecret)) {
		t.Fatal("registered application missing or credential exposed", err)
	}
	discovery := f.call(f.browser, "GET", "/.well-known/openid-configuration", nil, nil)
	f.status(discovery, 200)
	if !strings.Contains(discovery.body, "refresh_token") {
		t.Fatal("discovery did not advertise dynamically enabled renewal")
	}

	// Resolve a newly registered client from an authentication process that was
	// already serving before it was registered. Keep the independent management grant.
	f.secret = firstSecret
	page, verifier := f.loginPage(managed, "openid profile offline_access")
	if strings.Contains(page.body, `id="phone"`) {
		page = f.verifyPhone(page)
	}
	code := f.complete(page, f.member.ID)
	tokens := f.exchange(managed, code, verifier)
	f.status(tokens, 200)
	result := jsonObject(t, tokens)
	accessToken, refreshToken := result["access_token"].(string), result["refresh_token"].(string)

	rotated := server.request("POST", base+"/"+managed+"/rotate-secret", `{"expectedRevision":1}`, 200)
	nextSecret := rotated["clientSecret"].(string)
	if nextSecret == firstSecret {
		t.Fatal("rotation reused the credential")
	}
	f.status(f.refresh(managed, refreshToken, ""), 401)
	f.secret = nextSecret
	refreshed := f.refresh(managed, refreshToken, "")
	f.status(refreshed, 200)
	refreshToken = jsonObject(t, refreshed)["refresh_token"].(string)
	server.request("PATCH", base+"/"+managed, `{"expectedRevision":1,"enabled":false}`, 409)
	server.request("PATCH", base+"/"+managed, `{"expectedRevision":2,"enabled":false}`, 200)
	f.status(f.userinfo(accessToken), 401)
	f.status(f.refresh(managed, refreshToken, ""), 401)
	server.request("PATCH", base+"/"+managed, `{"expectedRevision":3,"enabled":true}`, 200)
	f.invalidRefresh(managed, refreshToken)

	events, err := json.Marshal(server.request("GET", "/api/v1/events", "", 200))
	if err != nil || !strings.Contains(string(events), "oidc.application.credential.rotate") ||
		strings.Contains(string(events), firstSecret) || strings.Contains(string(events), config.SecretHash(nextSecret)) {
		t.Fatal("audit entry missing or credential exposed", err)
	}

	if err := f.store.SetAdministrator(ctx, operator, f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server.signIn(f, f.member.ID)
	checkDirectory(ownerDirectory, owned.ClientID)
	server.request("POST", ownerDirectory+"/"+owned.ClientID+"/rotate-secret", `{"expectedRevision":2}`, 200)
	server.request("GET", foreignDirectory, "", 403)
	server.request("GET", base, "", 403)
	options := server.request("GET", ownerDirectory, "", 200)["organizations"].([]any)
	if len(options) != 1 || options[0].(map[string]any)["id"] != f.member.OrganizationID {
		t.Fatal("organization picker exposed another organization")
	}
	history := server.request("GET", "/api/v1/events?organizationId="+f.member.OrganizationID, "", 200)
	foundUpdate := false
	for _, raw := range history["items"].([]any) {
		event := raw.(map[string]any)
		if !strings.HasPrefix(event["action"].(string), "oidc.application.") {
			continue
		}
		if event["changes"].(map[string]any)["clientId"] != owned.ClientID && event["action"] != "oidc.application.enablement.update" {
			t.Fatal("foreign registration in organization history")
		}
		if event["action"] == "oidc.application.update" && event["actor"] == admin.ID {
			foundUpdate = true
		}
	}
	if !foundUpdate {
		t.Fatal("owner history lost the acting platform administrator")
	}
	server.request("GET", "/api/v1/events?organizationId="+f.otherMember.OrganizationID, "", 403)
	server.request("PATCH", base+"/"+owned.ClientID, `{"expectedRevision":2,"enabled":false}`, 403)
}

func TestOrganizationAdministratorManagesOwnedOIDCApplication(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	operator := identity.OperatorPrincipal()
	owner, other := f.member.OrganizationID, f.otherMember.OrganizationID
	if err := f.store.SetAdministrator(ctx, operator, owner, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server := adminFixture(t, f)
	server.signIn(f, f.member.ID)
	base := "/api/v1/organizations/" + owner + "/oidc-applications"
	foreign := "/api/v1/organizations/" + other + "/oidc-applications"
	const rules = "/api/v1/oidc-private-logout-destinations"
	server.request("GET", rules, "", 403)
	server.request("POST", rules, `{"hostname":"app.example.test","networks":["10.1.1.1"],"enabled":true}`, 403)
	create := `{"displayName":"Local application","backchannelLogoutUri":"https://app.example.test/logout","backchannelLogoutSessionRequired":true,"redirectUris":["https://example.test/callback"],"grantIdleMinutes":240,"grantMaxAgeMinutes":1440,"sessionRefresh":true}`
	server.request("POST", base, strings.TrimSuffix(create, "}")+`,"refresh":true}`, 400)
	server.request("POST", base, strings.Replace(create, "240", "1.5", 1), 400)
	server.request("POST", base, strings.Replace(create, "240", "10081", 1), 400)
	server.request("POST", foreign, create, 403)
	server.request("POST", "/api/v1/oidc-applications", create, 403)
	server.request("POST", base, strings.TrimSuffix(create, "}")+`,"ownerOrganizationId":"org_system"}`, 400)
	for _, policy := range []string{`"preauthorized":true`, `"evidenceScope":"member:evidence","evidenceAudience":"https://api.example.test"`} {
		server.request("POST", base, strings.TrimSuffix(create, "}")+","+policy+"}", 403)
	}

	server.request("POST", base, strings.TrimSuffix(create, "}")+`,"organizationId":"foreign"}`, 400)
	created := server.request("POST", base, create, 200)
	app := created["application"].(map[string]any)
	id := app["clientId"].(string)
	if app["backchannelLogoutUri"] != "https://app.example.test/logout" || app["backchannelLogoutSessionRequired"] != true {
		t.Fatal("missing logout registration")
	}
	if app["sessionRefresh"] != true || app["refresh"] != false {
		t.Fatal("expected session-only renewal")
	}
	if app["grantIdleMinutes"] != float64(240) || app["grantMaxAgeMinutes"] != float64(1440) {
		t.Fatal("missing registration limits")
	}
	if !identity.ValidID(id, identity.ApplicationKind) || app["ownerOrganizationId"] != owner || app["audience"] != "ownerOnly" {
		t.Fatal("registration did not use the assigned ID and authorized owner")
	}
	item := base + "/" + id
	update := `{"expectedRevision":1,"displayName":"Updated","backchannelLogoutUri":"https://app.example.test/end","redirectUris":["https://example.test/new-callback"],"sessionRefresh":false,"refresh":true,"grantIdleMinutes":60}`
	server.request("PATCH", item, `{"expectedRevision":1,"enabled":false,"sessionRefresh":false}`, 400)
	server.request("PATCH", item, `{"expectedRevision":1,"enabled":false,"grantIdleMinutes":60}`, 400)
	for _, policy := range []string{`"preauthorized":true`, `"evidenceScope":"member:evidence","evidenceAudience":"https://api.example.test"`} {
		server.request("PATCH", item, strings.TrimSuffix(update, "}")+","+policy+"}", 403)
	}
	edited := server.request("PATCH", item, update, 200)["application"].(map[string]any)
	if edited["backchannelLogoutUri"] != "https://app.example.test/end" || edited["backchannelLogoutSessionRequired"] != true {
		t.Fatal("logout edit lost session requirement")
	}
	if edited["sessionRefresh"] == true || edited["refresh"] != true {
		t.Fatal("expected offline policy after edit")
	}
	if edited["grantIdleMinutes"] != float64(60) || edited["grantMaxAgeMinutes"] != float64(1440) {
		t.Fatal("grant limit edit lost the unmodified maximum age")
	}
	server.request("PATCH", item, update, 409)
	var before, after int
	if err := f.store.Database().QueryRow(ctx, `SELECT (previous->>'grantIdleMinutes')::int,(changes->>'grantIdleMinutes')::int
		FROM management_events WHERE action='oidc.application.update' AND changes->>'clientId'=$1`, id).Scan(&before, &after); err != nil || before != 240 || after != 60 {
		t.Fatal("missing grant limit audit history", err)
	}
	if edited["audience"] != "ownerOnly" || edited["redirectUris"].([]any)[0] != "https://example.test/new-callback" {
		t.Fatal("callback update did not preserve owner-only admission")
	}

	otherApp, err := f.store.CreateOIDCClient(ctx, operator, identity.OIDCClientRegistration{
		DisplayName: "Other owner", OwnerOrganizationID: other, Client: identity.OIDCClient{
			SubjectKind: "member", OrganizationID: other, SecretSHA256: config.SecretHash(config.RandomSecret()), RedirectURIs: []string{callback},
		}}, f.service.configuration.OIDCURLPolicy())
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []struct {
		path   string
		status int
	}{
		{foreign + "/" + otherApp.ClientID, 403}, {base + "/" + otherApp.ClientID, 404},
		{base + "/" + server.clientID, 404}, {"/api/v1/oidc-applications/" + id, 403},
	} {
		server.request("PATCH", target.path, update, target.status)
		server.request("PATCH", target.path, `{"expectedRevision":1,"enabled":false}`, target.status)
		server.request("POST", target.path+"/rotate-secret", `{"expectedRevision":1}`, target.status)
	}
	rotated := server.request("POST", item+"/rotate-secret", `{"expectedRevision":2}`, 200)
	if rotated["clientSecret"] == created["clientSecret"] {
		t.Fatal("credential rotation reused the secret")
	}
	server.request("PATCH", item, `{"expectedRevision":2,"enabled":false}`, 409)
	disabled := server.request("PATCH", item, `{"expectedRevision":3,"enabled":false}`, 200)
	enabled := server.request("PATCH", item, `{"expectedRevision":4,"enabled":true}`, 200)
	if disabled["application"].(map[string]any)["enabled"] != false || enabled["application"].(map[string]any)["enabled"] != true {
		t.Fatal("owner status transitions failed")
	}
}

func TestOIDCApplicationPolicyManagement(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	operator := identity.OperatorPrincipal()
	admin, err := f.store.CreateMember(ctx, operator, f.store.SystemOrganizationID(), "Policy administrator")
	if err != nil {
		t.Fatal(err)
	}
	factor, err := f.store.EnsureFactor(ctx, "phone", "", "+8619900000001")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.store.BindFactor(ctx, operator, admin.OrganizationID, admin.ID, factor.ID); err != nil {
		t.Fatal(err)
	}
	if err = f.store.SetAdministrator(ctx, operator, admin.OrganizationID, admin.ID, true); err != nil {
		t.Fatal(err)
	}
	server := adminFixture(t, f)
	server.signIn(f, admin.ID)
	const base = "/api/v1/oidc-applications"
	const scope = "member:evidence"
	const audience = "https://api.example.test"
	payload := fmt.Sprintf(`{"displayName":"Policy application","redirectUris":[%q],"accountReturnUris":["https://app.example.invalid/account"],"preauthorized":true,"refresh":true,"evidenceScope":%q,"evidenceAudience":%q}`, callback, scope, audience)
	scoped := "/api/v1/organizations/" + f.member.OrganizationID + "/oidc-applications"
	server.request("POST", scoped, strings.Replace(payload, scope, "groups", 1), 400)
	scopedApp := server.request("POST", scoped, payload, 200)["application"].(map[string]any)
	if scopedApp["evidenceScope"] != scope || scopedApp["evidenceAudience"] != audience || scopedApp["ownerOrganizationId"] != f.member.OrganizationID {
		t.Fatal("platform policy missing on a scoped registration")
	}
	server.request("POST", base, strings.Replace(payload, audience, "", 1), 400)
	created := server.request("POST", scoped, payload, 200)
	application := created["application"].(map[string]any)
	policy := application["clientId"].(string)
	if application["preauthorized"] != true || application["subjectKind"] != "member" || len(application["accountReturnUris"].([]any)) != 1 || application["evidenceScope"] != scope || application["evidenceAudience"] != audience {
		t.Fatal("policy missing", application)
	}
	f.secret = created["clientSecret"].(string)
	mixed, _ := f.authorization(policy, "openid organization.read "+scope, nil)
	if !strings.HasPrefix(mixed.header.Get("Location"), callback+"?") || !strings.Contains(mixed.header.Get("Location"), "error=invalid_scope") {
		t.Fatal("expected invalid_scope for combined organization and external evidence access")
	}
	page, verifier := f.loginPage(policy, "openid offline_access "+scope)
	if strings.Contains(page.body, `id="phone"`) {
		page = f.verifyPhone(page)
	}
	if !strings.Contains(page.body, `name="consent" type="checkbox" value="yes" required`) {
		t.Fatal("online registration alone supplied offline consent")
	}
	token := f.exchange(policy, f.complete(page, f.member.ID), verifier)
	f.status(token, 200)
	tokens := jsonObject(t, token)
	checkEvidence := func(access any, wantAudience string) {
		t.Helper()
		claims := f.signedClaims(access.(string))
		aud, _ := claims["aud"].([]any)
		authn, _ := claims["authentication"].(map[string]any)
		if len(aud) != 1 || aud[0] != wantAudience || claims["org_id"] != f.member.OrganizationID || claims["memberId"] != f.member.ID ||
			claims["organizationId"] != nil || claims["bindingId"] == nil || authn["factorType"] != "phone" || authn["factorId"] == nil {
			t.Fatal("unexpected evidence token claims")
		}
	}
	checkEvidence(tokens["access_token"], audience)
	page, verifier = f.loginPage(policy, "openid offline_access")
	ordinary := f.exchange(policy, f.complete(page, f.member.ID), verifier)
	f.status(ordinary, 200)
	ordinaryTokens := jsonObject(t, ordinary)
	if f.signedClaims(ordinaryTokens["access_token"].(string))["authentication"] != nil {
		t.Fatal("ordinary scope released authentication evidence")
	}
	update := map[string]any{"expectedRevision": 1, "displayName": "Updated policy", "redirectUris": []string{callback}, "refresh": true}
	send := func(status int) map[string]any {
		t.Helper()
		b, _ := json.Marshal(update)
		return server.request("PATCH", base+"/"+policy, string(b), status)
	}
	send(200) // Older callers do not erase policy fields they did not send.
	stored, err := f.store.OIDCClient(ctx, policy)
	if err != nil || !stored.Client.Preauthorized || len(stored.Client.AccountReturnURIs) != 1 || stored.Client.EvidenceScope != scope || stored.Client.EvidenceAudience != audience {
		t.Fatal("omitted policy was lost", err)
	}
	update["expectedRevision"] = 2
	update["accountReturnUris"] = []string{"https://app.example.invalid/*"}
	update["preauthorized"] = false
	send(400)
	stored, _ = f.store.OIDCClient(ctx, policy)
	if stored.Revision != 2 || !stored.Client.Preauthorized {
		t.Fatal("invalid update changed policy")
	}
	update["accountReturnUris"] = []string{}
	update["evidenceScope"] = scope
	send(400) // Both policy fields must be supplied on edit.
	update["evidenceScope"], update["evidenceAudience"] = "groups", audience
	send(400)
	update["evidenceScope"], update["evidenceAudience"] = "profile", audience
	send(400)
	update["evidenceScope"] = scope
	update["evidenceAudience"] = audience + "?tenant=example"
	send(400)
	const newAudience = "https://reports.example.test"
	update["evidenceAudience"] = newAudience
	send(200)
	send(409)
	stored, _ = f.store.OIDCClient(ctx, policy)
	if stored.Client.Preauthorized || len(stored.Client.AccountReturnURIs) != 0 {
		t.Fatal("explicit policy removal ignored")
	}
	f.invalidRefresh(policy, tokens["refresh_token"].(string))
	f.status(f.refresh(policy, ordinaryTokens["refresh_token"].(string), ""), 200)
	page, verifier = f.loginPage(policy, "openid offline_access "+scope)
	if !strings.Contains(page.body, `name="consent" type="checkbox" value="yes" required`) {
		t.Fatal("live policy did not restore consent")
	}
	token = f.exchange(policy, f.complete(page, f.member.ID), verifier)
	f.status(token, 200)
	updatedTokens := jsonObject(t, token)
	checkEvidence(updatedTokens["access_token"], newAudience)
	update["expectedRevision"], update["evidenceScope"], update["evidenceAudience"] = 3, "", ""
	send(200)
	stored, err = f.store.OIDCClient(ctx, policy)
	if err != nil || stored.Client.EvidenceScope != "" || stored.Client.EvidenceAudience != "" {
		t.Fatal("explicit evidence removal was not persisted", err)
	}
	update["expectedRevision"], update["evidenceScope"], update["evidenceAudience"] = 4, scope, newAudience
	send(200)
	// Restoring the policy must not reactivate a grant revoked by its removal.
	f.invalidRefresh(policy, updatedTokens["refresh_token"].(string))
	events, _ := json.Marshal(server.request("GET", "/api/v1/events", "", 200))
	if !strings.Contains(string(events), newAudience) || !strings.Contains(string(events), scope) {
		t.Fatal("evidence policy missing from management history")
	}
	server.request("PATCH", base+"/"+policy, `{"expectedRevision":5,"enabled":false,"evidenceScope":"","evidenceAudience":""}`, 400)
	patch := fmt.Sprintf(`{"expectedRevision":1,"displayName":"Example","redirectUris":[%q],"evidenceScope":%q,"evidenceAudience":%q}`, callback, scope, audience)
	server.request("PATCH", base+"/"+server.clientID, patch, 403)
	server.request("PATCH", base+"/"+registrationClientID, patch, 403)
	server.request("PATCH", base+"/"+policy, `{"expectedRevision":3,"enabled":false,"preauthorized":true}`, 400)
	server.request("PATCH", base+"/"+server.clientID, `{"expectedRevision":1,"displayName":"Console","redirectUris":["https://app.example.invalid/callback"],"preauthorized":false}`, 403)
	// Organization administrators cannot configure installation-wide applications.
	if err = f.store.SetAdministrator(ctx, operator, f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server.signIn(f, f.member.ID)
	server.request("GET", base, "", 403)
	server.request("POST", base, payload, 403)
	update["expectedRevision"] = 5
	send(403)
}
