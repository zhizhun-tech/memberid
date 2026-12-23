//go:build integration

package oidcprovider

import (
	"encoding/base64"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func (f *fixture) refreshTokens() map[string]any {
	f.t.Helper()
	page, verifier := f.loginPage(exampleClientID, "openid profile phone offline_access")
	code := f.complete(f.verifyPhone(page), f.member.ID)
	response := f.exchange(exampleClientID, code, verifier)
	f.status(response, 200)
	tokens := jsonObject(f.t, response)
	secret, ok := tokens["refresh_token"].(string)
	if !ok || len(secret) != 43 {
		f.t.Fatal("missing random refresh token")
	}
	return tokens
}
func (f *fixture) refresh(client, secret, scopes string) reply {
	f.t.Helper()
	body := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {secret}}
	if scopes != "" {
		body.Set("scope", scopes)
	}
	return f.call(browserClient(), "POST", "/oauth/token", body, map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(client+":"+f.secret))})
}
func (f *fixture) invalidRefresh(client, secret string) {
	f.t.Helper()
	r := f.refresh(client, secret, "")
	f.status(r, 400)
	if jsonObject(f.t, r)["error"] != "invalid_grant" {
		f.t.Fatal("unexpected refresh error", r.body)
	}
}

func TestRefreshLookupRecovery(t *testing.T) {
	f := newConfiguredFixture(t, true)
	secret := f.refreshTokens()["refresh_token"].(string)
	eventSQL(t, f, "ALTER TABLE oidc_refresh_tokens RENAME TO unavailable_refresh_tokens")
	failed := f.refresh(exampleClientID, secret, "")
	eventSQL(t, f, "ALTER TABLE unavailable_refresh_tokens RENAME TO oidc_refresh_tokens")
	f.status(failed, 500)
	if response := jsonObject(t, failed); response["error"] != "server_error" || response["access_token"] != nil {
		t.Fatal("expected a server error without a token")
	}
	f.status(f.refresh(exampleClientID, secret, ""), 200)
}

func TestRefreshRotationAndScopeNarrowing(t *testing.T) {
	f := newConfiguredFixture(t, true)
	tokens := f.refreshTokens()
	originalSecret := tokens["refresh_token"].(string)
	originalClaims := f.signedClaims(tokens["id_token"].(string))
	response := f.refresh(secondClientID, originalSecret, "")
	f.status(response, 400)
	response = f.refresh(exampleClientID, originalSecret, "openid unknown_scope")
	f.status(response, 400)
	if jsonObject(t, response)["error"] != "invalid_scope" {
		t.Fatal("scope escalation not rejected")
	}
	response = f.refresh(exampleClientID, originalSecret, "openid")
	f.status(response, 200)
	next := jsonObject(t, response)
	nextSecret := next["refresh_token"].(string)
	if nextSecret == originalSecret || next["scope"] != "openid" {
		t.Fatal("refresh did not rotate and narrow scope")
	}
	nextClaims := f.signedClaims(next["id_token"].(string))
	if nextClaims["sub"] != originalClaims["sub"] || nextClaims["auth_time"] != originalClaims["auth_time"] || nextClaims["sid"] != originalClaims["sid"] {
		t.Fatal("rotation changed authenticated identity")
	}
	if _, present := nextClaims["nonce"]; present {
		t.Fatal("refresh reused the authorization nonce")
	}
	info := f.userinfo(next["access_token"].(string))
	f.status(info, 200)
	if jsonObject(t, info)["phone_number"] != nil || jsonObject(t, info)["name"] != nil {
		t.Fatal("narrowed scope disclosed profile claims")
	}
	response = f.refresh(exampleClientID, nextSecret, "openid profile")
	f.status(response, 400)
	if jsonObject(t, response)["error"] != "invalid_scope" {
		t.Fatal("narrowed refresh regained removed scope")
	}
	var persistedHash, data string
	if err := f.store.Database().QueryRow(t.Context(), "SELECT secret_hash,data::text FROM oidc_refresh_tokens WHERE secret_hash=$1", config.SecretHash(nextSecret)).Scan(&persistedHash, &data); err != nil || persistedHash == nextSecret || strings.Contains(data, nextSecret) {
		t.Fatal("refresh credential persisted in plaintext", err)
	}
	response = f.refresh(exampleClientID, nextSecret, "")
	f.status(response, 200)
	newest := jsonObject(t, response)
	f.status(f.refresh(exampleClientID, originalSecret, ""), 200)
	f.status(f.refresh(exampleClientID, newest["refresh_token"].(string), ""), 200)
	f.status(f.userinfo(newest["access_token"].(string)), 200)
}

func TestConcurrentRefreshAndExplicitRevocation(t *testing.T) {
	f := newConfiguredFixture(t, true)
	original := f.refreshTokens()["refresh_token"].(string)
	results := make(chan reply, 10)
	for range 10 {
		go func() { results <- f.refresh(exampleClientID, original, "") }()
	}
	credentials := map[string]bool{original: true}
	for range 10 {
		response := <-results
		f.status(response, 200)
		secret := jsonObject(t, response)["refresh_token"].(string)
		if len(secret) != 43 || credentials[secret] {
			t.Fatal("expected a fresh credential on each exchange")
		}
		credentials[secret] = true
	}

	// Any exchange that commits before revocation must also be covered.
	go func() { results <- f.refresh(exampleClientID, original, "") }()
	basic := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(exampleClientID+":"+f.secret))}
	f.status(f.call(browserClient(), "POST", "/oauth/revoke", url.Values{"token": {original}}, basic), 200)
	raced := <-results
	if raced.status == 200 {
		issued := jsonObject(t, raced)
		credentials[issued["refresh_token"].(string)] = true
		f.status(f.userinfo(issued["access_token"].(string)), 401)
	} else {
		f.status(raced, 400)
		if jsonObject(t, raced)["error"] != "invalid_grant" {
			t.Fatal("unexpected revocation result")
		}
	}
	for secret := range credentials {
		f.invalidRefresh(exampleClientID, secret)
	}
}

func TestRefreshReuseAcrossAppsAndSessions(t *testing.T) {
	f := newConfiguredFixture(t, true)
	expense, attendance, phone := f.officeAndPhoneGrants()
	rotated := f.refresh(exampleClientID, expense, "")
	f.status(rotated, 200)
	replacement := jsonObject(t, rotated)["refresh_token"].(string)
	f.status(f.refresh(exampleClientID, expense, ""), 200)
	f.status(f.refresh(exampleClientID, replacement, ""), 200)
	for client, credential := range map[string]string{attendanceClientID: attendance, exampleClientID: phone} {
		response := f.refresh(client, credential, "")
		f.status(response, 200)
		info := f.userinfo(jsonObject(t, response)["access_token"].(string))
		f.status(info, 200)
		if jsonObject(t, info)["sub"] != f.member.ID {
			t.Fatalf("%s returned a different Member after refresh", client)
		}
	}
}

// Sign in with the same Member and factor in two independent cookie jars.
// The original fixture browser represents the office; the final one is the phone.
func (f *fixture) officeAndPhoneGrants() (officeExpense, officeAttendance, phoneExpense string) {
	f.t.Helper()
	member := f.member
	seedOIDCClient(f.t, f.store, config.Client{ID: attendanceClientID, SecretSHA256: config.SecretHash(f.secret),
		RedirectURIs: []string{callback}, SubjectKind: "member", OrganizationID: member.OrganizationID, Refresh: true}, false)
	password, err := f.store.SetMemberPassword(f.t.Context(), identity.OperatorPrincipal(), member.OrganizationID, member.ID, "expense-user")
	if err != nil {
		f.t.Fatal(err)
	}
	authorize := func(client string, signIn bool) (string, string) {
		f.t.Helper()
		page, verifier := f.loginPage(client, "openid offline_access")
		if signIn {
			page = f.submit(page.body, "password", url.Values{"username": {"expense-user"}, "password": {password}})
		}
		var code string
		if signIn && officeExpense != "" {
			code = f.rememberedCode(page)
		} else {
			f.status(page, 200)
			code = f.complete(page, member.ID)
		}
		response := f.exchange(client, code, verifier)
		f.status(response, 200)
		tokens := jsonObject(f.t, response)
		claims := f.signedClaims(tokens["id_token"].(string))
		sid, ok := claims["sid"].(string)
		if !ok || sid == "" || claims["sub"] != member.ID {
			f.t.Fatal("expected a Member ID token with a session ID")
		}
		return tokens["refresh_token"].(string), sid
	}
	officeExpense, office := authorize(exampleClientID, true)
	officeAttendance, sameOffice := authorize(attendanceClientID, false)
	f.browser = browserClient()
	phoneExpense, phone := authorize(exampleClientID, true)
	if sameOffice != office || phone == office {
		f.t.Fatal("expected two office grants sharing a session and an independent phone session")
	}
	return officeExpense, officeAttendance, phoneExpense
}

func TestRefreshSurvivesBrowserExpiryAndPreservesDeadline(t *testing.T) {
	f := newConfiguredFixture(t, true)
	start := time.Now().UTC().Truncate(time.Microsecond)
	var elapsed atomic.Int64
	f.service.now = func() time.Time { return start.Add(time.Duration(elapsed.Load())) }
	f.service.browserSSOLifetime = 24 * time.Hour
	tokens := f.refreshTokens()
	var requestID, grantID string
	var originalAuth, browserExpiry, grantExpiry time.Time
	var originalAbsolute bool
	if err := f.store.Database().QueryRow(t.Context(), `SELECT (g.data->>'authTime')::timestamptz,
		g.absolute_expires_at='infinity',s.expires_at,g.expires_at,q.id,g.id FROM oidc_grants g
		JOIN authentication_requests q ON q.grant_id=g.id AND q.consumed_at IS NOT NULL
		JOIN authentication_sessions s ON s.id=g.session_id
		JOIN oidc_refresh_tokens r ON r.grant_id=g.id
		JOIN oidc_access_tokens a ON a.grant_id=g.id
		WHERE q.data->>'id'=q.id::text AND g.data->>'id'=g.id::text
		AND r.data->>'id'=g.id::text AND a.data->>'id'=g.id::text`).Scan(&originalAuth, &originalAbsolute, &browserExpiry, &grantExpiry, &requestID, &grantID); err != nil {
		t.Fatal(err)
	}
	if requestID == grantID {
		t.Fatal("refreshable grant reused the request ID")
	}
	const grantWindow = refreshLifetime
	if !browserExpiry.Equal(start.Add(24*time.Hour)) || !grantExpiry.Equal(start.Add(grantWindow)) {
		t.Fatalf("unexpected initial windows: browser %v, grant %v", browserExpiry.Sub(start), grantExpiry.Sub(start))
	}
	elapsed.Store(int64(48 * time.Hour))
	silent, _ := f.authorization(exampleClientID, "openid", url.Values{"prompt": {"none"}})
	f.status(silent, 302)
	requireAuthorizationError(t, f.call(f.browser, "GET", silent.header.Get("Location"), nil, nil), "login_required")
	if err := f.service.Cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	var retained bool
	if err := f.store.Database().QueryRow(t.Context(), "SELECT EXISTS(SELECT FROM authentication_requests WHERE id=$1)", requestID).Scan(&retained); err != nil || retained {
		t.Fatal("expired authorization request still present", err)
	}
	response := f.refresh(exampleClientID, tokens["refresh_token"].(string), "")
	f.status(response, 200)
	var afterAuth, afterIdle time.Time
	var afterAbsolute bool
	if err := f.store.Database().QueryRow(t.Context(), "SELECT (data->>'authTime')::timestamptz,absolute_expires_at='infinity',expires_at FROM oidc_grants WHERE id=$1", grantID).Scan(&afterAuth, &afterAbsolute, &afterIdle); err != nil {
		t.Fatal(err)
	}
	if !afterAuth.Equal(originalAuth) || !afterAbsolute || !originalAbsolute || !afterIdle.Equal(f.service.now().Add(grantWindow)) {
		t.Fatal("rotation reset original authentication or failed to renew inactivity deadline")
	}
	if err := f.service.Cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	next := jsonObject(t, response)
	f.status(f.userinfo(next["access_token"].(string)), 200)
}

func TestRefreshExpiryEligibilityAndRevocation(t *testing.T) {
	for _, condition := range []string{"idle", "absolute", "blocked", "revoked", "logout"} {
		t.Run(condition, func(t *testing.T) {
			f := newConfiguredFixture(t, true)
			tokens := f.refreshTokens()
			secret := tokens["refresh_token"].(string)
			switch condition {
			case "idle":
				if _, err := f.store.Database().Exec(t.Context(), "UPDATE oidc_grants SET expires_at=clock_timestamp()-interval '1 second'"); err != nil {
					t.Fatal(err)
				}
			case "absolute":
				if _, err := f.store.Database().Exec(t.Context(), "UPDATE authentication_sessions SET absolute_expires_at=clock_timestamp()-interval '1 second'"); err != nil {
					t.Fatal(err)
				}
			case "blocked":
				if _, err := f.store.SetManualBlock(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, true); err != nil {
					t.Fatal(err)
				}
			case "revoked":
				basic := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(secondClientID+":"+f.secret))}
				f.status(f.call(browserClient(), "POST", "/oauth/revoke", url.Values{"token": {secret}, "token_type_hint": {"refresh_token"}}, basic), 200)
				response := f.refresh(exampleClientID, secret, "")
				f.status(response, 200)
				secret = jsonObject(t, response)["refresh_token"].(string)
				basic["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(exampleClientID+":"+f.secret))
				f.status(f.call(browserClient(), "POST", "/oauth/revoke", url.Values{"token": {secret}, "token_type_hint": {"refresh_token"}}, basic), 200)
			case "logout":
				response := f.call(f.browser, "GET", "/oauth/logout?"+url.Values{"id_token_hint": {tokens["id_token"].(string)}}.Encode(), nil, nil)
				f.status(response, 302)
				f.status(f.refresh(exampleClientID, secret, ""), 200)
				return
			}
			f.invalidRefresh(exampleClientID, secret)
		})
	}
}

func TestRefreshDiscoveryAndClientPolicy(t *testing.T) {
	f := newConfiguredFixture(t, true)
	response := f.call(browserClient(), "GET", "/.well-known/openid-configuration", nil, nil)
	f.status(response, 200)
	metadata := jsonObject(t, response)
	grants, _ := metadata["grant_types_supported"].([]any)
	if len(grants) != 2 || grants[1] != "refresh_token" {
		t.Fatal("missing refresh discovery")
	}
	response, _ = f.authorization(registrationClientID, "openid registration_identity offline_access", nil)
	if strings.Contains(response.header.Get("Location"), "/login?") {
		t.Fatal("client without refresh permission received offline access")
	}
	response = f.refresh(registrationClientID, config.RandomSecret(), "")
	f.status(response, 400)
	if jsonObject(t, response)["error"] != "unauthorized_client" {
		t.Fatal("client refresh policy bypassed", response.body)
	}
}

func TestRefreshAbsoluteCapAndCoreClaimsAfterNarrowing(t *testing.T) {
	f := newConfiguredFixture(t, true)
	tokens := f.refreshTokens()
	deadline := time.Now().UTC().Add(7 * time.Minute)
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE oidc_grants SET absolute_expires_at=$1,data=jsonb_set(data,'{absoluteExpiry}',to_jsonb($1::timestamptz))", deadline); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE oidc_refresh_tokens SET data=jsonb_set(data,'{absoluteExpiry}',to_jsonb($1::timestamptz))", deadline); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE authentication_sessions SET absolute_expires_at=$1", deadline); err != nil {
		t.Fatal(err)
	}
	response := f.refresh(exampleClientID, tokens["refresh_token"].(string), "profile")
	f.status(response, 200)
	next := jsonObject(t, response)
	access := f.signedClaims(next["access_token"].(string))
	id := f.signedClaims(next["id_token"].(string))
	if int64(access["exp"].(float64)) != deadline.Unix() || id["sid"] == nil || id["auth_time"] == nil || access["scope"] != "profile" {
		t.Fatal("refresh changed deadline or lost core claims")
	}
	var expiry time.Time
	if err := f.store.Database().QueryRow(t.Context(), "SELECT expires_at FROM oidc_grants").Scan(&expiry); err != nil || expiry.Sub(deadline) > time.Millisecond {
		t.Fatal("grant inactivity exceeds absolute cap", err)
	}
}

func TestRefreshAcrossProviderInstances(t *testing.T) {
	f := newConfiguredFixture(t, true)
	tokens := f.refreshTokens()
	independentStore, err := identity.Open(t.Context(), f.store.Database().Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	defer independentStore.Close()
	independent, err := New(f.service.configuration, independentStore, f.service.phone, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	replica := httptest.NewServer(independent)
	defer replica.Close()
	originalServer := f.server
	f.server = replica
	response := f.refresh(exampleClientID, tokens["refresh_token"].(string), "")
	f.status(response, 200)
	next := jsonObject(t, response)
	f.server = originalServer
	f.status(f.refresh(exampleClientID, tokens["refresh_token"].(string), ""), 200)
	f.server = replica
	f.status(f.refresh(exampleClientID, next["refresh_token"].(string), ""), 200)
}

func TestRefreshIssuanceFailureRollsBackHorizon(t *testing.T) {
	f := newConfiguredFixture(t, true)
	tokens := f.refreshTokens()
	if _, err := f.store.Database().Exec(t.Context(), "ALTER TABLE oidc_refresh_tokens ADD CONSTRAINT simulated_storage_failure CHECK (false) NOT VALID"); err != nil {
		t.Fatal(err)
	}
	response := f.refresh(exampleClientID, tokens["refresh_token"].(string), "")
	f.status(response, 500)
	var unchanged bool
	var accessCount, refreshCount int
	if err := f.store.Database().QueryRow(t.Context(), "SELECT (SELECT g.expires_at=t.expires_at FROM oidc_refresh_tokens t JOIN oidc_grants g ON g.id=t.grant_id),(SELECT count(*) FROM oidc_access_tokens),(SELECT count(*) FROM oidc_refresh_tokens)").Scan(&unchanged, &accessCount, &refreshCount); err != nil {
		t.Fatal(err)
	}
	if !unchanged || accessCount != 1 || refreshCount != 1 {
		t.Fatal("failed issuance partially changed the family")
	}
	if _, err := f.store.Database().Exec(t.Context(), "ALTER TABLE oidc_refresh_tokens DROP CONSTRAINT simulated_storage_failure"); err != nil {
		t.Fatal(err)
	}
	f.status(f.refresh(exampleClientID, tokens["refresh_token"].(string), ""), 200)
}
