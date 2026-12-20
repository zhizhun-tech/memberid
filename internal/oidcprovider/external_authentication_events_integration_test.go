//go:build integration

package oidcprovider

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/authevent"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func beginFeishuEvent(t *testing.T, f *fixture) string {
	t.Helper()
	provider := new(testFeishu)
	key, _ := base64.StdEncoding.DecodeString(f.service.configuration.Secrets.ProviderKey)
	apps, err := identity.NewFeishuApplications(f.store, key, provider)
	if err != nil {
		t.Fatal(err)
	}
	f.service.feishu = apps
	if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server := managementFixture(t, f, f.store, new(testDingTalk), provider)
	server.signIn(f, f.member.ID)
	body := `{"displayName":"Feishu","clientId":"cli_first","tenantId":"example-tenant","clientSecret":"` + config.RandomSecret() + `","expectedRevision":0,"enabled":true,"autoCreateMembers":true}`
	app := server.request("POST", "/api/v1/organizations/"+f.member.OrganizationID+"/providers/feishu", body, 200)["id"].(string)
	f.browser = browserClient()
	page, _ := f.loginPage(exampleClientID, "openid")
	started := f.submit(page.body, "feishu", url.Values{"organization": {f.member.OrganizationID}, "provider": {app}})
	upstream, err := url.Parse(f.externalDestination(started, "feishu"))
	if err != nil {
		t.Fatal(err)
	}
	return feishuCallbackPath + "?" + url.Values{"state": {upstream.Query().Get("state")}, "code": {"synthetic-code"}}.Encode()
}

func supportReference(t *testing.T, page reply) string {
	t.Helper()
	matches := regexp.MustCompile(`<code id="support-reference">([A-Za-z0-9]+)</code>`).FindAllStringSubmatch(page.body, -1)
	if len(matches) != 1 {
		t.Fatal("expected one opaque support reference")
	}
	return matches[0][1]
}

// Close attempts can share a timestamp. Match the precise reference shown by each response.
func callbackResults(t *testing.T, f *fixture) (map[string]authevent.Event, authevent.Event) {
	t.Helper()
	failures := map[string]authevent.Event{}
	var success authevent.Event
	seen := map[string]bool{}
	for _, event := range authenticationEvents(t, f) {
		if event.Type != "authentication.verify" {
			continue
		}
		if event.RequestID == "" || seen[event.RequestID] {
			t.Fatal("missing or reused callback reference")
		}
		seen[event.RequestID] = true
		if event.Outcome == "succeeded" {
			if success.EventID != "" || event.CallbackStage != "" || event.CallbackReason != "" {
				t.Fatal("unexpected success or retained failure", event)
			}
			success = event
		} else {
			failures[event.RequestID] = event
		}
	}
	return failures, success
}

func TestCallbackSupportReferences(t *testing.T) {
	f := newFixture(t)
	provider, _ := enableDingTalk(t, f, true)
	_, _, first := beginDingTalk(t, f, exampleClientID, "openid", f.member.OrganizationID)
	_, _, second := beginDingTalk(t, f, exampleClientID, "openid", f.member.OrganizationID)
	recorder := enableAuthenticationEvents(t, f)
	headers := map[string]string{"X-Request-ID": "incoming-id"}
	missing := f.call(browserClient(), "GET", first, nil, headers)
	f.status(missing, 400)
	provider.fail = true
	failed := f.call(f.browser, "GET", second, nil, headers)
	f.status(failed, 200)
	a, b := supportReference(t, missing), supportReference(t, failed)
	if a == b || a == "incoming-id" || b == "incoming-id" {
		t.Fatal("reference collision or client-controlled reference")
	}
	provider.fail = false
	f.status(f.call(f.browser, "GET", first, nil, nil), 303)
	recorder.Close(time.Second)
	failures, success := callbackResults(t, f)
	early, verified := failures[a], failures[b]
	if len(failures) != 2 || early.OrganizationID != "" || early.InteractionID != "" || verified.OrganizationID != f.member.OrganizationID || verified.InteractionID == success.InteractionID || success.EventID == "" {
		t.Fatal("independent attempts were misattributed")
	}
	if early.CallbackStage != "browser" || early.CallbackReason != "browserMissing" || verified.CallbackStage != "provider" || verified.CallbackReason != "providerUnavailable" {
		t.Fatal("incorrect callback classification", failures)
	}
	if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	f.browser = browserClient()
	server := adminFixture(t, f)
	server.signIn(f, f.member.ID)
	base := "/api/v1/organizations/" + f.member.OrganizationID + "/authentication-events"
	if len(server.request("GET", base+"?requestId="+a, "", 200)["items"].([]any)) != 0 {
		t.Fatal("unowned event visible to tenant")
	}
	server.request("GET", base+"/"+early.EventID, "", 404)
	items := server.request("GET", base+"?requestId="+b, "", 200)["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["eventId"] != verified.EventID {
		t.Fatal("wrong request filter result")
	}
	detail := server.request("GET", base+"/"+verified.EventID, "", 200)
	if detail["callbackStage"] != "provider" || detail["callbackReason"] != "providerUnavailable" || detail["requestId"] != b || detail["memberId"] != nil {
		t.Fatal("wrong diagnostic projection", detail)
	}
	for _, path := range []string{first, second} {
		u, _ := url.Parse(path)
		var leaked bool
		if err := f.store.Database().QueryRow(t.Context(), `SELECT EXISTS(SELECT FROM authentication_events WHERE strpos(data::text,$1)>0 OR strpos(data::text,$2)>0 OR data::text LIKE '%synthetic-code%' OR data::text LIKE '%private provider%' OR data::text LIKE '%incoming-id%')`, u.Query().Get("state"), u.Path).Scan(&leaked); err != nil || leaked {
			t.Fatal("callback input in diagnostics", err)
		}
	}
}

func TestExternalVerificationEvents(t *testing.T) {
	for _, method := range []string{"dingtalk", "feishu"} {
		for _, mode := range []string{"success and replay", "provider failure", "canceled", "provider callback error", "wrong browser", "request lookup failed", "organization disabled", "rollback", "audit failed"} {
			t.Run(method+"/"+mode, func(t *testing.T) {
				f := newFixture(t)
				path := ""
				if method == "dingtalk" {
					enableDingTalk(t, f, true)
					_, _, path = beginDingTalk(t, f, exampleClientID, "openid", f.member.OrganizationID)
				} else {
					path = beginFeishuEvent(t, f)
				}
				parsed, _ := url.Parse(path)
				query := parsed.Query()
				switch mode {
				case "provider failure":
					query.Set("code", "invalid-provider-code")
					if method == "dingtalk" {
						query.Set("authCode", "invalid-provider-code")
					}
				case "canceled":
					query.Del("code")
					query.Del("authCode")
					query.Set("error", "access_denied")
					query.Set("error_description", "private callback description")
				case "provider callback error":
					query.Del("code")
					query.Del("authCode")
					query.Set("error", "server_error")
				}
				parsed.RawQuery = query.Encode()
				path = parsed.String()
				recorder := enableAuthenticationEvents(t, f)
				if mode == "request lookup failed" {
					if _, err := f.store.Database().Exec(t.Context(), "ALTER TABLE authentication_requests RENAME TO unavailable_authorization_requests"); err != nil {
						t.Fatal(err)
					}
				}
				if mode == "organization disabled" {
					if _, err := f.store.Database().Exec(t.Context(), "UPDATE organizations SET status='disabled' WHERE id=resource_uuid($1,'org')", f.member.OrganizationID); err != nil {
						t.Fatal(err)
					}
				}
				if mode == "rollback" {
					if _, err := f.store.Database().Exec(t.Context(), "ALTER TABLE authentication_sessions ADD CONSTRAINT event_external_failure CHECK(false) NOT VALID"); err != nil {
						t.Fatal(err)
					}
				}
				if mode == "audit failed" {
					if _, err := f.store.Database().Exec(t.Context(), "ALTER TABLE authentication_events ADD CONSTRAINT event_audit_failure CHECK(false) NOT VALID"); err != nil {
						t.Fatal(err)
					}
				}
				browser := f.browser
				if mode == "wrong browser" {
					browser = browserClient()
				}
				result := f.call(browser, "GET", path, nil, nil)
				status := 200
				success := mode == "success and replay" || mode == "audit failed"
				if success {
					status = 303
				}
				if mode == "wrong browser" || mode == "request lookup failed" {
					status = 400
				}
				if mode == "rollback" {
					status = 403
				}
				f.status(result, status)
				if (result.header.Get("Set-Cookie") != "") != success {
					t.Fatal("session cookie before commit")
				}
				if mode == "success and replay" {
					f.status(f.call(f.browser, "GET", path, nil, nil), 400)
				}
				recorder.Close(time.Second)
				events := authenticationEvents(t, f)
				if mode == "audit failed" {
					if len(events) != 0 || recorder.Stats().RetryExhausted != 1 {
						t.Fatal(events, recorder.Stats())
					}
					return
				}
				count := 1
				if mode == "success and replay" {
					count = 2
				}
				if len(events) != count {
					t.Fatal(events)
				}
				event := events[0]
				outcome, reason := "succeeded", ""
				switch mode {
				case "provider failure", "provider callback error":
					outcome, reason = "failed", "providerUnavailable"
				case "canceled":
					outcome, reason = "rejected", "canceled"
				case "wrong browser":
					outcome, reason = "rejected", "invalidCredential"
					if method == "dingtalk" {
						reason = "ineligible"
					}
				case "rollback", "request lookup failed":
					outcome, reason = "failed", "backendUnavailable"
				case "organization disabled":
					outcome, reason = "rejected", "ineligible"
				}
				if event.Type != "authentication.verify" || event.Method != method || event.Purpose != "login" || event.Outcome != outcome || event.ReasonCode != reason || event.RequestID == "" {
					t.Fatal(event)
				}
				if !success && event.RequestID != supportReference(t, result) {
					t.Fatal("failure reference does not match")
				}
				diagnoses := map[string]string{
					"provider failure":        "provider/providerUnavailable",
					"provider callback error": "provider/providerUnavailable",
					"canceled":                "provider/canceled",
					"wrong browser":           "browser/browserMissing",
					"request lookup failed":   "request/lookupFailed",
					"organization disabled":   "eligibility/ineligible",
					"rollback":                "commit/transactionFailed",
				}
				if !success && event.CallbackStage+"/"+event.CallbackReason != diagnoses[mode] {
					t.Fatal(mode, event)
				}
				if mode == "wrong browser" || mode == "request lookup failed" {
					if event.OrganizationID != "" || event.ClientID != "" || event.InteractionID != "" || event.ProviderID != "" {
						t.Fatal("unvalidated workflow ownership", event)
					}
				} else if event.OrganizationID != f.member.OrganizationID || event.InteractionID == "" || event.ProviderID == "" {
					t.Fatal("lost validated workflow", event)
				}
				if success {
					var bound, sessionSafe bool
					if err := f.store.Database().QueryRow(t.Context(), `SELECT EXISTS(SELECT 1 FROM member_auth_factor_bindings WHERE id::text=$1 AND member_id=resource_uuid($2,'mbr') AND authentication_factor_id=resource_uuid($3,'af') AND organization_id=resource_uuid($4,'org')),
      EXISTS(SELECT 1 FROM authentication_sessions WHERE id=$5 AND verification->'factor'->>'id'=$3 AND NOT (verification?'memberId' OR verification?'MemberID'))`, event.BindingID, event.MemberID, event.FactorID, event.OrganizationID, event.SessionID).Scan(&bound, &sessionSafe); err != nil || !bound || !sessionSafe || event.Actor.Kind != "member" || event.Actor.ID != event.MemberID {
						t.Fatal("uncommitted or shared Member authority", err, event)
					}
					replay := events[1]
					if replay.Outcome != "rejected" || replay.Actor.Kind != "" || replay.MemberID != "" || replay.SessionID != "" || replay.OrganizationID != "" {
						t.Fatal("callback replay became authentication", replay)
					}
				} else if event.MemberID != "" || event.Actor.Kind != "" || event.FactorID != "" || event.BindingID != "" || event.SessionID != "" {
					t.Fatal("failure invented established identity", event)
				}
				var leaked bool
				if err := f.store.Database().QueryRow(t.Context(), "SELECT EXISTS(SELECT 1 FROM authentication_events WHERE data::text LIKE '%synthetic-code%' OR data::text LIKE '%private callback%' OR data::text LIKE '%invalid-provider-code%')").Scan(&leaked); err != nil || leaked {
					t.Fatal("private callback data retained", err)
				}
			})
		}
	}
}

func TestFeishuManualBlockVerificationEvent(t *testing.T) {
	f := newConfiguredFixture(t, true)
	first := beginFeishuEvent(t, f)
	f.status(f.call(f.browser, "GET", first, nil, nil), 303)
	var memberID, providerID string
	if err := f.store.Database().QueryRow(t.Context(), `SELECT member_id, provider_id FROM member_auth_factor_bindings
 WHERE organization_id=$1 AND factor_type='feishu'`, identity.ParseKey[identity.Organization](f.member.OrganizationID)).Scan(identity.ScanKey[identity.Member](&memberID), &providerID); err != nil {
		t.Fatal(err)
	}
	setBlocked := func(blocked bool) {
		t.Helper()
		if _, err := f.store.SetManualBlock(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, memberID, blocked); err != nil {
			t.Fatal(err)
		}
	}
	setBlocked(true)
	path, _ := feishuLoginCallback(t, f, providerID)
	before := accountLoginSnapshot(t, f)
	recorder := enableAuthenticationEvents(t, f)
	result := f.call(f.browser, "GET", path, nil, nil)
	f.status(result, 403)
	if result.header.Get("Set-Cookie") != "" || accountLoginSnapshot(t, f) != before {
		t.Fatal("blocked sign-in set a cookie or changed Members, sessions or grants")
	}
	setBlocked(false)
	path, _ = feishuLoginCallback(t, f, providerID)
	f.status(f.call(f.browser, "GET", path, nil, nil), 303)

	recorder.Close(time.Second)
	events := authenticationEvents(t, f)
	if len(events) != 2 {
		t.Fatalf("got %d events for blocked and restored sign-ins", len(events))
	}
	event, restored := events[0], events[1]
	if event.Type != "authentication.verify" || event.Method != "feishu" || event.Purpose != "login" ||
		event.Outcome != "rejected" || event.ReasonCode != "ineligible" {
		t.Fatalf("unexpected Feishu sign-in event: %s %s %s %s/%s", event.Type, event.Method, event.Purpose, event.Outcome, event.ReasonCode)
	}
	if event.OrganizationID != f.member.OrganizationID || event.ProviderID != providerID || event.InteractionID == "" {
		t.Fatal("blocked sign-in lost its provider or interaction context")
	}
	if event.MemberID != "" || event.Actor.Kind != "" || event.FactorID != "" || event.BindingID != "" || event.SessionID != "" || event.GrantID != "" {
		t.Fatal("blocked sign-in recorded an unestablished identity or access")
	}
	if restored.Outcome != "succeeded" || restored.MemberID != memberID || restored.SessionID == "" {
		t.Fatal("reactivation did not restore sign-in for the original Member")
	}
}

func TestDingTalkLinkVerificationEvents(t *testing.T) {
	for _, mode := range []string{"success", "provider failure", "canceled", "rollback", "audit failed"} {
		t.Run(mode, func(t *testing.T) {
			f, provider, _, page := accountFixture(t)
			path := startAccount(f, page)
			recorder := enableAuthenticationEvents(t, f)
			switch mode {
			case "provider failure":
				provider.fail = true
			case "canceled":
				parsed, _ := url.Parse(path)
				query := parsed.Query()
				query.Del("authCode")
				query.Set("error", "access_denied")
				parsed.RawQuery = query.Encode()
				path = parsed.String()
			case "rollback":
				if _, err := f.store.Database().Exec(t.Context(), "ALTER TABLE account_link_requests ADD CONSTRAINT event_link_failure CHECK(state<>'completed') NOT VALID"); err != nil {
					t.Fatal(err)
				}
			case "audit failed":
				if _, err := f.store.Database().Exec(t.Context(), "ALTER TABLE authentication_events ADD CONSTRAINT event_audit_failure CHECK(false) NOT VALID"); err != nil {
					t.Fatal(err)
				}
			}
			result := f.call(f.browser, "GET", path, nil, nil)
			f.status(result, 200)
			success := mode == "success" || mode == "audit failed"
			if strings.Contains(result.body, "DingTalk is linked to this Member") != success {
				t.Fatal("link outcome changed")
			}
			recorder.Close(time.Second)
			events := authenticationEvents(t, f)
			if mode == "audit failed" {
				if len(events) != 0 || recorder.Stats().RetryExhausted != 1 {
					t.Fatal(events, recorder.Stats())
				}
				return
			}
			if len(events) != 1 {
				t.Fatal(events)
			}
			event := events[0]
			outcome, reason := "succeeded", ""
			switch mode {
			case "provider failure":
				outcome, reason = "failed", "providerUnavailable"
			case "canceled":
				outcome, reason = "rejected", "canceled"
			case "rollback":
				outcome, reason = "failed", "backendUnavailable"
			}
			if event.Type != "authentication.verify" || event.Purpose != "accountLinking" || event.Method != "dingtalk" || event.Outcome != outcome || event.ReasonCode != reason || event.MemberID != f.member.ID || event.OrganizationID != f.member.OrganizationID || event.Actor.ID != f.member.ID || event.Actor.Kind != "member" || event.ProviderID == "" {
				t.Fatal(event)
			}
			if !success && event.RequestID != supportReference(t, result) {
				t.Fatal("link reference does not match")
			}
			if mode == "rollback" && (event.CallbackStage != "commit" || event.CallbackReason != "transactionFailed") {
				t.Fatal(event)
			}
			if success {
				var bound bool
				if err := f.store.Database().QueryRow(t.Context(), "SELECT EXISTS(SELECT 1 FROM member_auth_factor_bindings WHERE id::text=$1 AND member_id=resource_uuid($2,'mbr') AND authentication_factor_id=resource_uuid($3,'af') AND factor_type='dingtalk')", event.BindingID, event.MemberID, event.FactorID).Scan(&bound); err != nil || !bound {
					t.Fatal("missing committed target", err)
				}
			} else {
				if event.BindingID != "" || event.FactorID != "" {
					t.Fatal("failed link exposed target", event)
				}
				assertUnlinked(t, f)
			}
		})
	}
}

func TestRetryFailedExternalLogin(t *testing.T) {
	for _, flow := range []string{"direct", "oidc", "saml"} {
		for _, method := range []string{"feishu", "dingtalk"} {
			t.Run(flow+"/"+method, func(t *testing.T) {
				s := newSAMLIdentityFixture(t)
				path := "/login/" + s.member.OrganizationID
				var page reply
				var verifier string
				switch flow {
				case "direct":
					page = s.openDirectLogin(path)
				case "oidc":
					page, verifier = s.loginPage(exampleClientID, "openid")
				case "saml":
					page = samlPage(t, s.fixture, s.sp)
				}
				counts := func() [3]int {
					t.Helper()
					var n [3]int
					if err := s.store.Database().QueryRow(t.Context(), "SELECT (SELECT count(*) FROM members), (SELECT count(*) FROM member_auth_factor_bindings), (SELECT count(*) FROM authentication_sessions)").Scan(&n[0], &n[1], &n[2]); err != nil {
						t.Fatal(err)
					}
					return n
				}
				before := counts()
				callback := s.externalCallback(page, method)
				recorder := enableAuthenticationEvents(t, s.fixture)
				failed := s.call(s.browser, "GET", strings.Replace(callback, "synthetic-code", "invalid-code", 1), nil, nil)
				s.status(failed, 200)
				s.status(s.call(s.browser, "POST", callback, url.Values{}, nil), 405)
				form := regexp.MustCompile(`<form method="post" action="([^"]+)"`).FindStringSubmatch(failed.body)
				if len(form) != 2 || !strings.Contains(failed.body, `value="cancel"`) {
					t.Fatal("missing cancel form")
				}
				retry := s.submitDirect(failed, form[1], "cancel", nil)
				if retry.status == 303 {
					retry = s.call(s.browser, "GET", retry.header.Get("Location"), nil, nil)
				}
				s.status(retry, 200)
				if !strings.Contains(retry.body, `action="`+path+`"`) || !strings.Contains(retry.body, `value="`+method+`"`) {
					t.Fatal("missing retry in original organization")
				}
				fresh := s.externalCallback(retry, method)
				s.status(s.call(s.browser, "GET", callback, nil, nil), 400)
				if counts() != before {
					t.Fatal("failed verification or cancellation created an identity, binding or session")
				}
				result := s.call(s.browser, "GET", fresh, nil, nil)
				s.status(result, 303)
				recorder.Close(time.Second)
				failures, success := callbackResults(t, s.fixture)
				failure := failures[supportReference(t, failed)]
				if len(failures) != 2 || failure.CallbackStage != "provider" || success.EventID == "" || success.InteractionID != failure.InteractionID {
					t.Fatal("failed attempt and fresh authorization lost correlation", failures, success)
				}
				page = s.call(s.browser, "GET", result.header.Get("Location"), nil, nil)
				s.status(page, 200)
				switch flow {
				case "direct":
					done := s.submitDirect(page, path, "continue", url.Values{"member": {s.member.ID}})
					s.status(done, 303)
					if done.header.Get("Location") != "/account?memberId="+s.member.ID {
						t.Fatal("retry did not open the Member account")
					}
				case "oidc":
					s.status(s.exchange(exampleClientID, s.complete(page, s.member.ID), verifier), 200)
				case "saml":
					if !strings.Contains(s.completeSAML(page).body, "SAMLResponse") {
						t.Fatal("retry did not complete SAML sign-in")
					}
				}
			})
		}
	}
}
