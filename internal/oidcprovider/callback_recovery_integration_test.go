//go:build integration

package oidcprovider

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/config"
)

func recoveryAttempt(t *testing.T, kind string, linking bool) (*fixture, string, func(reply) string) {
	t.Helper()
	if linking {
		if kind == "feishu" {
			f, _, id, page := feishuAccountFixture(t)
			start := func(p reply) string { return startFeishuAccount(f, p, id) }
			return f, start(page), start
		}
		f, _, _, page := accountFixture(t)
		return f, startAccount(f, page), func(p reply) string { return startAccount(f, p) }
	}
	f := newFixture(t)
	if kind == "feishu" {
		return f, beginFeishuEvent(t, f), nil
	}
	enableDingTalk(t, f, true)
	_, _, path := beginDingTalk(t, f, exampleClientID, "openid", f.member.OrganizationID)
	return f, path, nil
}

func TestCallbackRecovery(t *testing.T) {
	for _, kind := range []string{"dingtalk", "feishu"} {
		for _, purpose := range []string{"login", "link"} {
			linking := purpose == "link"
			for _, scenario := range []string{"browser", "expired", "cancel", "unavailable"} {
				t.Run(kind+"/"+purpose+"/"+scenario, func(t *testing.T) {
					f, path, start := recoveryAttempt(t, kind, linking)
					u, _ := url.Parse(path)
					state := u.Query().Get("state")
					recorder := enableAuthenticationEvents(t, f)
					var references []string
					check := func(page reply, status int, description string, retry bool) {
						t.Helper()
						f.status(page, status)
						references = append(references, supportReference(t, page))
						if !strings.HasPrefix(page.header.Get("Content-Type"), "text/html") || !strings.Contains(page.body, "<h1>") || !strings.Contains(page.body, description) || strings.Contains(page.body, "<form") != retry || page.header.Get("Location") != "" || page.header.Get("Referrer-Policy") != "origin" {
							t.Fatal("missing recovery guidance or unexpected action", description)
						}
						for _, value := range []string{state, "synthetic-code", "private description", u.Path, f.member.ID, accountReturn} {
							if strings.Contains(page.body, value) {
								t.Fatal("callback or account data exposed")
							}
						}
						if !retry && (strings.Contains(page.body, f.member.OrganizationID) || strings.Contains(page.body, "/login")) {
							t.Fatal("untrusted continuation")
						}
					}
					switch scenario {
					case "browser":
						other := browserClient()
						check(f.call(other, "GET", path, nil, nil), 400, "original browser window", false)
						issuer, _ := url.Parse(f.server.URL)
						other.Jar.SetCookies(issuer, []*http.Cookie{{Name: f.service.cookieName("browser"), Value: config.RandomSecret(), Path: "/"}})
						for _, target := range []string{path, strings.Replace(path, state, config.RandomSecret(), 1), path + "&state=duplicate"} {
							check(f.call(other, "GET", target, nil, nil), 400, "could not confirm", false)
						}
						result := f.call(f.browser, "GET", path, nil, nil)
						if linking {
							f.status(result, 200)
							if !strings.Contains(result.body, "is linked") {
								t.Fatal("original link failed")
							}
						} else {
							f.status(result, 303)
						}
						check(f.call(f.browser, "GET", path, nil, nil), 400, "original browser window", false)
					case "expired":
						at := f.service.now()
						delay := 30 * time.Minute
						if linking {
							delay = 6 * time.Minute
						}
						f.service.now = func() time.Time { return at.Add(delay) }
						check(f.call(f.browser, "GET", path, nil, nil), 400, "expired", false)
					default:
						reason, description := "access_denied", "canceled"
						if scenario == "unavailable" {
							reason, description = "temporarily_unavailable", "temporarily unavailable"
						}
						failed := f.call(f.browser, "GET", u.Path+"?"+url.Values{"state": {state}, "error": {reason}, "error_description": {"private description"}}.Encode(), nil, nil)
						check(failed, 200, description, true)
						check(f.call(f.browser, "GET", path, nil, nil), 400, "already been handled", false)
						if linking {
							action := "/account/link/" + kind
							if !strings.Contains(failed.body, `action="`+action+`"`) {
								t.Fatal("wrong recovery destination")
							}
							redirect := f.submitDirect(failed, action, "cancel", nil)
							f.status(redirect, 303)
							retry := f.call(f.browser, "GET", redirect.header.Get("Location"), nil, nil)
							f.status(retry, 200)
							fresh := start(retry)
							if fresh == path || !strings.Contains(f.call(f.browser, "GET", fresh, nil, nil).body, "is linked") {
								t.Fatal("fresh linking failed")
							}
						}
					}
					recorder.Close(time.Second)
					want := map[string][]string{
						"browser":     {"browser/browserMissing", "browser/browserMismatch", "request/attemptUnknown", "request/malformed", "request/attemptUnknown"},
						"expired":     {"attempt/expired"},
						"cancel":      {"provider/canceled", "attempt/consumed"},
						"unavailable": {"provider/providerUnavailable", "attempt/consumed"},
					}[scenario]
					if linking && scenario == "browser" {
						want[4] = "attempt/consumed"
					}
					eventPurpose := "login"
					if linking {
						eventPurpose = "accountLinking"
					}
					failures, success := callbackResults(t, f)
					if len(failures) != len(want) || len(references) != len(want) {
						t.Fatal("missing callback events", failures)
					}
					if (success.EventID != "") != (scenario == "browser" || linking && (scenario == "cancel" || scenario == "unavailable")) {
						t.Fatal("unexpected authentication result", success)
					}
					for i, ref := range references {
						e := failures[ref]
						if e.Purpose != eventPurpose || e.Method != kind || e.CallbackStage+"/"+e.CallbackReason != want[i] {
							t.Fatal("incorrect failure correlation", i, e)
						}
						if scenario == "browser" && i < 4 && (e.OrganizationID != "" || e.MemberID != "" || e.InteractionID != "" || e.ProviderID != "" || e.ClientID != "") {
							t.Fatal("unverified callback attributed to a tenant", e)
						}
					}
				})
			}
		}
	}
}

func TestLoginProviderDeadline(t *testing.T) {
	for _, method := range []string{"dingtalk", "feishu"} {
		t.Run(method, func(t *testing.T) {
			f := newSAMLIdentityFixture(t)
			// A shorter provider deadline still allows a new attempt in the same login.
			if method == "dingtalk" {
				f.service.loginMinutes.DingTalk = 7
			} else {
				f.service.loginMinutes.Feishu = 7
			}
			page, _ := f.loginPage(exampleClientID, "openid")
			callback := f.externalCallback(page, method)
			at := f.service.now()
			f.service.now = func() time.Time { return at.Add(7 * time.Minute) }
			expired := f.call(f.browser, "GET", callback, nil, nil)
			f.status(expired, http.StatusBadRequest)
			if !strings.Contains(expired.body, callbackExpired) || !strings.Contains(expired.body, `value="cancel"`) {
				t.Fatal("expected a safe return to sign-in options")
			}
			retry := f.submitDirect(expired, "/login/"+f.member.OrganizationID, "cancel", nil)
			if retry.status == 303 {
				retry = f.call(f.browser, "GET", retry.header.Get("Location"), nil, nil)
			}
			f.status(retry, 200)
			fresh := f.externalCallback(retry, method)
			f.status(f.call(f.browser, "GET", callback, nil, nil), 400)
			f.status(f.call(f.browser, "GET", fresh, nil, nil), 303)
		})
	}
}
