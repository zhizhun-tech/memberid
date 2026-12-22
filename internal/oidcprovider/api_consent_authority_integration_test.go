//go:build integration

package oidcprovider

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestAPIConsentAuthority(t *testing.T) {
	a := newAccessFixture(t)
	org, other := a.member.OrganizationID, a.otherMember.OrganizationID
	r := a.register(org, "https://authority.example.test")
	path := appRoot + org + "/api-resources/" + r.ID
	read, write := r.ScopeToken("read"), r.ScopeToken("write")
	both := read + " " + write
	a.decide(org, r.ID, bothAPIScopes, 200)
	const organization = `[{"authority":"consumer","scopes":["read","write"],"preauthorized":true,"offlineConsent":true}]`
	const online = `[{"authority":"consumer","scopes":["read","write"],"preauthorized":true}]`
	const personal = `[{"authority":"consumer","scopes":["read","write"]}]`
	a.decide(other, r.ID, organization, 200)
	issue := func(m identity.Member) (string, url.Values) {
		t.Helper()
		return a.selectToken(apiCodeForm(a.apiCode(m, both, r.ResourceURI)), r.ResourceURI, "", both)
	}
	first, rotate := issue(a.member)
	second, retained := issue(a.otherMember)
	key := a.verifierFor(r, org)
	otherKey := a.verifierFor(r, other)
	if a.introspect(key, first, 200, false)["active"] != true || a.introspect(otherKey, second, 200, false)["active"] != true {
		t.Fatal("missing initial coverage")
	}
	pending := apiCodeForm(a.apiCode(a.member, both, r.ResourceURI))
	page, _ := a.scopeLogin(org, "offline_access "+both, "consent", r.ResourceURI)
	a.status(page, 200)
	patch := func(by, mode string, status int) {
		t.Helper()
		current := r.Scopes[1]
		current.ConsentBy, current.Mode = by, mode
		payload, err := json.Marshal(map[string]any{"expectedRevision": r.Revision, "displayName": r.DisplayName, "scopes": []identity.APIScope{r.Scopes[0], current}})
		if err != nil {
			t.Fatal(err)
		}
		result := a.manage("PATCH", path, string(payload), status)
		if status != 200 {
			return
		}
		a.manage("PATCH", path, string(payload), 409)
		data, err := json.Marshal(result)
		if err != nil || json.Unmarshal(data, &r) != nil || r.Scopes[1].ID != current.ID || by != "" && r.Scopes[1].ConsentBy != by {
			t.Fatal("wrong permission after edit", err)
		}
	}
	patch("unknown", "delegated", 400)
	patch("administrator", "application", 400)
	patch("administrator", "both", 200)
	history, err := a.store.ManagementEvents(t.Context(), org, "", 0)
	var impact struct {
		AdministratorRequired []string `json:"administratorRequired"`
		AccessImpact          string   `json:"accessImpact"`
	}
	if err != nil || len(history) == 0 || history[0].Actor == "" || json.Unmarshal(history[0].Changes, &impact) != nil ||
		strings.Join(impact.AdministratorRequired, ",") != "write" || impact.AccessImpact != "personalConsentEnded" {
		t.Fatal("missing tightening audit", err)
	}
	patch("", "both", 200)
	if r.Scopes[1].ConsentBy != "administrator" {
		t.Fatal("legacy edit relaxed consent")
	}
	if a.introspect(key, first, 200, false)["active"] != false || a.introspect(otherKey, second, 200, false)["active"] != true {
		t.Fatal("expected only the personally authorized token to lose coverage")
	}
	a.selectToken(retained, r.ResourceURI, "", both)
	a.expectSelectionError(pending, r.ResourceURI, write, "invalid_scope")
	_, rotate = a.selectToken(rotate, r.ResourceURI, "", read)
	for _, prompt := range []string{"none", "consent"} {
		blocked, _ := a.scopeLogin(org, both, prompt, r.ResourceURI)
		requireAuthorizationError(t, blocked, "consent_required")
	}
	stale := a.submit(page.body, "continue", url.Values{"member": {a.member.ID}, "consent": {"yes"}})
	requireAuthorizationError(t, stale, "consent_required")
	a.decide(org, r.ID, online, 200)
	silent, _ := a.scopeLogin(org, both, "none", r.ResourceURI)
	consentedCode(t, silent)
	silent, _ = a.scopeLogin(org, "offline_access "+both, "none", r.ResourceURI)
	requireAuthorizationError(t, silent, "consent_required")
	qualified := r.ResourceURI + "/write"
	a.expectSelectionError(rotate, r.ResourceURI, qualified, "invalid_scope")
	a.decide(org, r.ID, organization, 200)
	// A new explicit application request can use the later approval.
	// The original grant projection cannot cross a gap in coverage.
	a.expectSelectionError(rotate, r.ResourceURI, write, "invalid_scope")
	_, rotate = a.selectToken(rotate, r.ResourceURI, qualified, write)
	// Force review. A Member can decline but cannot create a personal
	// fallback for administrator-only access.
	code, proof := a.apiCodeWithPolicy(a.member, both, []string{r.ResourceURI}, "", []string{"administrator consent required", "Member or administrator consent"})
	raw, _ := a.selectToken(apiCodeForm(code, proof), r.ResourceURI, "", both)
	if a.introspect(key, first, 200, false)["active"] != false {
		t.Fatal("a later administrator decision revived an old token")
	}
	a.decide(org, r.ID, personal, 200)
	if a.introspect(key, raw, 200, false)["active"] != false {
		t.Fatal("withdrawal left an administrator-only token active")
	}
	patch("member", "both", 200)
	silent, _ = a.scopeLogin(org, both, "none", r.ResourceURI)
	requireAuthorizationError(t, silent, "consent_required")
	a.selectToken(rotate, r.ResourceURI, "", read)
	_, race := issue(a.member)
	done := make(chan reply, 1)
	target := r.ResourceURI
	go func() { done <- a.scopeRequest(race, target, "") }()
	patch("administrator", "both", 200)
	result := <-done
	a.status(result, 200)
	data := jsonObject(t, result)
	granted := data["scope"]
	if granted != r.ResourceURI+"/read" && granted != r.ResourceURI+"/read "+r.ResourceURI+"/write" {
		t.Fatal("unexpected permissions in concurrent refresh", granted)
	}
	if a.introspect(key, data["access_token"].(string), 200, false)["active"] != (granted == r.ResourceURI+"/read") {
		t.Fatal("concurrent issuance bypassed tightening")
	}
}
