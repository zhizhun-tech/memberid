package identity

import (
	"slices"
	"strings"
	"testing"
)

func TestSignInCheckPaths(t *testing.T) {
	app := signInApplication{enabled: true, allowed: true, policy: AuthenticationPolicy{Methods: []string{"feishu", "password"}, PublisherMethods: allMethods()}}
	m := signInMember{methods: []SignInMethod{{Method: "dingtalk", ProviderID: "a"}, {Method: "password", Reasons: []string{"missingPassword"}}, {Method: "feishu", ProviderID: "b"}}}
	r := evaluateSignIn(m, app)
	if r.Result != "clear" || !slices.Contains(r.Methods[0].Reasons, "disallowed") {
		t.Fatal(r)
	}
	m.methods[2].Reasons = []string{"unverified"}
	if r := evaluateSignIn(m, app); r.Result != "undetermined" {
		t.Fatal(r)
	}
	m.blocked = true
	if r := evaluateSignIn(m, app); r.Result != "blocked" || !slices.Contains(r.Blockers, "manualBlock") {
		t.Fatal(r)
	}
	m.blocked = false
	app.policy.FeishuProviderIDs = []string{"other"}
	if r := evaluateSignIn(m, app); r.Result != "blocked" {
		t.Fatal(r)
	}
	app.policy.FeishuProviderIDs = nil
	m.methods[2].Reasons = nil
	m.methods[0].Authority = true
	m.methods[0].Reasons = []string{"expired"}
	if r := evaluateSignIn(m, app); r.Result != "blocked" || !slices.Contains(r.Blockers, "expired") || slices.Contains(r.Blockers, "memberDeparted") {
		t.Fatal(r)
	}
	m.methods[0].Authority = false
	app.entry.Protocol = "saml"
	app.template = "org-{username}"
	m.username = "bad name"
	if r := evaluateSignIn(m, app); r.Username != "invalidUsername" || r.Result != "blocked" {
		t.Fatal(r)
	}
	m.username = "alex"
	if r := evaluateSignIn(m, app); r.Username != "mapped" || r.Result != "clear" {
		t.Fatal(r)
	}
	app.template = strings.Repeat("a", 63) + "{username}"
	if r := evaluateSignIn(m, app); r.Username != "invalidResult" || r.Result != "blocked" {
		t.Fatal(r)
	}
	app.optional = true
	if r := evaluateSignIn(m, app); r.Result != "clear" {
		t.Fatal(r)
	}
}
