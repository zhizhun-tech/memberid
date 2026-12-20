package identity

import (
	"strings"
	"testing"
)

func TestAPIResourceIdentifiers(t *testing.T) {
	const issuer = "https://issuer.example.test"
	for _, uri := range []string{
		"https://api.example.test",
		"https://api.example.test:8443/v1/",
		"https://[::1]/a%2Fb",
		issuer + "/scim/v2/",
	} {
		if !validAPIResourceURI(issuer, uri) {
			t.Errorf("rejected %q", uri)
		}
	}
	for _, uri := range []string{
		"",
		"api",
		"/api",
		"//api.example.test",
		"http://api.example.test",
		"https:api",
		"https://",
		"https://user@api.example.test",
		"https://*.example.test",
		"https://api.example.test:",
		"https://api.example.test:99999",
		"https://[bad]/",
		"https://bad:host:443/",
		"https://api.example.test/a b",
		"https://api.example.test/%xy",
		"https://api.example.test/path#",
		"https://api.example.test/path#part",
		"https://api.example.test/?q",
		"https://api.example.test/?",
		"https://api.example.test/中文",
		issuer,
		issuer + "/oauth/userinfo",
		issuer + "/management",
		issuer + "/scim/v2",
		issuer + "/api/me/organization",
		issuer + "/" + strings.Repeat("a", 2048),
	} {
		if validAPIResourceURI(issuer, uri) {
			t.Errorf("accepted %q", uri)
		}
	}
}

func TestAPIResourceScopeNames(t *testing.T) {
	for _, name := range []string{
		"",
		"Read",
		"openid",
		"offline_access",
		"profile",
		"phone",
		"email",
		"address",
		"organization.read",
		"memberid.organization",
		"memberid.management",
		"memberid.new",
		"read write",
		"api_x/read",
		"read:", strings.Repeat("a", 65),
	} {
		if validAPIResourceDetails("Service", []APIScope{{Name: name, Description: "Details"}}) {
			t.Errorf("accepted %q", name)
		}
	}
	for _, scopes := range [][]APIScope{nil, {{Name: "read"}}, {{Name: "read", Description: "Details"}, {Name: "read", Description: "Different"}}, {{Name: "read", Description: "Details", Mode: "unknown"}}} {
		if validAPIResourceDetails("Service", scopes) {
			t.Errorf("accepted %v", scopes)
		}
	}
}

// Fixed SHA-256 vectors keep the persisted formats independent of public ID formatting.
func TestAPIReviewVersions(t *testing.T) {
	var p apiPolicy
	if err := p.apiID.scan(ParseRuntimeUUID("0195b410-7c00-7a12-8b34-123456789abc"), source52); err != nil {
		t.Fatal(err)
	}
	if err := p.applicationID.scan(ParseRuntimeUUID("0195b410-7c00-7a12-8b34-123456789def"), source52); err != nil {
		t.Fatal(err)
	}
	p.resourceRevision, p.resourceLifecycle, p.clientRevision, p.clientLifecycle = 1, 2, 3, 4
	const current = "v2:2cdd4317e884e41faa30a7a9eeb2ffd29b2c36e63bcdb5e315949a6ec4806eec"
	if p.resourceKey() != current {
		t.Fatal("UUID review encoding changed")
	}
	p.resource.Reviewed = "bd5711c3eadb37393d962fa4fc1b042c0eb621ce575f022d24e72e78628821f5"
	p.recognizeV1Decisions()
	if p.resource.Reviewed != current {
		t.Fatal("original review encoding changed")
	}
}
