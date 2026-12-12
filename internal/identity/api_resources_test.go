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
		if validAPIResourceDetails("Service", []APIScope{{name, "Details"}}) {
			t.Errorf("accepted %q", name)
		}
	}
	for _, scopes := range [][]APIScope{nil, {{"read", ""}}, {{"read", "Details"}, {"read", "Different"}}} {
		if validAPIResourceDetails("Service", scopes) {
			t.Errorf("accepted %v", scopes)
		}
	}
}
