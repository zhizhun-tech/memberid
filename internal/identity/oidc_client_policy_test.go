package identity

import (
	"strings"
	"testing"
)

func TestSessionRefreshRegistration(t *testing.T) {
	web := OIDCClient{ID: "019535d9-3df7-49fb-b466-fa907fa17f9b", SubjectKind: "member", SecretSHA256: strings.Repeat("a", 64),
		RedirectURIs: []string{"https://app.example.test/callback"}, SessionRefresh: true}
	if err := ValidateOIDCClients([]OIDCClient{web}, OIDCURLPolicy{}); err != nil {
		t.Fatal(err)
	}
	for name, modify := range map[string]func(*OIDCClient){
		"offline": func(c *OIDCClient) { c.Refresh = true },
		"machine": func(c *OIDCClient) { c.ClientCredentials, c.RedirectURIs = true, nil },
		"public CLI": func(c *OIDCClient) {
			c.ManagementCLI, c.ManagementAccess, c.SecretSHA256 = true, true, ""
			c.RedirectURIs = []string{ManagementCLIRedirect}
		},
		"factor": func(c *OIDCClient) {
			c.SubjectKind, c.EvidenceScope, c.EvidenceAudience = "factor", "evidence", "https://api.example.test"
		},
	} {
		client := web
		modify(&client)
		if ValidateOIDCClients([]OIDCClient{client}, OIDCURLPolicy{}) == nil {
			t.Errorf("accepted session renewal for %s", name)
		}
	}
}

func TestOIDCGrantLimits(t *testing.T) {
	client := OIDCClient{ID: "019535d9-3df7-49fb-b466-fa907fa17f9b", SubjectKind: "member", SecretSHA256: strings.Repeat("a", 64),
		RedirectURIs: []string{"https://app.example.test/callback"}}
	validate := func(limits OIDCGrantLimits) error {
		client.OIDCGrantLimits = limits
		return ValidateOIDCClients([]OIDCClient{client}, OIDCURLPolicy{})
	}
	for _, limits := range []OIDCGrantLimits{{}, {6, 6}, {240, 1440}, {10080, 525600}, {0, 60}, {6, 0}} {
		if err := validate(limits); err != nil {
			t.Errorf("rejected %+v: %v", limits, err)
		}
	}
	for _, limits := range []OIDCGrantLimits{{-1, 0}, {5, 0}, {0, -1}, {0, 5}, {10081, 0}, {0, 525601}} {
		if validate(limits) == nil {
			t.Errorf("accepted %+v", limits)
		}
	}
	client.ClientCredentials, client.RedirectURIs = true, nil
	if validate(OIDCGrantLimits{GrantIdleMinutes: 240}) == nil {
		t.Fatal("machine-only client accepted interactive grant limits")
	}
}

func TestBackchannelLogoutRegistration(t *testing.T) {
	client := OIDCClient{ID: "019535d9-3df7-49fb-b466-fa907fa17f9b", SubjectKind: "member", SecretSHA256: strings.Repeat("a", 64),
		RedirectURIs: []string{"https://app.example.test/callback"}, BackchannelLogoutSessionRequired: true}
	validate := func() error {
		return ValidateOIDCClients([]OIDCClient{client}, OIDCURLPolicy{AllowLoopbackHTTPForOtherURLs: true, AllowLoopbackHTTPRegistration: true})
	}
	for _, uri := range []string{"", "/logout", "http://app.example.test/logout", "http://127.0.0.1/logout",
		"https://[::1]/logout", "https://[rp.example.test]/logout", "https://127.0.0.1/logout", "https://app.localhost/logout", "https://intranet/logout",
		"https://a@rp.example.test/logout", "https://rp.example.test:0/logout", "https://rp.example.test/logout#",
		"https://*.example.test/logout", "https://rp.example.test/logout?logout_token=x"} {
		client.BackchannelLogoutURI = uri
		if validate() == nil {
			t.Errorf("accepted destination %q", uri)
		}
	}
	client.BackchannelLogoutURI = "https://rp.example.test:8443/logout?tenant=test"
	if err := validate(); err != nil {
		t.Fatal(err)
	}
	client.ClientCredentials, client.RedirectURIs = true, nil
	if validate() == nil {
		t.Fatal("machine-only client registered a logout endpoint")
	}
}

func TestLoopbackLoginRegistration(t *testing.T) {
	client := OIDCClient{ID: "019535d9-3df7-49fb-b466-fa907fa17f9b", SubjectKind: "member", SecretSHA256: strings.Repeat("a", 64)}
	loginOnly := OIDCURLPolicy{AllowLoopbackHTTPRegistration: true}
	otherOnly := OIDCURLPolicy{AllowLoopbackHTTPForOtherURLs: true}
	for _, host := range []string{"127.0.0.1", "127.0.0.2", "127.255.255.255", "[::1]", "localhost", "app.localhost", "A.b.LOCALHOST"} {
		uri := "http://" + host + ":8080/callback"
		client.RedirectURIs = []string{uri}
		if err := ValidateOIDCClients([]OIDCClient{client}, loginOnly); err != nil {
			t.Errorf("register %s: %v", uri, err)
		}
		if ValidateOIDCClients([]OIDCClient{client}, otherOnly) == nil {
			t.Errorf("issuer policy admitted %s", uri)
		}
		for _, field := range []string{"account return", "logout", "evidence"} {
			copy := client
			switch field {
			case "account return":
				copy.AccountReturnURIs = []string{uri}
			case "logout":
				copy.PostLogoutRedirectURIs = []string{uri}
			case "evidence":
				copy.EvidenceScope, copy.EvidenceAudience = "identity", uri
			}
			if ValidateOIDCClients([]OIDCClient{copy}, loginOnly) == nil {
				t.Errorf("login policy admitted %s at %s", field, uri)
			}
		}
		if (ValidateLegacyOIDCClients([]OIDCClient{client}, true) == nil) != (host == "127.0.0.1") {
			t.Errorf("legacy registry changed for %s", uri)
		}
	}
	for _, host := range []string{"192.168.0.1", "[::2]", "127.example.test", "localhost.example", "arbitrary.test", "*.localhost", ".localhost", "a..localhost", "-a.localhost", "127.1", "0177.0.0.1", "2130706433", "[127.0.0.1]", "localhost:", "localhost:0", "localhost:65536", "user@localhost"} {
		client.RedirectURIs = []string{"http://" + host + "/cb"}
		if ValidateOIDCClients([]OIDCClient{client}, loginOnly) == nil {
			t.Errorf("accepted HTTP host %q", host)
		}
	}
}
