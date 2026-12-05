package identity

import (
	"strings"
	"testing"
)

func TestLoopbackLoginRegistration(t *testing.T) {
	client := OIDCClient{ID: "example", SubjectKind: "member", SecretSHA256: strings.Repeat("a", 64)}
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
