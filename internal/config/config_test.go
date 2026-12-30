package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestInstallationDoesNotOverwrite(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "installation")
	if err := Initialize(directory, "https://login.example.invalid", false, false); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(directory)
	if err != nil || loaded.SigningKey.N.BitLen() != 3072 {
		t.Fatalf("installation load: %v", err)
	}
	before, err := os.ReadFile(filepath.Join(directory, "signing-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if err := Initialize(directory, "https://replacement.example.invalid", false, false); err == nil {
		t.Fatal("overwrote existing installation")
	}
	after, err := os.ReadFile(filepath.Join(directory, "signing-key.pem"))
	if err != nil || string(before) != string(after) {
		t.Fatal("refused initialization changed a key")
	}
	if _, err := os.Stat(filepath.Join(directory, "management-secret")); !os.IsNotExist(err) {
		t.Fatal("new installation created a shared management credential", err)
	}
	if runtime.GOOS != "windows" {
		for _, file := range []string{"signing-key.pem", "secrets.json"} {
			info, err := os.Stat(filepath.Join(directory, file))
			if err != nil || info.Mode().Perm() != 0600 {
				t.Fatalf("unprotected file %s: %v", file, err)
			}
		}
	}
}

func TestClientPolicy(t *testing.T) {
	client := Client{ID: "019535d9-3df7-49fb-b466-fa907fa17f9b", SubjectKind: "member", SecretSHA256: SecretHash(RandomSecret()), RedirectURIs: []string{"https://app.example.invalid/callback"}}
	if err := identity.ValidateOIDCClients([]Client{client}, identity.OIDCURLPolicy{}); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		modify func(*Client)
	}{
		{"plain HTTP", func(c *Client) { c.RedirectURIs = []string{"http://app.example.invalid/callback"} }},
		{"loopback disabled", func(c *Client) { c.RedirectURIs = []string{"http://127.0.0.1:8080/callback"} }},
		{"wildcard", func(c *Client) { c.RedirectURIs = []string{"https://*.example.invalid/callback"} }},
		{"fragment", func(c *Client) { c.RedirectURIs = []string{"https://app.example.invalid/callback#"} }},
		{"userinfo", func(c *Client) { c.RedirectURIs = []string{"https://account@app.example.invalid/callback"} }},
		{"no callback", func(c *Client) { c.RedirectURIs = nil }},
		{"same callback twice", func(c *Client) { c.RedirectURIs = append(c.RedirectURIs, c.RedirectURIs[0]) }},
		{"public client", func(c *Client) { c.SecretSHA256 = "" }},
		{"foreign subject", func(c *Client) { c.SubjectKind = "user" }},
		{"unrestricted factor", func(c *Client) { c.SubjectKind = "factor" }},
		{"incomplete evidence", func(c *Client) { c.EvidenceScope = "identity" }},
		{"standard scope override", func(c *Client) { c.EvidenceScope = "openid"; c.EvidenceAudience = "https://api.example.invalid" }},
		{"unsafe logout", func(c *Client) { c.PostLogoutRedirectURIs = []string{"//app.example.invalid/logout"} }},
		{"unsafe account return", func(c *Client) { c.AccountReturnURIs = []string{"javascript:alert(1)"} }},
		{"invalid organization", func(c *Client) { c.OrganizationID = "organization" }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			copy := client
			test.modify(&copy)
			if identity.ValidateOIDCClients([]Client{copy}, identity.OIDCURLPolicy{}) == nil {
				t.Fatal("accepted invalid client policy")
			}
		})
	}
	if identity.ValidateOIDCClients([]Client{client, client}, identity.OIDCURLPolicy{}) == nil {
		t.Fatal("accepted duplicate clients")
	}
	client.RedirectURIs = []string{"http://127.0.0.1:8080/callback"}
	if err := identity.ValidateOIDCClients([]Client{client}, identity.OIDCURLPolicy{AllowLoopbackHTTPRegistration: true}); err != nil {
		t.Fatal(err)
	}
	client.SubjectKind = "factor"
	client.EvidenceAudience = "https://api.example.invalid/identity"
	for _, scope := range []string{"identity", "member:evidence", "member.evidence"} {
		client.EvidenceScope = scope
		if err := identity.ValidateOIDCClients([]Client{client}, identity.OIDCURLPolicy{AllowLoopbackHTTPRegistration: true}); err != nil {
			t.Fatalf("scope %q: %v", scope, err)
		}
	}
	for _, scope := range []string{"organization.read", "memberid.organization"} {
		client.EvidenceScope = scope
		if identity.ValidateOIDCClients([]Client{client}, identity.OIDCURLPolicy{AllowLoopbackHTTPRegistration: true}) == nil {
			t.Fatalf("accepted reserved scope %q", scope)
		}
	}
}

func TestReadLoopbackSettings(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		json                          string
		issuer, registration, invalid bool
	}{
		{`{}`, false, false, false},
		{`{"allowLoopbackHttp":false}`, false, false, false},
		{`{"allowLoopbackHttp":true}`, true, true, false},
		{`{"issuerValidation":{"allowLoopbackHttp":true}}`, true, false, false},
		{`{"oidc":{"loginRedirectUris":{"allowLoopbackHttpRegistration":true}}}`, false, true, false},
		{`{"allowLoopbackHttp":true,"issuerValidation":{"allowLoopbackHttp":false}}`, false, false, true},
		{`{"allowLoopbackHttp":false,"oidc":{}}`, false, false, true},
		{`{"oidc":{"loginRedirectUris":{"unknown":true}}}`, false, false, true},
	} {
		if err := os.WriteFile(filepath.Join(dir, "memberid.json"), []byte(tc.json), 0600); err != nil {
			t.Fatal(err)
		}
		settings, err := ReadInstallation(dir)
		if (err != nil) != tc.invalid || settings.IssuerValidation.AllowLoopbackHTTP != tc.issuer || settings.OIDC.LoginRedirectURIs.AllowLoopbackHTTPRegistration != tc.registration {
			t.Errorf("unexpected settings for %s: %+v, %v", tc.json, settings, err)
		}
	}
}

func TestConsoleIssuerCAFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "console.json")
	if err := os.WriteFile(file, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	settings, err := ReadConsoleSettings(dir)
	if err != nil {
		t.Fatal(err)
	}
	if roots, err := settings.LoadIssuerCA(); err != nil || roots != nil {
		t.Fatal("omitted issuer CA must use system roots", err)
	}
	for _, name := range []string{".", "..", "../ca.pem", "tls/ca.pem", `tls\\ca.pem`, "C:ca.pem"} {
		data := `{"issuerCaFile":"` + name + `"}`
		if err := os.WriteFile(file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadConsoleSettings(dir); err == nil {
			t.Errorf("accepted nonlocal certificate filename %q", name)
		}
	}
}

func TestDirectoryDelivery(t *testing.T) {
	settings := Installation{Issuer: "https://login.example.invalid", SigningKeyFile: "private.pem", PublicKeysFile: "public.pem", SecretsFile: "secrets.json"}
	for _, mode := range []string{"", "persistentConnection", "webhook", "both", "stream"} {
		settings.DirectoryEvents.Delivery = mode
		if (settings.Validate() == nil) != (mode == "" || mode == "persistentConnection" || mode == "webhook") || settings.DirectoryEvents.Webhook() != (mode == "webhook") {
			t.Errorf("mode %q", mode)
		}
	}
	settings.DirectoryEvents.Delivery = "webhook"
	settings.IssuerValidation.AllowLoopbackHTTP = true
	settings.Issuer = "http://localhost:9000"
	if settings.Validate() == nil {
		t.Error("allowed cleartext webhook")
	}
}

func TestIssuerAndFileBoundaries(t *testing.T) {
	value := Installation{Issuer: "https://login.example.invalid", SigningKeyFile: "private.pem", PublicKeysFile: "public.pem", SecretsFile: "secrets.json", ClientsFile: "clients.json"}
	value.OIDC.LoginRedirectURIs.AllowLoopbackHTTPRegistration = true
	for _, guide := range []string{"http://docs.example.test/", "file:///docs", "https://admin@docs.example.test/", "https://docs.example.test/?private", "https://docs.example.test/#secret"} {
		copy := value
		copy.ServiceDocumentation = guide
		if copy.Validate() == nil {
			t.Fatal("invalid service documentation URL accepted")
		}
	}
	value.ServiceDocumentation = "https://docs.example.test/0.16.0/api/"
	for _, issuer := range []string{"http://localhost:8080", "http://127.0.0.1:8080", "https://login.example.invalid/", "https://login.example.invalid?", "https://login.example.invalid/#", "https://login.example.invalid:0", "https://login.example.invalid:65536"} {
		copy := value
		copy.Issuer = issuer
		if copy.Validate() == nil {
			t.Fatalf("accepted invalid issuer %q", issuer)
		}
	}
	for _, reference := range []string{"../private.pem", "/private.pem", `C:\private.pem`, "..", ""} {
		copy := value
		copy.SigningKeyFile = reference
		if copy.Validate() == nil {
			t.Fatal("accepted nonlocal file reference")
		}
	}
	value.Issuer = "http://127.0.0.1:8080"
	value.IssuerValidation.AllowLoopbackHTTP = true
	for _, host := range []string{"127.0.0.2", "[::1]", "localhost", "app.localhost"} {
		copy := value
		copy.Issuer = "http://" + host
		if copy.Validate() == nil {
			t.Errorf("accepted HTTP issuer at %s", host)
		}
	}
	if err := value.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestInvalidConfigurationIsRedacted(t *testing.T) {
	directory := t.TempDir()
	file := filepath.Join(directory, "settings.json")
	sensitive := RandomSecret()
	if err := os.WriteFile(file, []byte(`{"unknown":"`+sensitive+`"}`), 0600); err != nil {
		t.Fatal(err)
	}
	var target Installation
	err := ReadJSON(file, &target)
	if err == nil || strings.Contains(err.Error(), sensitive) {
		t.Fatal("invalid configuration was accepted or disclosed")
	}
}

func TestSigningMaterialValidation(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "installation")
	if err := Initialize(directory, "https://login.example.invalid", false, false); err != nil {
		t.Fatal(err)
	}
	publicPath := filepath.Join(directory, "public-keys.pem")
	public, err := os.ReadFile(publicPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, content := range [][]byte{nil, []byte("invalid"), append(append([]byte{}, public...), public...)} {
		if err := os.WriteFile(publicPath, content, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(directory); err == nil {
			t.Fatal("accepted missing, invalid, or duplicate public material")
		}
	}
	if err := os.WriteFile(publicPath, public, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "signing-key.pem"), public, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(directory); err == nil {
		t.Fatal("accepted public material as a signing key")
	}
}
