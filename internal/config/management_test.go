package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadManagement(t *testing.T) {
	root := t.TempDir()
	identityDir := filepath.Join(root, "issuer")
	const issuer = "https://login.example.test"
	if err := Initialize(identityDir, issuer, false, true); err != nil {
		t.Fatal(err)
	}
	installation, err := Load(identityDir)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "management")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "management.json")
	settings := Management{Issuer: issuer, OIDC: installation.OIDC, AuthenticationEventRetentionDays: 35,
		PublicKeysFile: "verification.pem", ProviderKey: installation.Secrets.ProviderKey,
		Origins: []string{"https://management.example.test:9443"}}
	write := func(value any) {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	copyKey := func(name string) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(identityDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, settings.PublicKeysFile), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	reject := func(reason string) {
		t.Helper()
		if _, _, err := LoadManagement(dir); err == nil {
			t.Errorf("accepted %s", reason)
		}
	}
	write(settings)
	reject("absent public keys")
	copyKey(installation.SigningKeyFile)
	reject("private signing key")
	copyKey(installation.PublicKeysFile)
	settings.DocumentationOrigin = "https://unknown.example.test"
	write(settings)
	reject("unlisted documentation origin")
	settings.DocumentationOrigin = settings.Origins[0]
	write(settings)
	got, hosts, err := LoadManagement(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.ManagementDocsHost != "management.example.test:9443" || got.SigningKey != nil || got.SAMLSigning != nil || got.Secrets != (Secrets{ProviderKey: settings.ProviderKey}) ||
		got.Issuer != issuer || got.OIDCURLPolicy() != installation.OIDCURLPolicy() || got.AuthenticationEventRetentionDays != 35 ||
		len(hosts) != 1 || hosts[0] != "management.example.test:9443" || got.PublicKeys[installation.KeyID] == nil {
		t.Fatal("management configuration changed service policy or key ownership")
	}
	write(installation.Installation)
	reject("issuer installation")
	settings.DocumentationOrigin = ""
	for _, origins := range [][]string{nil, {issuer}, {issuer + ":443"}, {"http://other.example.test"}, {"https://other.example.test/api"}, {"https://other.example.test?query"}, {"https://*.example.test"}} {
		invalid := settings
		invalid.Origins = origins
		write(invalid)
		reject("unsafe origin")
	}
	for name, mutate := range map[string]func(*Management){
		"issuer path":     func(m *Management) { m.Issuer += "/other" },
		"provider key":    func(m *Management) { m.ProviderKey = "invalid" },
		"retention":       func(m *Management) { m.AuthenticationEventRetentionDays = -1 },
		"public key path": func(m *Management) { m.PublicKeysFile = "../issuer/public-keys.pem" },
	} {
		invalid := settings
		mutate(&invalid)
		write(invalid)
		reject(name)
	}
}
