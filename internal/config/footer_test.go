package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInstallationFooter(t *testing.T) {
	dir := t.TempDir()
	read := func(fragment string) (Installation, error) {
		t.Helper()
		data := `{"issuer":"http://127.0.0.1:8080","issuerValidation":{"allowLoopbackHttp":true},
			"signingKeyFile":"key.pem","publicKeysFile":"public.pem","secretsFile":"secrets.json"` + fragment + `}`
		if err := os.WriteFile(filepath.Join(dir, "memberid.json"), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		settings, err := ReadInstallation(dir)
		if err != nil {
			return Installation{}, err
		}
		return settings, settings.Validate()
	}
	for _, fragment := range []string{"", `,"footer":{}`, `,"footer":{"items":[]}`} {
		if settings, err := read(fragment); err != nil || len(settings.Footer.Items) != 0 {
			t.Errorf("empty footer %q: %v", fragment, err)
		}
	}
	settings, err := read(`,"footer":{"items":[{"text":"© Example"},{"text":"Policy","url":"https://example.invalid:8443/path?a=1&b=2#terms"}]}`)
	items := settings.Footer.Items
	if err != nil || len(items) != 2 || items[0].Text != "© Example" || items[0].URL != nil ||
		items[1].Text != "Policy" || items[1].URL == nil || *items[1].URL != "https://example.invalid:8443/path?a=1&b=2#terms" {
		t.Fatal("configured footer lost order or content", err)
	}
	for _, item := range []string{
		`{}`, `{"text":""}`, `{"text":" \t　"}`, `{"text":"Example","html":"<b>Example</b>"}`,
		`{"text":"Example","style":"color:red"}`, `{"text":"Example","onclick":"run()"}`,
	} {
		if _, err := read(`,"footer":{"items":[{"text":"valid"},` + item + `]}`); err == nil {
			t.Errorf("accepted invalid item %s", item)
		}
	}
	for _, target := range []string{
		"", " ", "/help", "//example.invalid", "javascript:void(0)", "http://127.0.0.1/",
		"https:help", "https:///help", "https://user@example.invalid", "https://:443",
		"https://example.invalid:65536", "https://example.invalid:", "https://[invalid]",
		"https://example.invalid/bad path", "https://example.invalid/%zz", "https://example.invalid/?p=%",
	} {
		settings.Footer.Items[1].URL = &target
		if settings.Validate() == nil {
			t.Errorf("accepted invalid footer URL %q", target)
		}
	}
}
