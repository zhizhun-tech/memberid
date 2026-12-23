package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoginTimeoutConfiguration(t *testing.T) {
	dir := t.TempDir()
	read := func(fields string) (Installation, error) {
		t.Helper()
		raw := `{"issuer":"https://id.example.test","signingKeyFile":"key","publicKeysFile":"public","secretsFile":"secrets","loginTimeoutMinutes":{` + fields + "}}"
		if err := os.WriteFile(filepath.Join(dir, "memberid.json"), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		c, err := ReadInstallation(dir)
		if err == nil {
			err = c.Validate()
		}
		return c, err
	}
	c, err := read("")
	want := LoginTimeoutMinutes{CLI: 30, Browser: 30, SMS: 10, DingTalk: 30, Feishu: 30, AuthorizationCode: 10}
	if err != nil || c.LoginTimeoutMinutes.WithDefaults() != want {
		t.Fatal("login defaults", c.LoginTimeoutMinutes, err)
	}
	c, err = read(`"cli":15,"browser":60,"sms":4,"dingTalk":25,"feishu":0,"authorizationCode":1`)
	want = LoginTimeoutMinutes{CLI: 15, Browser: 60, SMS: 4, DingTalk: 25, Feishu: 30, AuthorizationCode: 1}
	if err != nil || c.LoginTimeoutMinutes.WithDefaults() != want {
		t.Fatal("login overrides", c.LoginTimeoutMinutes, err)
	}
	for _, bad := range []string{`"cli":-1`, `"browser":61`, `"sms":11`, `"dingTalk":61`, `"feishu":-1`, `"authorizationCode":11`, `"sms":1.5`, `"unknown":2`} {
		if _, err := read(bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
