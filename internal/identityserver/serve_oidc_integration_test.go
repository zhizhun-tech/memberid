//go:build integration

package identityserver_test

import (
	"io"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/identityserver"
	"github.com/zhizhun-tech/memberid/internal/operatorcli"
	"github.com/zhizhun-tech/memberid/internal/testdb"
)

func TestOIDCStartsWithoutPhoneCredentials(t *testing.T) {
	databaseURL := testdb.Create(t)
	if err := identity.Initialize(t.Context(), databaseURL); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MEMBERID_DATABASE_URL", databaseURL)
	t.Setenv("MEMBERID_PHONE_ENABLED", "false")
	t.Setenv("MEMBERID_DINGTALK_ENABLED", "true")
	t.Setenv("MEMBERID_FEISHU_ENABLED", "false")
	for _, key := range []string{"MEMBERID_SMS_ACCESS_KEY_ID", "MEMBERID_SMS_ACCESS_KEY_SECRET", "MEMBERID_SMS_SIGN_NAME", "MEMBERID_SMS_TEMPLATE_CODE"} {
		t.Setenv(key, "")
	}
	directory := filepath.Join(t.TempDir(), "installation")
	if err := config.Initialize(directory, "https://login.example.invalid", false, false); err != nil {
		t.Fatal(err)
	}
	if err := operatorcli.Run(t.Context(), []string{"client", "add", "--directory", directory, "--name", "example-web", "--redirect", "https://app.example.invalid/callback"}, io.Discard, io.Discard, "test"); err != nil {
		t.Fatal(err)
	}
	owner, err := identity.Open(t.Context(), databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(owner.Close)
	issuer, _ := testdb.RuntimeRoles(t, databaseURL, owner.Database())
	if issuer == "" {
		t.Skip("requires disposable PostgreSQL with CREATEROLE")
	}
	t.Setenv("MEMBERID_DATABASE_URL", issuer)
	handler, closeStore, err := identityserver.Open(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	defer closeStore()
	request := httptest.NewRequest("GET", "https://login.example.invalid/.well-known/openid-configuration", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 {
		t.Fatal("DingTalk-only provider did not serve discovery")
	}
	t.Setenv("MEMBERID_DINGTALK_ENABLED", "invalid")
	if _, closeStore, err := identityserver.Open(t.Context(), directory); err == nil {
		closeStore()
		t.Fatal("invalid provider switch accepted")
	}
	t.Setenv("MEMBERID_DINGTALK_ENABLED", "false")
	handler, stopLocalOnly, err := identityserver.Open(t.Context(), directory)
	if err != nil {
		t.Fatal("first-time setup must start without external authentication providers", err)
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	stopLocalOnly()
	if response.Code != 200 {
		t.Fatal("local-only installation did not serve discovery")
	}
	t.Setenv("MEMBERID_FEISHU_ENABLED", "invalid")
	if _, closeStore, err := identityserver.Open(t.Context(), directory); err == nil {
		closeStore()
		t.Fatal("invalid Feishu switch accepted")
	}
	t.Setenv("MEMBERID_FEISHU_ENABLED", "true")
	handler, stopFeishu, err := identityserver.Open(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	defer stopFeishu()
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 {
		t.Fatal("Feishu-only provider did not serve discovery")
	}

}
