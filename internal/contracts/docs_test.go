//go:build contracts

package contracts_test

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/contracts"
)

func TestLocalDocumentation(t *testing.T) {
	mux := http.NewServeMux()
	if err := contracts.Management.RegisterDocs(mux, nil); err == nil {
		t.Fatal("missing policy accepted")
	}
	surfaces := []contracts.Surface{contracts.Management, contracts.SCIM, contracts.BFF}
	for _, s := range surfaces {
		err := s.RegisterDocs(mux, func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Test-Surface") != string(s) {
					w.WriteHeader(403)
					return
				}
				next.ServeHTTP(w, r)
			})
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	server := httptest.NewServer(mux)
	defer server.Close()
	get := func(s contracts.Surface, file, policy string, status int) []byte {
		t.Helper()
		req, err := http.NewRequest("GET", server.URL+s.Prefix()+"/docs/"+file, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Test-Surface", policy)
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != status {
			t.Fatal(s, file, resp.StatusCode, err)
		}
		if status == 200 && (len(data) == 0 || resp.Header.Get("Cache-Control") != "no-store" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "connect-src 'self'")) {
			t.Fatal(s, file, resp.Header)
		}
		return data
	}
	for i, s := range surfaces {
		for _, file := range []string{"", "init.js", "swagger-ui.css", "swagger-ui-bundle.js", "openapi.json", "NOTICES.txt"} {
			get(s, file, "", 403)
			get(s, file, string(surfaces[(i+1)%len(surfaces)]), 403)
			data := get(s, file, string(s), 200)
			switch file {
			case "":
				for _, name := range []string{"./init.js", "./swagger-ui.css", "./swagger-ui-bundle.js", "./openapi.json", "./NOTICES.txt"} {
					if !bytes.Contains(data, []byte(name)) {
						t.Fatal("missing local asset", name)
					}
				}
				if bytes.Contains(data, []byte("://")) {
					t.Fatal("external asset")
				}
			case "openapi.json":
				want, err := s.Document()
				if err != nil || !bytes.Equal(data, want) {
					t.Fatal("wrong specification", err)
				}
			case "NOTICES.txt":
				for _, notice := range []string{"SmartBear", "Apache License", "MIT License", "Fair Oaks Labs"} {
					if !bytes.Contains(data, []byte(notice)) {
						t.Fatal("missing notice", notice)
					}
				}
			case "init.js":
				for _, setting := range []string{`url: "./openapi.json"`, "validatorUrl: null", "queryConfigEnabled: false", "persistAuthorization: false", "supportedSubmitMethods: []"} {
					if !bytes.Contains(data, []byte(setting)) {
						t.Fatal("missing setting", setting)
					}
				}
			}
		}
		get(s, "oauth2-redirect.html", string(s), 404)
	}
}

func TestSwaggerBrowser(t *testing.T) {
	browser := os.Getenv("MEMBERID_TEST_BROWSER")
	if browser == "" {
		t.Skip("set MEMBERID_TEST_BROWSER to a Chromium executable")
	}
	for surface, operations := range map[contracts.Surface][]string{
		contracts.Management: {"getCurrentAdministrator", "listDirectoryGrants", "getDirectoryGrant", "replaceDirectoryGrant", "resolveDirectoryGrantMigration"},
		contracts.SCIM:       {"getServiceProviderConfig", "listSchemas", "getSchema", "listResourceTypes", "getResourceType", "getUser", "listUsers", "searchUsers", "getDirectoryGroup", "listDirectoryGroups", "searchDirectoryGroups", "getEnrolledOrganization", "listEnrolledOrganizations", "searchEnrolledOrganizations"},
		contracts.BFF:        {"getSession"},
	} {
		t.Run(string(surface), func(t *testing.T) {
			mux := http.NewServeMux()
			if err := surface.RegisterDocs(mux, func(h http.Handler) http.Handler { return h }); err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(mux)
			defer server.Close()
			args := []string{"../../contracts/browser.mjs", browser, t.TempDir(), server.URL + surface.Prefix() + "/docs/"}
			cmd := exec.CommandContext(t.Context(), "node", append(args, operations...)...)
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v\n%s", err, output)
			}
		})
	}
}
