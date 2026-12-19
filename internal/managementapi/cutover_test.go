package managementapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

// Exercise the actual listener with and without a bearer. An unauthenticated
// challenge alone cannot tell an unsupported route from a supported one.
func TestRetiredManagementRoutes(t *testing.T) {
	handler := BearerHandler(&identity.ManagementService{}, &config.Loaded{}, func(context.Context, string) (identity.Principal, error) {
		return identity.Principal{}, nil
	})
	check := func(method, path string, status int) {
		t.Helper()
		for _, auth := range []bool{false, true} {
			req := httptest.NewRequest(method, path, nil)
			want := http.StatusUnauthorized
			if auth {
				req.Header.Set("Authorization", "Bearer fixture")
				want = status
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Code != want || !auth && w.Header().Get("WWW-Authenticate") == "" {
				t.Errorf("%s %s authenticated=%t: got %d, want %d", method, path, auth, w.Code, want)
			}
		}
	}
	check("GET", "/healthz", http.StatusOK)
	data, err := os.ReadFile("../../docs/management-operation-map.md")
	if err != nil {
		t.Fatal(err)
	}
	expand := strings.NewReplacer("/M", "/organizations/org/members/member", "/O", "/organizations/org")
	retired := map[string]bool{}
	for line := range strings.Lines(string(data)) {
		fields := strings.Split(strings.TrimSpace(line), "|")
		if len(fields) != 8 {
			continue
		}
		method, path, ok := strings.Cut(strings.Trim(strings.TrimSpace(fields[2]), "`"), " ")
		if !ok {
			continue
		}
		var prefixes []string
		switch strings.TrimSpace(fields[1]) {
		case "both":
			prefixes = []string{"/api", "/v1"}
		case "api":
			prefixes = []string{"/api"}
		case "v1":
			prefixes = []string{"/v1"}
		case "web":
			prefixes = []string{""}
		default:
			continue
		}
		for _, prefix := range prefixes {
			route := prefix + expand.Replace(path)
			retired[method+" "+route] = true
			check(method, route, http.StatusNotFound)
		}
	}
	if len(retired) != 196 {
		t.Fatalf("incomplete migration inventory: %d operations", len(retired))
	}
}
