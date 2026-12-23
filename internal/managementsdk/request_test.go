package managementsdk

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
)

func TestContractRequests(t *testing.T) {
	// Compare the independently loaded source with the generated matcher.
	data, err := os.ReadFile("../contracts/management.json")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]json.RawMessage
	}
	if err = json.Unmarshal(data, &spec); err != nil || len(spec.Paths) == 0 {
		t.Fatal("empty management contract", err)
	}
	c := testClient(t, serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture-bearer" {
			t.Error("missing access token")
		}
		w.WriteHeader(204)
	}))
	variable := regexp.MustCompile(`\{[^}]+\}`)
	for route, operations := range spec.Paths {
		for verb := range operations {
			path := variable.ReplaceAllString(strings.ReplaceAll(route, "{kind}", "feishu"), first)
			r, err := c.Request(t.Context(), strings.ToUpper(verb), path, nil, "")
			if err != nil {
				t.Fatalf("%s %s: %v", verb, route, err)
			}
			r.Body.Close()
		}
	}
}

func TestResourceRequestLimits(t *testing.T) {
	c := testClient(t, serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(204)
	}))
	root := "/api/v1/organizations/" + first + "/api-resources"
	for _, test := range []struct {
		method, route string
		limit         int
	}{
		{"POST", root, 256 << 10},
		{"PATCH", root + "/" + first, 256 << 10},
		{"POST", root + "/" + first + "/lifecycle", 32 << 10},
	} {
		body := "{}" + strings.Repeat(" ", test.limit-2)
		r, err := c.Request(t.Context(), test.method, test.route, strings.NewReader(body), "")
		if err != nil {
			t.Fatal(test.route, err)
		}
		r.Body.Close()
		if _, err := c.Request(t.Context(), test.method, test.route, strings.NewReader(body+" "), ""); !errors.Is(err, ErrRequest) {
			t.Fatal("expected body limit", test.route, err)
		}
	}
}

func TestRejectUndocumentedRequestAndRedirect(t *testing.T) {
	var tokens, escaped atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { escaped.Add(1) }))
	defer other.Close()
	config := serve(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, 307)
	})
	config.RootCAs.AddCert(other.Certificate())
	config.AccessToken = func(context.Context) (string, error) { tokens.Add(1); return "example", nil }
	c := testClient(t, config)
	for _, arg := range []struct{ method, path, body, confirm string }{
		{"GET", "https://other.example.test/api/v1/me", "", ""},
		{"GET", "//other.example.test/api/v1/me", "", ""},
		{"GET", "/v1/organizations", "", ""},
		{"GET", "/api/v1/../v1/me", "", ""},
		{"GET", "/api/v1/organizations/%2f..", "", ""},
		{"GET", "/api/v1/me?invalid=%G", "", ""},
		{"GET", "/api/v1/me#fragment", "", ""},
		{"GET", "/api/v1/undocumented", "", ""},
		{"GET", "/api/v1/me", "{}", ""},
		{"GET", "/api/v1/me", "", "accidental"},
		{"GET", "/scim/v2/Users", "", ""},
		{"POST", "/api/v1/organizations", "{", ""},
		{"HEAD", "/api/v1/me", "", ""},
		{"POST", "/api/v1/me", "", ""},
	} {
		var input io.Reader
		if arg.body != "" {
			input = strings.NewReader(arg.body)
		}
		if _, err := c.Request(t.Context(), arg.method, arg.path, input, arg.confirm); !errors.Is(err, ErrRequest) {
			t.Fatal("expected invalid request", arg, err)
		}
	}
	if tokens.Load() != 0 {
		t.Fatal("requested a credential for an invalid path")
	}
	_, err := c.Request(t.Context(), "GET", "/api/v1/me", nil, "")
	if failure, ok := errors.AsType[*HTTPError](err); !ok || failure.StatusCode != 307 || tokens.Load() != 1 || escaped.Load() != 0 {
		t.Fatal("followed a foreign redirect", err)
	}
}
