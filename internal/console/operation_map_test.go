package console

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/managementapi"
)

func TestManagementProbeRequiresBearer(t *testing.T) {
	handler := managementapi.BearerHandler(&identity.ManagementService{}, &config.Loaded{},
		func(context.Context, string) (identity.Principal, error) {
			return identity.Principal{}, nil
		})
	for header, want := range map[string]int{"": http.StatusUnauthorized, "Bearer synthetic": http.StatusOK} {
		request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		if header != "" {
			request.Header.Set("Authorization", header)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != want {
			t.Errorf("GET /healthz with authorization=%t: got %d, want %d", header != "", response.Code, want)
		}
	}
}

type recordingMux struct {
	*http.ServeMux
	patterns map[string]bool
}

func (m recordingMux) Handle(pattern string, handler http.Handler) {
	m.ServeMux.Handle(pattern, handler)
	m.patterns[pattern] = true
}

func (m recordingMux) HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request)) {
	m.Handle(pattern, http.HandlerFunc(handler))
}

func TestManagementOperationMap(t *testing.T) {
	installation := &config.Loaded{}
	service := &identity.ManagementService{}
	portal := recordingMux{http.NewServeMux(), map[string]bool{}}
	bearer := recordingMux{http.NewServeMux(), map[string]bool{}}
	versioned := recordingMux{http.NewServeMux(), bearer.patterns}
	(&Service{management: service}).registerRoutes(portal, installation)
	managementapi.RegisterBearerRoutes(bearer, versioned, service, installation)
	if !bearer.patterns["/"] {
		t.Fatal("missing versioned router mount")
	}
	delete(bearer.patterns, "/")

	data, err := os.ReadFile("../../docs/management.openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(data, &spec); err != nil {
		t.Fatal(err)
	}
	documented := map[string]string{}
	for path, methods := range spec.Paths {
		for method, raw := range methods {
			switch method {
			case "get", "put", "post", "patch", "delete", "head", "options", "trace":
				var operation struct {
					ID string `json:"operationId"`
				}
				if err := json.Unmarshal(raw, &operation); err != nil {
					t.Fatal(err)
				}
				documented[strings.ToUpper(method)+" "+path] = operation.ID
			}
		}
	}

	data, err = os.ReadFile("../../docs/management-operation-map.md")
	if err != nil {
		t.Fatal(err)
	}
	// Consume every registration and OpenAPI operation exactly once. Keep
	// differences explicit, including schema paths that match only one kind.
	consume := func(listener string, patterns map[string]bool, pattern string) {
		if !patterns[pattern] {
			t.Errorf("%s: duplicate or unregistered entry %s", listener, pattern)
		}
		delete(patterns, pattern)
	}
	expand := strings.NewReplacer("/M", "/organizations/{organizationId}/members/{memberId}", "/O", "/organizations/{organizationId}")
	targets := map[string]string{}
	ids := map[string]string{}
	for line := range strings.Lines(string(data)) {
		fields := strings.Split(strings.TrimSpace(line), "|")
		if len(fields) != 8 {
			continue
		}
		for i := range fields {
			fields[i] = strings.Trim(strings.TrimSpace(fields[i]), "`")
		}
		source, request, coverage, target, id, owner := fields[1], fields[2], fields[3], fields[4], fields[5], fields[6]
		method, path, _ := strings.Cut(request, " ")
		route := func(prefix string) string { return method + " " + prefix + expand.Replace(path) }
		switch source {
		case "api", "both":
			consume("portal", portal.patterns, route("/api"))
			consume("bearer", bearer.patterns, route("/api"))
			if source == "both" {
				consume("bearer", bearer.patterns, route("/v1"))
			}
		case "v1":
			consume("bearer", bearer.patterns, route("/v1"))
		case "web":
			consume("portal", portal.patterns, request)
		case "probe":
			consume("bearer", bearer.patterns, request)
		default:
			continue
		}

		if id == "" || target == "" || !strings.HasPrefix(owner, "#") {
			t.Errorf("missing destination, ID or owner: %s", line)
		}
		if !strings.Contains(target, " ") {
			target += " " + strings.Replace(request, " /api/", " /", 1)
		}
		if prev, ok := targets[target]; ok && prev != id {
			t.Errorf("%s has conflicting IDs %s and %s", target, prev, id)
		}
		if prev, ok := ids[id]; ok && prev != target {
			t.Errorf("%s maps to both %s and %s", id, prev, target)
		}
		targets[target], ids[id] = id, target

		var key string
		switch coverage {
		case "-":
			continue
		case "api", "v1":
			key = route("/" + coverage)
		case "probe":
			key = request
		case "v1-client":
			key = strings.Replace(route("/v1"), "{applicationId}", "{clientId}", 1)
		case "v1-SP":
			key = strings.Replace(route("/v1"), "{applicationId}", "{serviceProviderId}", 1)
		case "api-feishu":
			key = strings.Replace(route("/api"), "{kind}", "feishu", 1)
			id = "checkFeishuDirectory"
		default:
			t.Errorf("unknown spec coverage %q on %s", coverage, request)
			continue
		}
		if got, ok := documented[key]; !ok || got != id {
			t.Errorf("OpenAPI: expected %s for %s, got %q", id, key, got)
		}
		delete(documented, key)
	}
	for pattern := range bearer.patterns {
		t.Errorf("unmapped bearer route %s", pattern)
	}
	for pattern := range portal.patterns {
		t.Errorf("unmapped portal route %s", pattern)
	}
	for pattern, id := range documented {
		t.Errorf("unmapped OpenAPI operation %s (%s)", pattern, id)
	}
}
