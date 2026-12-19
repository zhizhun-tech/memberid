//go:build contracts

package contracts_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/contracts"
	"github.com/zhizhun-tech/memberid/internal/contracts/contracttest"
	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/management"
	"github.com/zhizhun-tech/memberid/internal/managementapi"
)

// Portal operations mirror the public method, relative path and operation ID.
// The three administrator context operations are deliberately mediated by
// the browser session instead of being exposed as raw management responses.
func TestManagementClientBoundary(t *testing.T) {
	operations := func(surface contracts.Surface) map[string]string {
		t.Helper()
		data, err := surface.Document()
		if err != nil {
			t.Fatal(err)
		}
		spec, err := openapi3.NewLoader().LoadFromData(data)
		if err != nil {
			t.Fatal(err)
		}
		routes := map[string]string{}
		for path, item := range spec.Paths.Map() {
			for method, op := range item.Operations() {
				if op.OperationID == "" || routes[op.OperationID] != "" {
					t.Fatalf("%s: missing or repeated operation ID at %s %s", surface, method, path)
				}
				routes[op.OperationID] = method + " " + path
			}
		}
		return routes
	}
	browser := operations(contracts.BFF)
	handler := managementapi.BearerHandler(&identity.ManagementService{}, &config.Loaded{},
		func(context.Context, string) (identity.Principal, error) {
			t.Fatal("a cookie reached the token verifier")
			return identity.Principal{}, nil
		})
	param := regexp.MustCompile(`\{[^}]+\}`)
	for id, route := range operations(contracts.Management) {
		method, path, _ := strings.Cut(route, " ")
		req := httptest.NewRequest(method, param.ReplaceAllString(path, org), nil)
		req.AddCookie(&http.Cookie{Name: "__Host-memberid-admin", Value: "synthetic"})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") == "" {
			t.Errorf("%s without bearer returned %d, want a 401 challenge", id, w.Code)
		}
		want := method + " /bff/v1" + strings.TrimPrefix(path, "/api/v1")
		switch id {
		case "getCurrentAdministrator":
			id, want = "getSession", "GET /bff/v1/session"
		case "listEligibleIdentities":
			id, want = "listIdentities", "GET /bff/v1/identities"
		case "checkIdentitySwitch":
			id, want = "switchIdentity", "POST /bff/v1/identity-switch"
		}
		if got := browser[id]; got != want {
			t.Errorf("BFF %s = %q, want %q", id, got, want)
		}
	}
}

func TestManagementContract(t *testing.T) {
	const issuer = "https://issuer.example.test"
	service := &identity.ManagementService{}
	mux := new(contracttest.Mux)
	installation := &config.Loaded{Installation: config.Installation{Issuer: issuer}}
	managementapi.RegisterV1(mux, service, installation)
	if err := mux.Check(t.Context(), contracts.Management); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(management.NewV1(&mux.ServeMux, func(context.Context, string) (identity.Principal, error) {
		return identity.Principal{}, identity.ErrManagementVerificationUnavailable
	}))
	defer server.Close()
	c, err := api.NewClientWithResponses(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	params := &api.GetCurrentAdministratorParams{XRequestID: new(requestID)}
	denied, err := c.GetCurrentAdministratorWithResponse(t.Context(), params)
	if err != nil || denied.ApplicationProblemJSON401 == nil || denied.ApplicationProblemJSON401.RequestID != requestID ||
		denied.HTTPResponse.Header.Get("WWW-Authenticate") != `Bearer realm="MemberID management"` {
		t.Fatal(denied, err)
	}
	page, err := c.ListEligibleIdentitiesWithResponse(t.Context(), &api.ListEligibleIdentitiesParams{Limit: new(1)}, bearer)
	if err != nil || page.ApplicationProblemJSON503 == nil || page.HTTPResponse.Header.Get("WWW-Authenticate") != "" {
		t.Fatal(page, err)
	}
	check, err := c.CheckIdentitySwitchWithResponse(t.Context(), nil, api.SwitchCheck{SourceGrantID: grant, TargetMemberID: member}, bearer)
	if err != nil || check.ApplicationProblemJSON503 == nil || check.ApplicationProblemJSON503.Code != "temporarily_unavailable" {
		t.Fatal(check, err)
	}
}

func TestPeopleContract(t *testing.T) {
	installation := &config.Loaded{Installation: config.Installation{Issuer: "https://issuer.example.test"}}
	server := httptest.NewServer(managementapi.BearerHandler(&identity.ManagementService{}, installation, func(context.Context, string) (identity.Principal, error) {
		// The verifier carries no management assignment for this caller.
		return identity.Principal{}, nil
	}))
	defer server.Close()
	c, err := api.NewClientWithResponses(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	list, err := c.ListMembersWithResponse(t.Context(), org, &api.ListMembersParams{Limit: new(0)}, bearer)
	if err != nil || list.ApplicationProblemJSON400 == nil || list.ApplicationProblemJSON400.Code != "invalid_request" {
		t.Fatal(list, err)
	}
	denied, err := c.SetMemberAdministratorWithResponse(t.Context(), org, member, &api.SetMemberAdministratorParams{XRequestID: new(requestID)}, api.AdministratorAssignment{Enabled: false}, bearer)
	if err != nil || denied.ApplicationProblemJSON403 == nil || denied.ApplicationProblemJSON403.RequestID != requestID || denied.ApplicationProblemJSON403.Code != "forbidden" {
		t.Fatal(denied, err)
	}
	groups, err := c.ListGroupsWithResponse(t.Context(), org, nil, bearer)
	if err != nil || groups.ApplicationProblemJSON403 == nil || groups.ApplicationProblemJSON403.Code != "forbidden" {
		t.Fatal(groups, err)
	}
	history, err := c.ListAuthenticationEventsWithResponse(t.Context(), nil, bearer)
	if err != nil || history.ApplicationProblemJSON403 == nil {
		t.Fatal(history, err)
	}
	providers, err := c.ListProvidersWithResponse(t.Context(), org, nil, bearer)
	if err != nil || providers.ApplicationProblemJSON403 == nil {
		t.Fatal(providers, err)
	}
	sources, err := c.ListDirectorySourcesWithResponse(t.Context(), org, nil)
	if err != nil || sources.ApplicationProblemJSON401 == nil {
		t.Fatal(sources, err)
	}
	challenge, err := c.ListGrantAPIScopesWithResponse(t.Context(), org, member, grant, nil)
	if err != nil || challenge.ApplicationProblemJSON401 == nil || challenge.HTTPResponse.Header.Get("WWW-Authenticate") == "" {
		t.Fatal(challenge, err)
	}
}
