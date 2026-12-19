//go:build contracts

package contracts_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/google/uuid"

	"github.com/zhizhun-tech/memberid/internal/contracts"
	"github.com/zhizhun-tech/memberid/internal/contracts/contracttest"
	"github.com/zhizhun-tech/memberid/internal/contracts/generated/bff"
	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/grants"
	"github.com/zhizhun-tech/memberid/internal/contracts/generated/scim"
	"github.com/zhizhun-tech/memberid/internal/management"
	"github.com/zhizhun-tech/memberid/internal/portalbff"
)

const (
	org         = "11111111-1111-4111-8111-111111111111"
	member      = "22222222-2222-4222-8222-222222222222"
	client      = "33333333-3333-4333-8333-333333333333"
	grant       = "44444444-4444-4444-8444-444444444444"
	inactive    = "55555555-5555-4555-8555-555555555555"
	requestID   = "66666666-6666-4666-8666-666666666666"
	first       = "77777777-7777-4777-8777-777777777777"
	second      = "88888888-8888-4888-8888-888888888888"
	scimType    = "application/scim+json"
	problemType = "application/problem+json"
	challenge   = `Bearer error="invalid_token"`
)

var now = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

// Exercise generated transports with deterministic wire examples. The domain
// services own authorization, persistence and audit acceptance.
type fixture struct{}

func reply(w http.ResponseWriter, status int, media string, value any) {
	w.Header().Set("Content-Type", media)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func problem(w http.ResponseWriter, status int, code string) {
	reply(w, status, problemType, api.Problem{Title: http.StatusText(status), Status: status, Code: code, RequestID: requestID})
}

func (fixture) ListMemberGrants(w http.ResponseWriter, r *http.Request, organizationID, memberID string, params api.ListMemberGrantsParams) {
	if r.Header.Get("Authorization") != "Bearer fixture" {
		w.Header().Set("WWW-Authenticate", challenge)
		problem(w, 401, "invalid_token")
		return
	}
	if organizationID != org || memberID != member || params.Limit == nil || *params.Limit != 2 {
		problem(w, 400, "invalid_request")
		return
	}
	active := api.MemberGrant{ID: grant, ClientID: client, ClientName: "Example", Scopes: []string{"openid"}, State: "active", AuthenticatedAt: now, ExpiresAt: now.Add(time.Hour)}
	revoked := active
	revoked.ID, revoked.State = inactive, "revoked"
	reply(w, 200, "application/json", api.GrantPage{Items: []api.MemberGrant{active, revoked}})
}

func (fixture) ListGrantAPIScopes(w http.ResponseWriter, r *http.Request, organizationID, memberID, grantID string) {
	if organizationID != org || memberID != member || (grantID != grant && grantID != inactive) {
		problem(w, 404, "not_found")
		return
	}
	if grantID == inactive {
		reply(w, 200, "application/json", api.UnavailableScopes{Status: "revoked"})
		return
	}
	reply(w, 200, "application/json", api.CheckedScopes{Status: "checked", Resources: []api.ResourceScopes{
		{ResourceID: first, DisplayName: "Totals", Original: []string{"read", "write"}, Usable: []string{"read"}, RequiresNewAuthorization: []string{"write"}, Ineligible: []string{}},
		{ResourceID: second, DisplayName: "Catalog", Original: []string{"read"}, Usable: []string{}, RequiresNewAuthorization: []string{}, Ineligible: []string{"read"}},
	}})
}

func (fixture) ReplaceDirectoryGrant(w http.ResponseWriter, r *http.Request, organizationID, clientID string) {
	// The generated model conflates omitted required fields and zero values.
	// Preserve presence at the strict flat-object boundary, then validate intent.
	var input struct {
		ExpectedRevision   *int64            `json:"expectedRevision"`
		MemberAccess       *api.MemberAccess `json:"memberAccess"`
		GroupDirectoryRead *bool             `json:"groupDirectoryRead"`
		EnrollmentRead     *bool             `json:"enrollmentRead"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	legacy := httptest.NewRecorder()
	if !management.DecodeRequest(legacy, r, &input) {
		problem(w, legacy.Code, "invalid_request")
		return
	}
	if input.ExpectedRevision == nil || *input.ExpectedRevision < 0 ||
		input.MemberAccess == nil || !input.MemberAccess.Valid() ||
		input.GroupDirectoryRead == nil || input.EnrollmentRead != nil {
		problem(w, 400, "invalid_request")
		return
	}
	if *input.ExpectedRevision != 4 {
		problem(w, 409, "revision_conflict")
		return
	}
	rights := api.Rights{MemberAccess: *input.MemberAccess, GroupDirectoryRead: *input.GroupDirectoryRead}
	reply(w, 200, "application/json", api.DirectoryGrant{OrganizationID: organizationID, ClientID: clientID, Revision: 5, Relationship: "consumer", Configured: rights, Effective: rights})
}

func (fixture) GetUser(w http.ResponseWriter, r *http.Request, id string) {
	if r.Header.Get("Authorization") != "Bearer fixture" {
		w.Header().Set("WWW-Authenticate", challenge)
		reply(w, 401, scimType, scim.SCIMError{Schemas: []scim.SCIMErrorSchemas{"urn:ietf:params:scim:api:messages:2.0:Error"}, Status: "401"})
		return
	}
	user := scim.User{ID: id, UserName: id, DisplayName: "Alex", Schemas: []scim.UserSchemas{"urn:ietf:params:scim:schemas:core:2.0:User"}}
	user.Meta.ResourceType = "User"
	user.Meta.Location = "https://id.example.test" + r.URL.Path
	w.Header().Set("Content-Location", user.Meta.Location)
	reply(w, 200, scimType, user)
}

func (fixture) GetSession(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie("__Host-memberid-admin"); err != nil || cookie.Value != "fixture" {
		reply(w, 401, problemType, bff.Problem{Status: 401, Title: "Sign in", Code: "sign_in_required", RequestID: uuid.MustParse(requestID)})
		return
	}
	reply(w, 200, "application/json", bff.Session{Actor: bff.Actor{MemberID: uuid.MustParse(member), OrganizationID: uuid.MustParse(org), DisplayName: "Alex"},
		Csrf: "fixture", ServerTime: now, ExpiresAt: now.Add(4 * time.Hour), AbsoluteExpiresAt: now.Add(24 * time.Hour)})
}

func startSCIM(t *testing.T) string {
	t.Helper()
	mux := new(contracttest.Mux)
	scim.HandlerFromMux(fixture{}, mux)
	if err := mux.Check(t.Context(), contracts.SCIM); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server.URL
}

func TestRouteDrift(t *testing.T) {
	mux := new(contracttest.Mux)
	if err := mux.Check(t.Context(), contracts.BFF); err == nil || !strings.Contains(err.Error(), "missing route") {
		t.Fatal(err)
	}
	new(portalbff.Service).Register(mux)
	if err := mux.Check(t.Context(), contracts.BFF); err != nil {
		t.Fatal(err)
	}
	mux.Handle("GET /bff/v1/extra", http.NotFoundHandler())
	if err := mux.Check(t.Context(), contracts.BFF); err == nil || !strings.Contains(err.Error(), "undocumented route GET /bff/v1/extra") {
		t.Fatal(err)
	}
}

func bearer(_ context.Context, r *http.Request) error {
	r.Header.Set("Authorization", "Bearer fixture")
	return nil
}

func managementClient(t *testing.T) *api.ClientWithResponses {
	t.Helper()
	server := httptest.NewServer(api.Handler(fixture{}))
	t.Cleanup(server.Close)
	c, err := api.NewClientWithResponses(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestReviewMemberGrant(t *testing.T) {
	c := managementClient(t)
	ctx := t.Context()
	params := &api.ListMemberGrantsParams{Limit: new(2)}
	denied, err := c.ListMemberGrantsWithResponse(ctx, org, member, params)
	if err != nil || denied.ApplicationProblemJSON401 == nil ||
		denied.HTTPResponse.Header.Get("WWW-Authenticate") != challenge ||
		denied.HTTPResponse.Header.Get("Content-Type") != problemType {
		t.Fatal(denied, err)
	}
	list, err := c.ListMemberGrantsWithResponse(ctx, org, member, params, bearer)
	if err != nil || list.JSON200 == nil || len(list.JSON200.Items) != 2 ||
		list.JSON200.Items[0].ID != grant || list.JSON200.Items[1].ID != inactive {
		t.Fatal(list, err)
	}
	data, err := os.ReadFile("../../contracts/grants.json")
	if err != nil {
		t.Fatal(err)
	}
	spec, err := openapi3.NewLoader().LoadFromData(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := spec.Validate(ctx); err != nil {
		t.Fatal(err)
	}
	schema := spec.Components.Schemas["ScopeReview"].Value
	for _, item := range list.JSON200.Items {
		review, err := c.ListGrantAPIScopesWithResponse(ctx, org, member, item.ID, bearer)
		if err != nil || review.JSON200 == nil {
			t.Fatal(review, err)
		}
		var v any
		if err := json.Unmarshal(review.Body, &v); err != nil {
			t.Fatal(err)
		}
		if err := schema.VisitJSON(v); err != nil {
			t.Fatal(err)
		}
		switch item.ID {
		case inactive:
			view, err := review.JSON200.AsUnavailableScopes()
			if err != nil || view.Status != "revoked" {
				t.Fatal(view, err)
			}
		case grant:
			view, err := review.JSON200.AsCheckedScopes()
			if err != nil || view.Status != "checked" || len(view.Resources) != 2 {
				t.Fatal(view, err)
			}
			a, b := view.Resources[0], view.Resources[1]
			if a.ResourceID != first || b.ResourceID != second ||
				!slices.Equal(a.Original, []string{"read", "write"}) || !slices.Equal(a.Usable, []string{"read"}) ||
				!slices.Equal(a.RequiresNewAuthorization, []string{"write"}) || len(a.Ineligible) != 0 ||
				!slices.Equal(b.Original, []string{"read"}) || len(b.Usable) != 0 ||
				len(b.RequiresNewAuthorization) != 0 || !slices.Equal(b.Ineligible, []string{"read"}) {
				t.Fatal(view)
			}
		default:
			t.Fatal(item)
		}
	}
	if err := schema.VisitJSON(map[string]any{"status": "revoked", "resources": []any{}}); err == nil {
		t.Fatal("mixed union branches accepted")
	}
	after, err := c.ListMemberGrantsWithResponse(ctx, org, member, params, bearer)
	if err != nil || !reflect.DeepEqual(list.JSON200, after.JSON200) {
		t.Fatal("grant or deadlines changed", err)
	}
}

func TestReplaceDirectoryGrant(t *testing.T) {
	c := managementClient(t)
	ctx := t.Context()
	input := api.ReplaceGrant{ExpectedRevision: 4, MemberAccess: api.Lookup, GroupDirectoryRead: false}
	saved, err := c.ReplaceDirectoryGrantWithResponse(ctx, org, client, input, bearer)
	if err != nil || saved.JSON200 == nil || saved.JSON200.Revision != 5 ||
		saved.JSON200.Configured.MemberAccess != api.Lookup || saved.JSON200.Configured.GroupDirectoryRead ||
		saved.JSON200.Configured.EnrollmentRead != nil {
		t.Fatal(saved, err)
	}
	input.ExpectedRevision = 0
	conflict, err := c.ReplaceDirectoryGrantWithResponse(ctx, org, client, input, bearer)
	if err != nil || conflict.ApplicationProblemJSON409 == nil || conflict.HTTPResponse.Header.Get("Content-Type") != problemType {
		t.Fatal(conflict, err)
	}
	p := conflict.ApplicationProblemJSON409
	if p.Status != 409 || p.Code != "revision_conflict" || p.RequestID != requestID {
		t.Fatal(p)
	}
	const valid = `{"expectedRevision":4,"memberAccess":"lookup","groupDirectoryRead":false}`
	for name, body := range map[string]string{
		"missing revision": `{"memberAccess":"lookup","groupDirectoryRead":false}`,
		"missing boolean":  `{"expectedRevision":4,"memberAccess":"lookup"}`,
		"null":             strings.Replace(valid, "false", "null", 1),
		"case":             strings.Replace(valid, "memberAccess", "MemberAccess", 1),
		"duplicate":        strings.Replace(valid, `"expectedRevision":4`, `"expectedRevision":3,"expectedRevision":4`, 1),
		"unknown":          strings.Replace(valid, "}", `,"other":true}`, 1),
		"owner only":       strings.Replace(valid, "}", `,"enrollmentRead":false}`, 1),
		"optional null":    strings.Replace(valid, "}", `,"enrollmentRead":null}`, 1),
		"enum":             strings.Replace(valid, "lookup", "invalid", 1),
		"trailing":         valid + "{}",
		"limit":            valid + strings.Repeat(" ", 32<<10),
	} {
		t.Run(name, func(t *testing.T) {
			response, err := c.ReplaceDirectoryGrantWithBodyWithResponse(ctx, org, client, "application/json", strings.NewReader(body), bearer)
			if err != nil || response.ApplicationProblemJSON400 == nil || response.ApplicationProblemJSON400.Code != "invalid_request" {
				t.Fatal(response, err)
			}
		})
	}
	response, err := c.ReplaceDirectoryGrantWithBodyWithResponse(ctx, org, client, scimType, strings.NewReader(valid), bearer)
	if err != nil || response.ApplicationProblemJSON415 == nil {
		t.Fatal(response, err)
	}
}

func TestSCIMLookup(t *testing.T) {
	c, err := scim.NewClientWithResponses(startSCIM(t))
	if err != nil {
		t.Fatal(err)
	}
	denied, err := c.GetUserWithResponse(t.Context(), member)
	if err != nil || denied.ApplicationScimJSON401 == nil || denied.ApplicationScimJSON401.Status != "401" ||
		denied.HTTPResponse.Header.Get("WWW-Authenticate") != challenge ||
		denied.HTTPResponse.Header.Get("Content-Type") != scimType {
		t.Fatal(denied, err)
	}
	response, err := c.GetUserWithResponse(t.Context(), member, bearer)
	if err != nil || response.ApplicationScimJSON200 == nil {
		t.Fatal(response, err)
	}
	user := response.ApplicationScimJSON200
	headers := response.HTTPResponse.Header
	if headers.Get("Content-Type") != scimType || headers.Get("Cache-Control") != "no-store" ||
		headers.Get("Content-Location") != user.Meta.Location || user.Meta.Location != "https://id.example.test/scim/v2/Users/"+member ||
		user.Meta.ResourceType != "User" || user.ID != member || user.UserName != member || user.DisplayName != "Alex" ||
		len(user.Schemas) != 1 || user.Schemas[0] != "urn:ietf:params:scim:schemas:core:2.0:User" {
		t.Fatal(user, headers)
	}
}

func TestBrowserSession(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /bff/v1/session", fixture{}.GetSession)
	server := httptest.NewServer(mux)
	defer server.Close()
	origin := server.URL
	cmd := exec.CommandContext(t.Context(), "node", "../../contracts/session.ts", origin)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
}
