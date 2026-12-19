//go:build integration

package management

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/testdb"
)

type fixture struct {
	store    *identity.Store
	server   *httptest.Server
	secret   string
	memberID string
	grantID  string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	databaseURL := testdb.Create(t)
	if err := identity.Initialize(t.Context(), databaseURL); err != nil {
		t.Fatal(err)
	}
	store, err := identity.Open(t.Context(), databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	ctx := t.Context()
	op := identity.OperatorPrincipal()
	member, err := store.CreateMember(ctx, op, store.SystemOrganizationID(), "Integration administrator")
	if err != nil {
		t.Fatal(err)
	}
	factor, err := store.EnsureFactor(ctx, "phone", "", "+12025550183")
	if err != nil {
		t.Fatal(err)
	}
	binding, err := store.BindFactor(ctx, op, member.OrganizationID, member.ID, factor.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.SetAdministrator(ctx, op, member.OrganizationID, member.ID, true); err != nil {
		t.Fatal(err)
	}
	authenticatedAt := time.Now().UTC().Format(time.RFC3339)
	data, _ := json.Marshal(map[string]string{"memberId": member.ID, "organizationId": member.OrganizationID, "factorId": factor.ID, "bindingId": binding.ID, "authTime": authenticatedAt})
	var sessionID, grantID string
	if err = store.Database().QueryRow(ctx, "INSERT INTO authentication_sessions(id,secret_hash,verification,expires_at,absolute_expires_at) VALUES(gen_random_uuid(),$1,jsonb_build_object('factor',jsonb_build_object('id',$2::text),'authenticatedAt',$3::text),now()+interval '1 hour',now()+interval '2 hours') RETURNING id", member.ID, factor.ID, authenticatedAt).Scan(&sessionID); err != nil {
		t.Fatal(err)
	}
	if err = store.Database().QueryRow(ctx, `WITH client AS (
        INSERT INTO resource_ids(id,kind,retired) VALUES(gen_random_uuid(),'oidcApplication',true) RETURNING id
    ) INSERT INTO oidc_grants(id,client_id,session_id,data,expires_at,absolute_expires_at)
        SELECT gen_random_uuid(),id,$1,$2,now()+interval '1 hour',now()+interval '2 hours' FROM client RETURNING id`, sessionID, data).Scan(&grantID); err != nil {
		t.Fatal(err)
	}
	f := &fixture{store: store, secret: config.RandomSecret(), memberID: member.ID, grantID: grantID}
	f.server = httptest.NewServer(f.handler(nil))
	t.Cleanup(f.server.Close)
	return f
}

// The HTTP contract fixture supplies an authenticated Member at the verifier boundary.
// Protocol integration tests separately acquire and validate real signed tokens.
func (f *fixture) handler(d *identity.DingTalkApplications) http.Handler {
	service := identity.NewManagementService(f.store, d, nil, 0)
	routes := http.NewServeMux()
	RegisterV1(routes, service, "https://issuer.example.test")
	return NewV1(routes, func(ctx context.Context, token string) (identity.Principal, error) {
		if token != f.secret {
			return identity.Principal{}, identity.ErrManagementSession
		}
		return identity.ManagementPrincipal(f.memberID, f.grantID), nil
	})
}

func (f *fixture) call(t *testing.T, method, path, body string, want int, target any, confirmation ...string) {
	t.Helper()
	request, err := http.NewRequest(method, f.server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+f.secret)
	if len(confirmation) > 0 {
		request.Header.Set(ImpactHeader, confirmation[0])
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := f.server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != want {
		t.Fatalf("%s %s: status %d, want %d: %s", method, path, response.StatusCode, want, data)
	}
	if response.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("missing cache protection")
	}
	if target != nil && json.Unmarshal(data, target) != nil {
		t.Fatalf("invalid response: %s", data)
	}
}
func (f *fixture) provision(t *testing.T) (identity.Organization, identity.Member) {
	t.Helper()
	var organization identity.Organization
	f.call(t, "POST", "/api/v1/organizations", `{"displayName":"Example organization"}`, 201, &organization)
	var member identity.Member
	f.call(t, "POST", "/api/v1/organizations/"+organization.ID+"/members", `{"displayName":"Example member"}`, 201, &member)
	return organization, member
}

func TestStandaloneCreatesAllocateIdentityIDs(t *testing.T) {
	f := newFixture(t)
	organization, member := f.provision(t)
	if !identity.ValidID(organization.ID, identity.OrganizationKind) || !identity.ValidID(member.ID, identity.MemberKind) || member.OrganizationID != organization.ID {
		t.Fatal("creation did not return a valid organization and Member")
	}
	for _, endpoint := range []struct {
		path, field, reserved string
		kind                  identity.Kind
	}{
		{"/api/v1/organizations", "displayName", "org_system", identity.OrganizationKind},
		{"/api/v1/organizations/" + organization.ID + "/members", "displayName", "mbr_root", identity.MemberKind},
	} {
		id := identity.ResourceUUID{6: 0x40, 8: 0x80}.Encode(endpoint.kind)
		for _, explicit := range []any{id, "", endpoint.reserved, nil} {
			body, err := json.Marshal(map[string]any{endpoint.field: "Rejected", "id": explicit})
			if err != nil {
				t.Fatal(err)
			}
			var failure map[string]any
			f.call(t, "POST", endpoint.path, string(body), 400, &failure)
			if failure["code"] != "invalid_request" {
				t.Fatal(failure)
			}
		}
	}
	var orgs identity.Page[identity.Organization]
	var members identity.Page[identity.Member]
	f.call(t, "GET", "/api/v1/organizations", "", 200, &orgs)
	f.call(t, "GET", "/api/v1/organizations/"+organization.ID+"/members", "", 200, &members)
	if len(orgs.Items) != 2 || len(members.Items) != 1 || members.Items[0].ID != member.ID {
		t.Fatal("rejected request modified the identity directory")
	}
}

func TestManagementAuthenticationAndListenerSeparation(t *testing.T) {
	f := newFixture(t)
	for _, headers := range []map[string]string{
		{}, {"Authorization": "Bearer " + config.RandomSecret()},
		{"Authorization": "Basic " + f.secret}, {"Cookie": "memberid_session=" + f.secret},
		{"Authorization": "Bearer " + f.secret, "Origin": "https://client.example.invalid"},
	} {
		request, _ := http.NewRequest("POST", f.server.URL+"/api/v1/organizations", strings.NewReader(`{"displayName":"Unauthorized"}`))
		for name, value := range headers {
			request.Header.Set(name, value)
		}
		response, err := f.server.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		expected := 401
		if headers["Origin"] != "" {
			expected = 403
		}
		if response.StatusCode != expected {
			t.Fatalf("unauthorized mutation: %d", response.StatusCode)
		}
	}
	var organizations identity.Page[identity.Organization]
	f.call(t, "GET", "/api/v1/organizations", "", 200, &organizations)
	if len(organizations.Items) != 1 || organizations.Items[0].ID != f.store.SystemOrganizationID() {
		t.Fatal("unauthorized request created an identity")
	}
	for _, path := range []string{"/.well-known/openid-configuration", "/oauth/token", "/login", "/api/v1/factors"} {
		f.call(t, "POST", path, `{}`, 404, nil)
	}
	f.call(t, "GET", "/api/v1/organizations?limit=101", "", 400, nil)
	f.call(t, "GET", "/api/v1/organizations?limit=1&limit=2", "", 400, nil)
	f.call(t, "GET", "/api/v1/organizations?unknown=value", "", 400, nil)
	f.call(t, "GET", "/api/v1/organizations?after=bad", "", 400, nil)
	f.call(t, "POST", "/api/v1/organizations", `{"displayName":"a","DisplayName":"b"}`, 400, nil)
}

func TestManagementOrganizationIsolationAndEligibility(t *testing.T) {
	f := newFixture(t)
	first, member := f.provision(t)
	second, other := f.provision(t)
	factor, err := f.store.EnsureFactor(t.Context(), "phone", "", "+8613800000000")
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/organizations/" + first.ID + "/members/" + member.ID
	var binding identity.Binding
	bind := `{"authenticationFactorId":"` + factor.ID + `"}`
	f.call(t, "POST", path+"/bindings", bind, 200, &binding)
	if binding.ID == "" || binding.MemberID != member.ID {
		t.Fatal("binding identity missing")
	}
	f.call(t, "POST", "/api/v1/organizations/"+second.ID+"/members/"+other.ID+"/bindings", bind, 200, nil)
	f.call(t, "GET", "/api/v1/organizations/"+second.ID+"/members/"+member.ID, "", 404, nil)
	f.call(t, "PATCH", "/api/v1/organizations/"+second.ID+"/members/"+member.ID, `{"manualBlocked":true}`, 404, nil)
	f.call(t, "DELETE", "/api/v1/organizations/"+second.ID+"/members/"+member.ID+"/bindings/"+factor.ID, "", 404, nil)
	body := `{"organizationId":"` + first.ID + `","memberId":"` + member.ID + `","authenticationFactorId":"` + factor.ID + `","authenticationFactorType":"phone"}`
	check := func(want bool) {
		t.Helper()
		var eligibility identity.Eligibility
		f.call(t, "POST", "/api/v1/eligibility", body, 200, &eligibility)
		if eligibility.Eligible != want || want && eligibility.BindingID != binding.ID || !want && eligibility.BindingID != "" {
			t.Fatalf("eligibility=%+v, want %v", eligibility, want)
		}
	}
	check(true)
	var changed identity.Member
	f.call(t, "PATCH", path, `{"displayName":"Renamed member","manualBlocked":true}`, 200, &changed)
	if changed.ID != member.ID || changed.DisplayName != "Renamed member" {
		t.Fatal("update changed identity or missed display name")
	}
	check(false)
	if _, err := f.store.SetExternalDeparture(t.Context(), first.ID, member.ID, true); err != nil {
		t.Fatal(err)
	}
	f.call(t, "PATCH", path, `{"manualBlocked":false}`, 200, &changed)
	if changed.Status != "blocked" || len(changed.BlockSources) != 1 || changed.BlockSources[0] != "externalDeparture" {
		t.Fatal("manual unblock erased provider departure")
	}
	check(false)
	if _, err := f.store.SetExternalDeparture(t.Context(), first.ID, member.ID, false); err != nil {
		t.Fatal(err)
	}
	check(true)
	var preview struct {
		Impact identity.AdministratorImpact `json:"impact"`
	}
	f.call(t, "PATCH", "/api/v1/organizations/"+first.ID, `{"status":"disabled"}`, 409, &preview)
	if preview.Impact.AffectedMembers != 1 || preview.Impact.LosesLastAdministrator || preview.Impact.Confirmation == "" {
		t.Fatal("incorrect organization disablement preview", preview)
	}
	check(true)
	f.call(t, "PATCH", "/api/v1/organizations/"+first.ID, `{"status":"disabled"}`, 200, nil, preview.Impact.Confirmation)
	check(false)
	f.call(t, "PATCH", "/api/v1/organizations/"+first.ID, `{"status":"enabled"}`, 200, nil)
	check(true)
	var wrongType identity.Eligibility
	f.call(t, "POST", "/api/v1/eligibility", strings.Replace(body, `"phone"`, `"dingtalk"`, 1), 200, &wrongType)
	if wrongType.Eligible {
		t.Fatal("wrong factor type accepted")
	}
	f.call(t, "DELETE", path+"/bindings/"+factor.ID, "", 204, nil)
	check(false)
	f.call(t, "DELETE", path+"/bindings/"+factor.ID, "", 204, nil)
	f.call(t, "POST", path+"/bindings", bind, 409, nil)
	var bindings struct {
		Items []identity.Binding `json:"items"`
	}
	f.call(t, "GET", path+"/bindings", "", 200, &bindings)
	if len(bindings.Items) != 1 || bindings.Items[0].Status != "revoked" || bindings.Items[0].ID != binding.ID {
		t.Fatal("revoked relationship was lost")
	}
	f.call(t, "GET", "/api/v1/factors/"+factor.ID, "", 200, nil)
	if _, err := f.store.Database().Exec(t.Context(), "UPDATE authentication_factors SET status='disabled' WHERE id=resource_uuid($1,'af')", factor.ID); err != nil {
		t.Fatal(err)
	}
	f.call(t, "POST", "/api/v1/organizations/"+second.ID+"/members/"+other.ID+"/bindings", bind, 403, nil)
}

func TestMemberDirectoryCursorUsesKeyOrder(t *testing.T) {
	f := newFixture(t)
	var org identity.Organization
	f.call(t, "POST", "/api/v1/organizations", `{"displayName":"Directory"}`, 201, &org)
	// Use schema 52 keys with insertion, name, creation and UUID orders all different.
	_, err := f.store.Database().Exec(t.Context(), `INSERT INTO members(id,organization_id,display_name,created_at) VALUES
 ('bd520533-9999-4cc6-9738-41e277bfbef8',$1,'Bo','2024-03-01'),
 ('f63df833-7ae2-4d50-826c-d3db84ac15c8',$1,'Ali','2024-01-01'),
 ('176588ec-bba6-48b0-9a2d-061b9f095b94',$1,'Cai','2024-02-01')`, identity.ParseKey[identity.Organization](org.ID))
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/organizations/" + org.ID + "/members"
	f.call(t, "GET", path+"?after=org_"+org.ID, "", 400, nil)
	var first, last identity.Page[identity.Member]
	f.call(t, "GET", path+"?limit=2", "", 200, &first)
	if len(first.Items) != 2 || first.Items[0].DisplayName != "Cai" || first.Items[1].DisplayName != "Bo" || first.NextAfter == "" {
		t.Fatal("unexpected first page", first)
	}
	f.call(t, "GET", path+"?limit=2&after="+url.QueryEscape(first.NextAfter), "", 200, &last)
	if len(last.Items) != 1 || last.Items[0].DisplayName != "Ali" || last.NextAfter != "" {
		t.Fatal("unexpected final page", last)
	}
}

func TestManagementPaginationAndConflicts(t *testing.T) {
	f := newFixture(t)
	organization, _ := f.provision(t)
	_, _ = f.provision(t)
	var member identity.Member
	path := "/api/v1/organizations/" + organization.ID + "/members"
	f.call(t, "POST", path, `{"displayName":"Second member"}`, 201, &member)
	f.call(t, "POST", path, `{"id":"`+member.ID+`","displayName":"Duplicate member"}`, 400, nil)
	after := ""
	seen := map[string]bool{}
	for {
		var page identity.Page[identity.Member]
		query := "?limit=1"
		if after != "" {
			query += "&after=" + after
		}
		f.call(t, "GET", path+query, "", 200, &page)
		if len(page.Items) != 1 || seen[page.Items[0].ID] || page.Items[0].OrganizationID != organization.ID {
			t.Fatal("incorrect or repeated page")
		}
		seen[page.Items[0].ID] = true
		if page.NextAfter == "" {
			break
		}
		after = page.NextAfter
		if len(seen) > 2 {
			t.Fatal("unbounded pagination")
		}
	}
	if len(seen) != 2 {
		t.Fatalf("seen %d Members", len(seen))
	}
	var page identity.Page[identity.Organization]
	f.call(t, "GET", "/api/v1/organizations?limit=1", "", 200, &page)
	if len(page.Items) != 1 || page.NextAfter != page.Items[0].ID {
		t.Fatal("missing organization cursor")
	}
	nextAfter := page.NextAfter
	page = identity.Page[identity.Organization]{}
	f.call(t, "GET", "/api/v1/organizations?after="+nextAfter, "", 200, &page)
	if len(page.Items) != 2 || page.NextAfter != "" {
		t.Fatal("incorrect final organization page")
	}
	f.call(t, "PATCH", path+"/"+member.ID, `{"status":"active"}`, 400, nil)
	f.call(t, "PATCH", path+"/"+member.ID, `{}`, 400, nil)
	f.store.Close()
	var failure map[string]any
	f.call(t, "GET", path, "", 500, &failure)
	if len(failure) != 4 || failure["code"] != "internal_error" {
		t.Fatal("storage details exposed")
	}
}

func TestManagementUsernamePolicy(t *testing.T) {
	f := newFixture(t)
	org, _ := f.provision(t)
	path := "/api/v1/organizations/" + org.ID
	f.call(t, "PATCH", path, `{"allowSelfServiceUsername":null}`, 400, nil)
	f.call(t, "PATCH", path, `{"allowSelfServiceUsername":true}`, 200, &org)
	if !org.AllowSelfServiceUsername {
		t.Fatal("policy was not enabled")
	}
	f.call(t, "PATCH", path, `{"allowSelfServiceUsername":false}`, 200, &org)
	if org.AllowSelfServiceUsername {
		t.Fatal("policy was not disabled")
	}
}
