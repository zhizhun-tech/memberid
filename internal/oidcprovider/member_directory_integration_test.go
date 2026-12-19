//go:build integration

package oidcprovider

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/managementapi"
)

func TestApplicationMemberEligibility(t *testing.T) {
	f := newFixture(t)
	ctx, op := t.Context(), identity.OperatorPrincipal()
	org, other := f.member.OrganizationID, f.otherMember.OrganizationID
	for _, m := range []identity.Member{f.member, f.otherMember} {
		if err := f.store.SetAdministrator(ctx, op, m.OrganizationID, m.ID, true); err != nil {
			t.Fatal(err)
		}
	}
	pick, err := f.store.CreateMember(ctx, op, org, f.member.DisplayName)
	if err != nil {
		t.Fatal(err)
	}
	factor, err := f.store.EnsureFactor(ctx, "phone", "", "+8619900000427")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.BindFactor(ctx, op, org, pick.ID, factor.ID); err != nil {
		t.Fatal(err)
	}
	admin := adminFixture(t, f)
	admin.signIn(f, f.member.ID)
	base := "/api/v1/organizations/" + org
	register := func(name string) (string, string) {
		t.Helper()
		reg := admin.request("POST", base+"/oidc-applications", fmt.Sprintf(`{"displayName":%q,"clientCredentials":true,"audience":"enrollable","redirectUris":[]}`, name), 200)
		id := reg["application"].(map[string]any)["clientId"].(string)
		return id, "Basic " + base64.StdEncoding.EncodeToString([]byte(id+":"+reg["clientSecret"].(string)))
	}
	client, auth := register("Member picker")
	worker, workerAuth := register("Provisioner")
	grant := base + "/directory-grants/" + client
	f.applicationToken(auth, org, 400)
	set := func(revision int, access string) {
		t.Helper()
		admin.request("PUT", grant, fmt.Sprintf(`{"expectedRevision":%d,"memberAccess":%q,"groupDirectoryRead":false,"enrollmentRead":false}`, revision, access), 200)
	}
	set(0, "lookup")
	lookup := f.applicationToken(auth, org, 200)
	set(1, "read")
	token := f.applicationToken(auth, org, 200)
	set(2, "read")
	admin.request("PUT", base+"/application-identities/"+worker+"/directory-provisioning", `{"enabled":true}`, 200)
	provisioner := f.applicationToken(workerAuth, org, 200)
	call := directoryRequests(t, f)
	check := base + "/member-eligibility"
	input := fmt.Sprintf(`{"memberIds":[%q,%q]}`, pick.ID, f.otherMember.ID)
	call(provisioner, "POST", check, input, 403)
	call(lookup, "POST", check, input, 403)
	call(token, "POST", "/api/v1/organizations/"+other+"/member-eligibility", input, 403)
	call(token, "GET", base+"/members", "", 403)
	call(token, "POST", check, `{"memberIds":[]}`, 400)
	if got := call(token, "POST", check, input, 200); !reflect.DeepEqual(got, map[string]any{"eligibleMemberIds": []any{pick.ID}}) {
		t.Fatal(got)
	}
	if _, err := f.store.SetManualBlock(ctx, op, org, pick.ID, true); err != nil {
		t.Fatal(err)
	}
	if got := call(token, "POST", check, input, 200); !reflect.DeepEqual(got, map[string]any{"eligibleMemberIds": []any{}}) {
		t.Fatal(got)
	}
	current := admin.request("GET", grant, "", 200)
	set(int(current["revision"].(float64)), "lookup")
	call(token, "POST", check, input, 403)
	current = admin.request("GET", grant, "", 200)
	set(int(current["revision"].(float64)), "none")
	call(token, "POST", check, input, 401)
}

func directoryRequests(t *testing.T, f *fixture) func(token, method, path, body string, status int) map[string]any {
	api := httptest.NewServer(managementapi.BearerHandler(identity.NewManagementService(f.store, nil, nil, 0), f.service.configuration, ManagementTokenVerifier(f.service.configuration, f.store)))
	t.Cleanup(api.Close)
	return func(token, method, path, body string, status int) map[string]any {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, api.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.Header.Set("Content-Type", "application/json")
		res, err := api.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var data map[string]any
		if err := json.NewDecoder(res.Body).Decode(&data); err != nil || res.StatusCode != status {
			t.Fatalf("%s %s: got %d, want %d: %v %v", method, path, res.StatusCode, status, data, err)
		}
		return data
	}
}
