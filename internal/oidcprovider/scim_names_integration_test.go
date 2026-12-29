//go:build integration

package oidcprovider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/scim"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestSCIMDisplayNames(t *testing.T) {
	const namesPath = "/DisplayNameLookup"
	nameRequest := func(ids ...string) string {
		data, _ := json.Marshal(map[string][]string{"schemas": {scimNamesRequest}, "ids": ids})
		return string(data)
	}

	t.Run("visibility", func(t *testing.T) {
		a := newApplicationAPI(t)
		reader := newDirectoryReader(t, a)
		owner, customer := reader.org, a.consumer.OrganizationID
		ownerToken := reader.token(identity.SCIMNameLookup)
		ownerSubject := a.signedClaims(ownerToken)["sub"].(string)
		account := a.accountFor(a.owner, "Scanner", uuid.NewString())
		direct := a.directClient(a.owner, account)
		private := a.accountFor(a.consumer, "Private", uuid.NewString())
		retired := a.accountFor(a.owner, "Retired", uuid.NewString())
		a.request(a.owner, "PATCH", appRoot+owner+"/service-accounts/"+retired, `{"expectedRevision":1,"status":"retired"}`, 200)
		target, _ := a.serviceApplication()
		targetPath := appRoot + owner + "/oidc-applications/" + target
		base := appRoot + customer
		customerTarget := base + "/oidc-applications/" + target
		customerReader := base + "/oidc-applications/" + reader.client
		local := a.request(a.consumer, "POST", base+"/oidc-applications", `{"displayName":"Reader","clientCredentials":true,"redirectUris":[]}`, 200)["application"].(map[string]any)["clientId"].(string)
		visible := a.request(a.consumer, "POST", base+"/groups", `{"displayName":"Team"}`, 200)["id"].(string)
		hidden := a.request(a.consumer, "POST", base+"/groups", `{"displayName":"Private"}`, 200)["id"].(string)
		ids := []string{owner, customer, a.third.OrganizationID, reader.client, target, local, a.owner.ID, a.consumer.ID, visible, hidden,
			ownerSubject, account, direct, private, retired, uuid.NewString(), target, account}
		want := map[string]string{owner: "Example Team", customer: "Second Team", a.third.OrganizationID: "Other publisher",
			reader.client: "Reader", target: "Catalog", ownerSubject: "Reader", account: "Scanner"}
		check := func(token string) {
			t.Helper()
			out := reader.request(token, "POST", namesPath, nameRequest(ids...), 200)
			items, ok := out["items"].([]any)
			if !ok || len(out) != 2 || !reflect.DeepEqual(out["schemas"], []any{scimNamesResponse}) {
				t.Fatal("invalid lookup response", out)
			}
			got := make(map[string]string)
			for _, raw := range items {
				item := raw.(map[string]any)
				if len(item) != 2 {
					t.Fatal("unexpected fields", item)
				}
				got[item["id"].(string)] = item["displayName"].(string)
			}
			if len(items) != len(got) || !reflect.DeepEqual(got, want) {
				t.Fatalf("got %v, want %v", items, want)
			}
		}
		check(ownerToken)
		for _, path := range []string{"/Users", "/Users/" + a.owner.ID, "/Groups", "/EnrolledOrganizations"} {
			reader.request(ownerToken, "GET", path, "", 403)
		}
		reader.request(a.tokens[a.owner.ID], "POST", namesPath, nameRequest(owner), 401)
		a.request(a.consumer, "PUT", customerReader+"/enablement", `{"enabled":true}`, 200)
		grant := base + "/directory-grants/" + reader.client
		current := a.request(a.consumer, "GET", grant, "", 200)
		a.request(a.consumer, "PUT", grant, fmt.Sprintf(`{"expectedRevision":0,"expectedActivationId":%q,"memberAccess":"lookup","groupDirectoryRead":true,"expectedGroupSelectionRevision":1}`, current["activationId"]), 200)
		selection := customerReader + "/group-visibility"
		activation := a.request(a.consumer, "GET", selection, "", 200)["activationId"]
		a.request(a.consumer, "PUT", selection, fmt.Sprintf(`{"revision":1,"activationId":%q,"groupIds":[%q]}`, activation, visible), 200)
		reader.org = customer
		old := reader.token(identity.SCIMMemberLookup)
		reader.request(old, "POST", namesPath, nameRequest(customer), 403)
		token := reader.token("memberid.names.lookup memberid.members.lookup memberid.groups.read")
		ids = append(ids, a.signedClaims(token)["sub"].(string))
		// B owns local and has not enrolled target. Both service subjects from
		// the caller's owner A remain visible, while B's subjects stay hidden.
		delete(want, target)
		want[local], want[a.consumer.ID], want[visible] = "Reader", a.consumer.DisplayName, "Team"
		check(token)
		reader.request(token, "GET", "/Users", "", 403)
		a.request(a.consumer, "PUT", customerTarget+"/enablement", `{"enabled":true}`, 200)
		want[target] = "Catalog"
		check(token)
		a.request(a.consumer, "PUT", customerTarget+"/sign-in-policy", `{"policy":"block"}`, 200)
		a.request(a.owner, "PUT", targetPath+"/status", `{"expectedRevision":1,"enabled":false}`, 200)
		check(token)
		a.request(a.owner, "PUT", targetPath+"/status", `{"expectedRevision":2,"enabled":true}`, 200)
		a.request(a.owner, "PATCH", targetPath, `{"expectedRevision":3,"displayName":"Renamed","redirectUris":[]}`, 200)
		want[target] = "Renamed"
		check(token)
		a.request(a.consumer, "PUT", customerTarget+"/enablement", `{"enabled":false}`, 200)
		delete(want, target)
		check(token)
		a.request(a.consumer, "PUT", selection, fmt.Sprintf(`{"revision":2,"activationId":%q,"groupIds":[]}`, activation), 200)
		delete(want, visible)
		check(token)
		a.request(a.consumer, "PUT", grant, `{"expectedRevision":1,"memberAccess":"read","groupDirectoryRead":false}`, 200)
		check(token)
		reader.request(token, "GET", "/Users", "", 403)
		full := reader.token("memberid.names.lookup memberid.members.read")
		check(full)
		a.request(a.consumer, "PUT", grant, `{"expectedRevision":2,"memberAccess":"none","groupDirectoryRead":false}`, 200)
		delete(want, a.consumer.ID)
		check(token)
		check(full)
		if info := reader.oauth("/oauth/introspect", url.Values{"token": {token}}, 200); info["scope"] != identity.SCIMNameLookup {
			t.Fatal("optional grant loss affected independent access")
		}
		a.request(a.consumer, "PUT", customerReader+"/enablement", `{"enabled":false}`, 200)
		a.request(a.consumer, "PUT", customerReader+"/enablement", `{"enabled":true}`, 200)
		reader.request(token, "POST", namesPath, nameRequest(owner), 401)
		reader.request(ownerToken, "POST", namesPath, nameRequest(owner), 200)
	})

	t.Run("contract and limits", func(t *testing.T) {
		a := newApplicationAPI(t)
		reader := newDirectoryReader(t, a)
		token := reader.token(identity.SCIMNameLookup)
		client, err := api.NewClientWithResponses(reader.issuer, api.WithHTTPClient(reader.http))
		if err != nil {
			t.Fatal(err)
		}
		request := api.DisplayNameLookupRequest{Schemas: []api.DisplayNameLookupRequestSchemas{scimNamesRequest}, Ids: []string{reader.org}}
		lookup := client.LookupDisplayNamesWithApplicationScimPlusJSONBodyWithResponse
		if res, err := lookup(t.Context(), request); err != nil || res.ApplicationScimJSON401 == nil {
			t.Fatal("missing challenge", err)
		}
		auth := func(_ context.Context, r *http.Request) error {
			r.Header.Set("Authorization", "Bearer "+token)
			return nil
		}
		res, err := lookup(t.Context(), request, auth)
		if err != nil || res.ApplicationScimJSON200 == nil {
			t.Fatal("generated client failed", err)
		}
		out := res.ApplicationScimJSON200
		if len(out.Schemas) != 1 || out.Schemas[0] != scimNamesResponse || len(out.Items) != 1 || out.Items[0].ID != reader.org || out.Items[0].DisplayName != "Example Team" {
			t.Fatal(out)
		}
		post := func(body string, status int) map[string]any {
			t.Helper()
			return reader.request(token, "POST", namesPath, body, status)
		}
		valid := nameRequest(reader.org)
		for _, bad := range []string{"{}", valid + "{}", nameRequest("bad"), nameRequest("AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"),
			nameRequest(reader.org, "bad"), strings.Replace(valid, reader.org, "\xff", 1), strings.Replace(valid, "ids", "types", 1),
			nameRequest("aaaaaaaa-aaaa-7aaa-8aaa-aaaaaaaaaaaa"), strings.Replace(valid, scimNamesRequest, scimNamesResponse, 1),
			`{"ids":[], "schemas":["` + scimNamesRequest + `"]}`, `{"ids":[],` + valid[1:], `{"filter":true,` + valid[1:], `{"organizationId":"other",` + valid[1:]} {
			post(bad, 400)
		}
		reader.request(token, "POST", namesPath+"?count=1", valid, 400)
		reader.request(token, "POST", namesPath+"?"+strings.Repeat("x", maxSCIMInput+1), valid, 414)
		post(strings.Repeat(" ", maxSCIMInput+1), 413)
		if wrong, err := client.LookupDisplayNamesWithBodyWithResponse(t.Context(), "application/json", strings.NewReader(valid), auth); err != nil || wrong.ApplicationScimJSON415 == nil {
			t.Fatal("media type", err)
		}
		ids := make([]string, 100)
		for i := range ids {
			ids[i] = uuid.NewString()
		}
		post(nameRequest(append(ids, ids[0])...), 400)
		// One visible ID and 299 distinct misses exhaust the same budget.
		// A duplicate within a batch costs nothing extra.
		for _, batch := range [][]string{ids, ids, append(ids[:99:99], ids[0])} {
			if got := post(nameRequest(batch...), 200); !reflect.DeepEqual(got["items"], []any{}) {
				t.Fatal(got)
			}
		}
		post(valid, 429)
		reader.request(reader.token(identity.SCIMNameLookup), "POST", namesPath, valid, 429)
		a.service.store.Close()
		post(valid, 503)
	})
}
