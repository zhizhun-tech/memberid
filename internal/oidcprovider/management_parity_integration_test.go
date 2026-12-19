//go:build integration

package oidcprovider

import (
	"fmt"
	"net/http/httptest"
	"reflect"
	"testing"
)

// Each client uses its own registration, authorization code and credential.
// The data store is used only to set up the clock and inspect audit effects.
func TestManagementClientParity(t *testing.T) {
	runPortalBFF(t, func(f *fixture, portal *httptest.Server, csrf string) {
		customerID, customer := customerAdministration(t, f)
		work := *f
		work.browser = browserClient()
		work.browser.Transport = f.server.Client().Transport
		eventSQL(t, f, "UPDATE phone_challenges SET created_at=created_at-interval '2 minutes' WHERE consumed_at IS NOT NULL")
		command, workstationID := loginWorkstation(t, &work, f.managementAPI, false)
		cli := func(method, path, body string, want int) map[string]any {
			t.Helper()
			exit := map[int]int{401: 3, 403: 4, 409: 5}[want]
			response := command(exit, body, "request", method, "/api/v1/"+path)
			if response["status"] != float64(want) || response["requestId"] == "" || response["requestId"] == nil {
				t.Fatalf("CLI %s lost status or request correlation", method)
			}
			if exit != 0 {
				return response["problem"].(map[string]any)
			}
			return response["result"].(map[string]any)
		}
		browser := func(method, path, body string, want int) map[string]any {
			t.Helper()
			return portalAction(t, f, portal, method, path, csrf, body, want)
		}
		clients := []struct {
			name, id string
			call     func(string, string, string, int) map[string]any
		}{
			{"portal", f.portalClientID, browser},
			{"customer", customerID, customer},
			{"workstation", workstationID, cli},
		}
		if f.portalClientID == customerID || f.portalClientID == workstationID || customerID == workstationID {
			t.Fatal("expected independent registrations")
		}
		path := "organizations/" + f.member.OrganizationID + "/oidc-applications"
		foreign := "organizations/" + f.otherMember.OrganizationID + "/oidc-applications"
		target := browser("POST", path, `{"displayName":"Start","redirectUris":["https://rp.example.test/cb"]}`, 200)["application"].(map[string]any)["clientId"].(string)
		item := path + "/" + target
		revision := 1
		for _, client := range clients {
			client.call("GET", foreign, "", 403)
			change := fmt.Sprintf(`{"expectedRevision":%d,"displayName":%q,"redirectUris":["https://rp.example.test/cb"]}`, revision, client.name)
			client.call("PATCH", foreign+"/"+target, change, 403)
			client.call("PATCH", item, change, 200)
			client.call("PATCH", item, change, 409)
			revision++
			for _, reader := range clients {
				seen := 0
				for _, value := range reader.call("GET", path, "", 200)["items"].([]any) {
					entry := value.(map[string]any)
					if entry["clientId"] == target {
						seen++
						if entry["displayName"] != client.name || entry["revision"] != float64(revision) || entry["clientSecret"] != nil {
							t.Fatalf("%s read the wrong projection after %s", reader.name, client.name)
						}
					}
				}
				if seen != 1 {
					t.Fatalf("%s saw %d matching registrations", reader.name, seen)
				}
			}
			var changes int
			err := f.store.Database().QueryRow(t.Context(), `SELECT count(*) FROM management_events
 WHERE actor=$1 AND changes->>'clientId'=$2 AND snapshot->>'callingClientId'=$3
 AND snapshot->>'requestId' <> ''`, f.member.ID, target, client.id).Scan(&changes)
			want := 1
			if client.id == f.portalClientID {
				want++ // initial registration
			}
			if err != nil || changes != want {
				t.Fatalf("%s audit events = %d, want %d: %v", client.name, changes, want, err)
			}
		}
		ageManagementLogin(t, f)
		for _, client := range clients {
			response := client.call("POST", item+"/rotate-secret", fmt.Sprintf(`{"expectedRevision":%d}`, revision), 401)
			if response["code"] != "insufficient_user_authentication" || response["clientSecret"] != nil {
				t.Fatalf("%s did not require fresh authentication", client.name)
			}
		}
		var changes, requests int
		err := f.store.Database().QueryRow(t.Context(), `SELECT count(*), count(DISTINCT snapshot->>'requestId')
 FROM management_events WHERE changes->>'clientId'=$1`, target).Scan(&changes, &requests)
		if err != nil || changes != revision || requests != revision {
			t.Fatal("unexpected write or duplicate request attribution", changes, requests, err)
		}
	})
}

// Exercise the platform side of the same routes that return 403 for an
// organization administrator. Keep the two actors in separate login flows.
func TestPortalPlatform(t *testing.T) {
	runPortalAs(t, true, new(testDingTalk), new(testFeishu), func(f *fixture, portal *httptest.Server, csrf string) {
		call := func(method, path, body string) map[string]any {
			t.Helper()
			return portalAction(t, f, portal, method, path, csrf, body, 200)
		}
		created := call("POST", "organizations", `{"displayName":"Independent"}`)
		org := "organizations/" + created["id"].(string)
		call("PATCH", org, `{"displayName":"Renamed"}`)
		call("PUT", org+"/login-slug", `{"expectedSlug":"","slug":"independent"}`)
		if call("GET", org, "")["slug"] != "independent" {
			t.Fatal("organization detail lost the login slug")
		}
		call("GET", "members?limit=1", "")
		member := call("POST", org+"/members", `{"displayName":"Selected"}`)
		path := org + "/members/" + member["id"].(string)
		call("PUT", path+"/login-name", `{"expectedUsername":"","username":"selected"}`)
		initial := call("POST", path+"/password", `{"username":"selected"}`)
		reset := call("POST", path+"/password/reset", "{}")
		if initial["password"] == nil || reset["password"] == nil || initial["password"] == reset["password"] {
			t.Fatal("expected a replacement credential")
		}
		factor, err := f.store.EnsureFactor(t.Context(), "phone", "", "+12025550144")
		if err != nil {
			t.Fatal(err)
		}
		call("GET", "factors/"+factor.ID, "")
		call("POST", path+"/bindings", `{"authenticationFactorId":"`+factor.ID+`"}`)
		call("DELETE", path+"/bindings/"+factor.ID, "")
		enrollment := `{"idempotencyKey":"` + newID() + `","displayName":"Enrolled","authenticationFactorId":"` + factor.ID + `"}`
		receipt := call("POST", "organization-enrollments", enrollment)
		if !reflect.DeepEqual(receipt, call("GET", "organizations/"+receipt["organizationId"].(string)+"/enrollment", "")) {
			t.Fatal("different enrollment receipt")
		}

		const apps = "oidc-applications"
		call("GET", apps, "")
		app := call("POST", apps, `{"displayName":"Workspace","redirectUris":["https://rp.example.test/cb"]}`)
		client := apps + "/" + app["application"].(map[string]any)["clientId"].(string)
		call("PATCH", client, `{"expectedRevision":1,"enabled":false}`)
		call("POST", client+"/rotate-secret", `{"expectedRevision":2}`)
		const destinations = "oidc-private-logout-destinations"
		created = call("POST", destinations, `{"hostname":"rp.example.test","networks":["10.0.0.0/8"],"enabled":true}`)
		destination := destinations + "/" + created["id"].(string)
		call("GET", destinations, "")
		call("PUT", destination, `{"hostname":"rp.example.test","networks":["10.0.0.0/8"],"enabled":false,"expectedRevision":1}`)
		call("DELETE", destination, `{"expectedRevision":2}`)
		seedAuthenticationEventQueries(t, f)
		call("GET", "authentication-events?requestId=shared-request", "")
		if call("GET", "authentication-events/global", "")["factorId"] != "global-factor" {
			t.Fatal("missing platform detail")
		}
	})
}
