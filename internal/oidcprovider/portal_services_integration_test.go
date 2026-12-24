//go:build integration

package oidcprovider

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestPortalServiceAdministration(t *testing.T) {
	runPortalBFF(t, func(f *fixture, portal *httptest.Server, csrf string) {
		org := f.member.OrganizationID
		base := "organizations/" + org + "/"
		work := *f
		work.browser = browserClient()
		work.browser.Transport = f.server.Client().Transport
		eventSQL(t, f, "UPDATE phone_challenges SET created_at=created_at-interval '2 minutes' WHERE consumed_at IS NOT NULL")
		command, workID := loginWorkstation(t, &work, f.managementAPI, false)
		call := func(method, path, body string, want int) map[string]any {
			t.Helper()
			return portalAction(t, f, portal, method, path, csrf, body, want)
		}
		cli := func(method, path, body string) map[string]any {
			t.Helper()
			return command(0, body, "request", method, "/api/v1/"+path)["result"].(map[string]any)
		}
		created := command(0, "", "service", "create", "--organization", org, "--name", "Library worker", "--creation-key", newID())["result"].(map[string]any)
		account := created["id"].(string)
		inspect := func() map[string]any {
			t.Helper()
			state := command(0, "", "service", "inspect", "--organization", org, "--subject", account)["result"].(map[string]any)
			if !reflect.DeepEqual(state, call("GET", base+"service-activity/"+account, "", 200)) {
				t.Fatal("different service activity")
			}
			return state
		}
		before := inspect()
		command(4, "", "service", "inspect", "--organization", f.otherMember.OrganizationID, "--subject", account)
		call("GET", "organizations/"+f.otherMember.OrganizationID+"/service-activity/"+account, "", 403)
		call("GET", base+"service-activity/"+f.member.ID, "", 404)
		client := call("POST", base+"oidc-applications", `{"displayName":"Host","clientCredentials":true,"redirectUris":[]}`, 200)["application"].(map[string]any)["clientId"].(string)
		item := base + "service-accounts/" + account
		host := item + "/hosts/" + client
		proposal := cli("GET", host, "")
		change := fmt.Sprintf(`{"enabled":true,"expectedReview":%q}`, proposal["review"])
		approved := call("PUT", host, change, 200)
		call("PUT", host, change, 409)
		retire := func(r map[string]any, want int) {
			call("PATCH", item, fmt.Sprintf(`{"expectedRevision":1,"status":"retired","expectedImpact":%q}`, r["review"]), want)
		}
		retire(before, 409)
		f.seedAPIDomain(org, "catalog.example.test")
		resource := call("POST", base+"api-resources", `{"resourceUri":"https://catalog.example.test","displayName":"Catalog","scopes":[{"name":"read","description":"Read catalog","mode":"application"}]}`, 200)["id"].(string)
		for _, role := range []string{"resource", "client", "consumer", "subject"} {
			id := client
			if role == "subject" {
				id = account
			}
			path := base + "service-grants/" + id + "/" + resource
			previous := call("GET", path, "", 200)
			saved := cli("PUT", path, fmt.Sprintf(`{"authority":%q,"scopes":["read"],"expectedReview":%q}`, role, previous["review"]))
			if !reflect.DeepEqual(saved, call("GET", path, "", 200)) {
				t.Fatal("different decisions", role)
			}
		}
		state := inspect()
		route := state["routes"].([]any)[0].(map[string]any)
		if route["bindingId"] != approved["bindingId"] || route["credential"] != "secret" || len(route["permissions"].([]any)) != 1 {
			t.Fatal("incorrect host impact")
		}
		keys := base + "oidc-applications/" + client + "/service-keys"
		call("POST", keys, fmt.Sprintf(`{"operation":"register","publicKey":%q,"expectedReview":%q}`, makeServiceKey(t).public, call("GET", keys, "", 200)["review"]), 200)
		target := call("POST", base+"api-resources", `{"displayName":"Calendar","scopes":[{"name":"read","description":"View events","mode":"delegated"}]}`, 200)["id"].(string)
		policies := base + "continuing-delegations"
		proposed := command(0, "", "service", "continuing", "propose", "--organization", org, "--client", client, "--resource", target, "--use", "host", "--binding", approved["bindingId"].(string), "--permission", "read", "--presentation", "browser,backend")["result"].(map[string]any)
		policy := proposed["id"].(string)
		if !reflect.DeepEqual(call("GET", policies, "", 200)["items"].([]any)[0], proposed) {
			t.Fatal("portal and CLI proposals differ")
		}
		call("PUT", policies+"/"+policy, `{"operation":"approve","expectedRevision":1}`, 200)
		narrow := command(0, "", "service", "continuing", "narrow", "--organization", org, "--policy", policy, "--revision", "2", "--presentation", "backend", "--max-days", "20")["result"].(map[string]any)
		if narrow["active"] != true || !reflect.DeepEqual(narrow, call("GET", policies, "", 200)["items"].([]any)[0]) {
			t.Fatal("narrowed policy differs")
		}
		call("PUT", policies+"/"+policy, `{"operation":"withdraw","expectedRevision":3}`, 200)
		if len(command(0, "", "service", "continuing", "list", "--organization", org)["result"].(map[string]any)["items"].([]any)) != 0 {
			t.Fatal("withdrawn policy still available")
		}
		updated := cli("GET", host, "")
		cli("PUT", host, fmt.Sprintf(`{"enabled":false,"expectedReview":%q}`, updated["review"]))
		retire(state, 409)
		retire(inspect(), 200)
		if inspect()["status"] != "retired" {
			t.Fatal("retirement missing")
		}
		install := func(name string, expire bool) string {
			t.Helper()
			id, key := newID(), makeServiceKey(t)
			path := base + "service-enrollments/" + id
			prepared := call("POST", path, fmt.Sprintf(`{"operation":"prepare","displayName":%q,"publicKey":%q}`, name, key.public), 200)
			digest := sha256.Sum256([]byte(prepared["challenge"].(string)))
			signature, err := ecdsa.SignASN1(rand.Reader, key.private, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			proof := fmt.Sprintf(`{"operation":"activate","expectedReview":%q,"fingerprint":%q,"proof":%q}`, prepared["review"], prepared["fingerprint"], base64.RawURLEncoding.EncodeToString(signature))
			if cli("GET", path, "")["challenge"] != nil {
				t.Fatal("challenge disclosed")
			}
			if expire {
				eventSQL(t, f, "UPDATE service_enrollments SET expires_at=now()-interval '1 minute' WHERE status='pending'")
				if call("GET", path, "", 200)["status"] != "expired" {
					t.Fatal("expired invitation shown as live")
				}
				call("POST", path, proof, 409)
				return ""
			}
			receipt := cli("POST", path, proof)
			if !reflect.DeepEqual(receipt, call("GET", path, "", 200)) {
				t.Fatal("activation receipt mismatch")
			}
			return base + "service-accounts/" + receipt["serviceAccountId"].(string) + "/service-keys"
		}
		first, second := install("Nightly", false), install("Daily", false)
		install("Expired", true)
		one, two := cli("GET", first, ""), cli("GET", second, "")
		replace := fmt.Sprintf(`{"operation":"stage","publicKey":%q,"overlapMinutes":10,"expectedReview":%q}`, makeServiceKey(t).public, one["review"])
		if len(call("POST", first, replace, 200)["keys"].([]any)) != 2 || !reflect.DeepEqual(two, call("GET", second, "", 200)) {
			t.Fatal("rotation not isolated")
		}
		call("POST", first, replace, 409)
		batches := base + "service-grant-batches/" + resource
		clientIDs := []string{one["clientId"].(string), two["clientId"].(string)}
		for i, authority := range []string{"resource", "client", "consumer", "subject"} {
			input := map[string]any{"consumerId": org, "authority": authority, "clientIds": clientIDs, "scopes": []string{"read"}}
			preview := call("POST", batches, batchJSON(input), 200)
			if !reflect.DeepEqual(preview, cli("POST", batches, batchJSON(input))) {
				t.Fatal("different batch previews", authority)
			}
			selected := map[string]string{}
			for _, row := range batchRows(t, preview, 2) {
				if row.Status != "ready" || row.Review == "" {
					t.Fatal("missing batch review", authority)
				}
				selected[row.ClientID] = row.Review
			}
			input["expectedReviews"] = selected
			target := batches + "/" + newID()
			var saved, received map[string]any
			if i%2 == 0 {
				saved = cli("PUT", target, batchJSON(input))
				received = call("GET", target, "", 200)
			} else {
				saved = call("PUT", target, batchJSON(input), 200)
				received = cli("GET", target, "")
			}
			if !reflect.DeepEqual(saved, received) || batchRows(t, received, 2)[0].Status != "approved" {
				t.Fatal("inconsistent batch receipt", authority)
			}
		}
		events := "events?organizationId=" + org
		history := call("GET", events, "", 200)
		if !reflect.DeepEqual(history, cli("GET", events, "")) {
			t.Fatal("inconsistent administrator history")
		}
		raw, _ := json.Marshal(history)
		for _, s := range []string{"challenge", "proof", "PRIVATE KEY", "PUBLIC KEY", "memberid-installation-v1."} {
			if strings.Contains(string(raw), s) {
				t.Fatal("disclosed enrollment material")
			}
		}
		for _, s := range []string{workID, f.portalClientID, f.member.ID, account, "serviceAccount.trust", "serviceKey.stage"} {
			if !strings.Contains(string(raw), s) {
				t.Fatal("missing history attribution", s)
			}
		}
	})
}
