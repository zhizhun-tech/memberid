//go:build integration

package oidcprovider

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestPortalResourceScopeRoundTrip(t *testing.T) {
	runPortalBFF(t, func(f *fixture, portal *httptest.Server, csrf string) {
		path := "organizations/" + f.member.OrganizationID + "/api-resources"
		for _, guide := range []string{"", "https://docs.example.test/0.16.0/api/", "https://docs.example.test/next/api/", ""} {
			f.service.configuration.ServiceDocumentation = guide
			discovery := jsonObject(t, f.call(f.browser, "GET", "/.well-known/openid-configuration", nil, nil))
			list := portalAction(t, f, portal, "GET", path, csrf, "", 200)
			if list["issuer"] != f.server.URL || discovery["service_documentation"] != list["serviceDocumentation"] ||
				guide == "" && list["serviceDocumentation"] != nil || guide != "" && list["serviceDocumentation"] != guide {
				t.Fatal("unexpected integration metadata")
			}
		}
		var scopes []map[string]string
		for i := range 64 {
			scopes = append(scopes, map[string]string{
				"name": fmt.Sprintf("read%d", i), "description": strings.Repeat("查", 130),
				"mode": "delegated", "consentBy": "member", "clientPolicy": "open",
			})
		}
		create, _ := json.Marshal(map[string]any{"displayName": "Inbox", "scopes": scopes})
		resource := portalAction(t, f, portal, "POST", path, csrf, string(create), 200)
		item := path + "/" + resource["id"].(string)
		edit, _ := json.Marshal(map[string]any{"expectedRevision": resource["revision"], "displayName": "Inbox 2", "scopes": resource["scopes"]})
		if len(create) >= 32<<10 || len(edit) <= 32<<10 {
			t.Fatal("fixture must cross the former edit limit")
		}
		updated := portalAction(t, f, portal, "PATCH", item, csrf, string(edit), 200)
		if updated["displayName"] != "Inbox 2" || !reflect.DeepEqual(resource["scopes"], updated["scopes"]) {
			t.Fatal("scope definitions changed during rename")
		}
		portalAction(t, f, portal, "POST", path, csrf, string(create)+strings.Repeat(" ", 256<<10), 400)
		for _, scope := range scopes {
			scope["description"] = strings.Repeat("查<&🔎", 64)
		}
		large, _ := json.Marshal(map[string]any{"displayName": "Archive", "scopes": scopes})
		portalAction(t, f, portal, "POST", path, csrf, string(large), 200)
	})
}

func TestPortalAPIAccess(t *testing.T) {
	runPortalBFF(t, func(f *fixture, portal *httptest.Server, csrf string) {
		call := func(method, path, body string, want int) map[string]any {
			t.Helper()
			return portalAction(t, f, portal, method, path, csrf, body, want)
		}
		_, direct := customerAdministration(t, f)
		owner := "organizations/" + f.member.OrganizationID
		consumer := "organizations/" + f.otherMember.OrganizationID
		const policy = "/api-consent-policy"
		change := `{"policy":"members","expectedRevision":1}`
		if call("GET", owner+policy, "", 200)["policy"] != "administrators" || call("PUT", owner+policy, change, 200)["policy"] != "members" {
			t.Fatal("incorrect portal consent policy")
		}
		call("PUT", owner+policy, change, 409)
		resources := owner + "/api-resources"
		const scopes = `"scopes":[{"name":"read","description":"Read totals"}]`
		if got := call("POST", resources, `{"displayName":"Reports","resourceUri":"https://reports.example.test",`+scopes+"}", 409); got["code"] != "verified_domain_required" {
			t.Fatal("missing verification guidance", got)
		}
		f.seedAPIDomain(f.member.OrganizationID, "example.test")
		extra := call("POST", resources, `{"displayName":"Temporary",`+scopes+"}", 200)["id"].(string)
		deleted := resources + "/" + extra
		call("POST", deleted+"/lifecycle", `{"expectedRevision":1,"operation":"purge"}`, 409)
		receipt := call("POST", deleted+"/lifecycle", `{"expectedRevision":1,"operation":"delete"}`, 200)
		if row := call("GET", deleted, "", 200); row["recoverUntil"] == nil || row["recoverUntil"] != receipt["recoverUntil"] || row["restoreEnabled"] != true || row["enabled"] != false {
			t.Fatal("missing recovery details", row)
		}
		call("POST", deleted+"/lifecycle", `{"expectedRevision":2,"operation":"restore"}`, 200)
		call("POST", deleted+"/lifecycle", `{"expectedRevision":3,"operation":"delete"}`, 200)
		call("POST", deleted+"/lifecycle", `{"expectedRevision":4,"operation":"purge"}`, 200)
		call("GET", deleted, "", 404)
		source := call("POST", resources, `{"displayName":"Reports","resourceUri":"https://reports.example.test",`+scopes+"}", 200)["id"].(string)
		target := call("POST", resources, `{"displayName":"Details","resourceUri":"https://details.example.test",`+scopes+"}", 200)["id"].(string)
		path := resources + "/" + source
		details := resources + "/" + target
		call("PATCH", details, `{"expectedRevision":1,"customUris":["https://details.example.test","https://details.example.test/new"]}`, 200)
		if got := call("PATCH", details, `{"expectedRevision":2,"customUris":[]}`, 200); got["resourceUri"] != "api://"+target || len(got["customUris"].([]any)) != 0 {
			t.Fatal("portal did not clear the custom URIs", got)
		}
		call("PATCH", details, `{"expectedRevision":3,"customUris":["https://details.example.test","https://details.example.test/v2"]}`, 200)
		call("GET", resources, "", 200)
		call("GET", path, "", 200)
		call("PATCH", path, `{"expectedRevision":1,"displayName":"Updated",`+scopes+"}", 200)
		direct("PATCH", path, `{"expectedRevision":1,"enabled":false}`, 409)
		verifiers := path + "/verifiers"
		issue := fmt.Sprintf(`{"operation":"issue","expectedResourceRevision":2,"displayName":"Regional service","organizationIds":[%q]}`, f.otherMember.OrganizationID)
		v := call("POST", verifiers, issue, 200)
		stage := fmt.Sprintf(`{"operation":"stage","id":%q,"overlapMinutes":5,"expectedResourceRevision":2,"expectedRevision":1}`, v["id"])
		next := call("POST", verifiers, stage, 200)
		if next["secret"] == nil || next["secret"] == v["secret"] || next["overlapping"] != true {
			t.Fatal("missing new verifier credential")
		}
		call("POST", verifiers, stage, 409)
		if call("GET", verifiers, "", 200)["items"].([]any)[0].(map[string]any)["secret"] != nil {
			t.Fatal("secret shown again")
		}
		regs := owner + "/oidc-applications"
		created := call("POST", regs, `{"displayName":"Workspace","redirectUris":["https://rp.example.test/cb"]}`, 200)
		id := created["application"].(map[string]any)["clientId"].(string)
		check := "/applications/" + id + "/configuration-check"
		initial := call("GET", owner+check, "", 200)
		if !initial["owner"].(bool) || len(initial["blockers"].([]any)) != 0 || len(initial["permissions"].(map[string]any)["items"].([]any)) != 0 {
			t.Fatal(initial)
		}
		call("GET", owner+check+"?memberId="+f.member.ID, "", 400)
		call("PUT", regs+"/"+id+"/audience", `{"expectedRevision":1,"audience":"enrollable"}`, 200)
		call("PUT", regs+"/"+id+"/status", `{"expectedRevision":2,"enabled":false}`, 200)
		call("PATCH", path, `{"expectedRevision":2,"enabled":false}`, 200)
		call("PATCH", path, `{"expectedRevision":3,"customUris":["https://reports.example.test","https://reports.example.test/v2"]}`, 200)
		route := "/api-access/" + id + "/" + source
		review := call("GET", owner+route, "", 200)
		if review["applicationPaused"] != true || review["resourceEnabled"] != false {
			t.Fatal("missing suspension on permission review", review)
		}
		offer := fmt.Sprintf(`{"expectedReview":%q,"decisions":[{"authority":"resource","scopes":["read"]},{"authority":"client","scopes":["read"]}]}`, review["review"])
		call("PUT", owner+route, offer, 200)
		permissions := "/api-access/" + id
		if paused := call("GET", owner+check, "", 200); paused["blockers"].([]any)[0] != "applicationDisabled" {
			t.Fatal(paused)
		}
		inventory := "/api-access?q=Workspace&authority=resource"
		summary := call("GET", owner+inventory, "", 200)["items"].([]any)[0].(map[string]any)
		if summary["clientId"] != id || summary["resourceId"] != source || summary["applicationPaused"] != true || summary["resourceEnabled"] != false || len(summary["decisions"].([]any)) != 3 {
			t.Fatal(summary)
		}
		row := call("GET", owner+permissions, "", 200)["items"].([]any)[0].(map[string]any)
		if row["applicationPaused"] != true || row["enabled"] != false {
			t.Fatal("missing suspension on permission list", row)
		}
		call("PATCH", path, `{"expectedRevision":4,"enabled":true}`, 200)
		call("PUT", regs+"/"+id+"/status", `{"expectedRevision":3,"enabled":true}`, 200)
		if len(call("GET", owner+permissions+"?after="+source, "", 200)["items"].([]any)) != 0 {
			t.Fatal("unexpected permission page")
		}
		if row["resourceId"] != source || row["declared"].([]any)[0] != "read" || len(row["approved"].([]any)) != 0 {
			t.Fatal("declaring a permission implied approval")
		}
		direct("PUT", owner+route, offer, 409)
		csrf = consumingPortal(t, f, portal, csrf)
		call("GET", owner+policy, "", 403)
		call("PUT", owner+policy, change, 403)
		if call("GET", consumer+policy, "", 200)["policy"] != "administrators" {
			t.Fatal("changed another organization's policy")
		}
		call("GET", owner+permissions, "", 403)
		call("GET", owner+inventory, "", 403)
		call("GET", owner+check, "", 403)
		call("GET", consumer+check, "", 404)
		call("GET", consumer+permissions, "", 404)
		call("GET", resources, "", 403)
		call("POST", verifiers, issue, 403)
		enrolled := consumer + "/oidc-applications/" + id + "/enablement"
		call("PUT", enrolled, `{"enabled":true}`, 200)
		current := call("GET", consumer+check, "", 200)
		pending := current["permissions"].(map[string]any)["items"].([]any)[0].(map[string]any)
		if current["owner"] != false || current["enabled"] != true || current["consentPolicy"] != "administrators" || len(current["blockers"].([]any)) != 0 || pending["declared"].([]any)[0] != "read" || len(pending["approved"].([]any)) != 0 || pending["clientRestricted"] != true {
			t.Fatal(current)
		}
		access := consumer + route
		review = call("GET", access, "", 200)
		accept := fmt.Sprintf(`{"expectedReview":%q,"decisions":[{"authority":"consumer","scopes":["read"],"selections":[{"scope":"read","mode":"selected","memberIds":[%q],"groupIds":[]}]}]}`, review["review"], f.otherMember.ID)
		preview := access + "/preview/" + f.otherMember.ID
		if result := call("POST", preview, accept, 200); len(result["before"].([]any)) != 0 || result["after"].([]any)[0].(map[string]any)["eligible"] != true {
			t.Fatal("incorrect preview")
		}
		call("PUT", access, accept, 200)
		if approved := call("GET", consumer+check, "", 200)["permissions"].(map[string]any)["items"].([]any)[0].(map[string]any); approved["approved"].([]any)[0] != "read" {
			t.Fatal(approved)
		}
		consents := "/api-consents/" + id
		personal := consents + "?source=personal"
		eventSQL(t, f, fmt.Sprintf(`INSERT INTO oauth_personal_consents(organization_id,member_id,client_id,scope_id,recipient,permission,offline,approved_order)
 SELECT '%s','%s','%s',i.id,r.resource_uri,r.id::text||'/read',false,nextval('authentication_order')
 FROM oauth_api_resources r JOIN oauth_api_scope_identities i ON i.resource_id=r.id AND NOT i.retired
 WHERE r.id='%s' AND i.name='read'`, f.otherMember.OrganizationID, f.otherMember.ID, id, source))
		call("GET", owner+personal, "", 403)
		direct("GET", consumer+personal, "", 403)
		rows := call("GET", consumer+personal, "", 200)["items"].([]any)
		if len(rows) != 1 || len(call("GET", consumer+consents+"?source=organization", "", 200)["items"].([]any)) != 0 {
			t.Fatal("incorrect consent source")
		}
		approval := rows[0].(map[string]any)
		if approval["memberId"] != f.otherMember.ID || approval["organizationCoverage"] != "none" {
			t.Fatal("wrong personal consent")
		}
		body := fmt.Sprintf(`{"consentId":%q,"expectedReview":%q}`, approval["consentId"], approval["review"])
		withdraw := consents + "/withdraw"
		call("POST", owner+withdraw, body, 403)
		direct("POST", consumer+withdraw, body, 403)
		call("POST", consumer+withdraw, body, 200)
		call("POST", consumer+withdraw, body, 409)
		if len(call("GET", consumer+personal, "", 200)["items"].([]any)) != 0 {
			t.Fatal("portal withdrawal was not applied")
		}
		if row := call("GET", consumer+permissions, "", 200)["items"].([]any)[0].(map[string]any); row["approved"].([]any)[0] != "read" {
			t.Fatal("missing local approval")
		}
		call("POST", preview, accept, 409)
		proposal := fmt.Sprintf(`{"clientId":%q,"sourceId":%q,"sourceScope":"read","targetId":%q,"targetScopes":["read"]}`, id, source, target)
		proposed := call("POST", consumer+"/api-delegations", proposal, 200)
		if got := proposed["target"].(map[string]any)["customUris"].([]any); len(got) != 2 || got[1] != "https://details.example.test/v2" {
			t.Fatal("incomplete delegation target", got)
		}
		delegation := "/api-delegations/" + proposed["id"].(string)
		call("GET", consumer+delegation, "", 200)
		if call("PUT", consumer+delegation, `{"operation":"approve","expectedRevision":1}`, 200)["secret"] != nil {
			t.Fatal("wrong organization received the secret")
		}
		direct("PUT", owner+delegation, `{"operation":"approve","expectedRevision":1}`, 409)
		actor := direct("PUT", owner+delegation, `{"operation":"approve","expectedRevision":2}`, 200)
		if actor["secret"] == nil || actor["active"] != true {
			t.Fatal("missing active source credential")
		}
		call("PUT", consumer+delegation, `{"operation":"withdraw","expectedRevision":3}`, 200)
		call("PUT", enrolled, `{"enabled":false}`, 200)
		call("GET", consumer+check, "", 404)
		if len(call("GET", consumer+"/api-access?q="+id, "", 200)["items"].([]any)) != 0 {
			t.Fatal("lost enrollment still listed")
		}
		call("PUT", enrolled, `{"enabled":true}`, 200)
		call("PUT", access, accept, 409)
	})
}
