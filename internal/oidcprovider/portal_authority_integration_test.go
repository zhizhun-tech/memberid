//go:build integration

package oidcprovider

import (
	"net/http/httptest"
	"testing"
)

func TestPortalApplicationAuthority(t *testing.T) {
	runPortalBFF(t, func(f *fixture, portal *httptest.Server, csrf string) {
		call := func(method, path, body string, want int) map[string]any {
			t.Helper()
			return portalAction(t, f, portal, method, path, csrf, body, want)
		}
		_, direct := customerAdministration(t, f)
		enableDingTalk(t, f, true)
		org := "organizations/" + f.member.OrganizationID
		provider := call("GET", org+"/providers", "", 200)["items"].([]any)[0].(map[string]any)
		if provider["type"] != "dingtalk" || provider["displayName"] == "" {
			t.Fatal("missing connection")
		}
		created := call("POST", org+"/oidc-applications", `{"displayName":"Provisioning service","clientCredentials":true,"redirectUris":[]}`, 200)
		path := org + "/application-identities/" + created["application"].(map[string]any)["clientId"].(string)
		admin := path + "/administrator"
		provisioning := path + "/directory-provisioning"
		directory := path + "/directory-access/" + provider["id"].(string)
		initial := call("GET", path, "", 200)
		if initial["id"] == nil || initial["assigned"] != false || initial["directoryProvisioning"] != false {
			t.Fatal("automatic owner subject must have no assignment")
		}
		call("PUT", admin, `{"enabled":true,"directoryProvisioning":true}`, 400)
		call("GET", path+"/directory-access/not-a-provider", "", 400)
		call("PUT", admin, `{"enabled":true}`, 200)
		call("PUT", provisioning, `{"enabled":true}`, 200)
		if call("GET", directory, "", 200)["access"] != "provision" {
			t.Fatal("missing snapshot")
		}
		direct("PUT", directory, `{"access":"search"}`, 200)
		if call("GET", directory, "", 200)["access"] != "search" {
			t.Fatal("missing individual edit")
		}
		call("PUT", provisioning, `{"enabled":false}`, 200)
		if direct("GET", directory, "", 200)["access"] != "none" {
			t.Fatal("bulk revocation retained DingTalk permission")
		}
		call("PUT", directory, `{"access":"search"}`, 200)
		call("PUT", admin, `{"enabled":false}`, 200)
		state := call("GET", path, "", 200)
		if state["id"] != initial["id"] || state["assigned"] != false || state["directoryProvisioning"] != false || call("GET", directory, "", 200)["access"] != "search" {
			t.Fatal("independent access changed")
		}
		csrf = consumingPortal(t, f, portal, csrf)
		call("GET", path, "", 403)
		call("PUT", admin, `{"enabled":true}`, 403)
		call("PUT", directory, `{"access":"provision"}`, 403)
		if direct("GET", directory, "", 200)["access"] != "search" {
			t.Fatal("foreign change affected access")
		}
	})
}
