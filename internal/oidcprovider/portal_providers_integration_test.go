//go:build integration

package oidcprovider

import (
	"crypto/rand"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
)

func TestPortalProviders(t *testing.T) {
	ding := new(checkingDirectory)
	ding.check = func(_, _, _, query string) (dingtalk.DirectoryCheck, error) {
		if query != "Example" {
			t.Error("wrong sample query")
		}
		return dingtalk.DirectoryCheck{ApplicationToken: dingtalk.Observation{Status: "verified"}}, nil
	}
	fei := new(testFeishu)
	runPortalWithProviders(t, ding, fei, func(f *fixture, portal *httptest.Server, csrf string) {
		secret := config.RandomSecret()
		token, key := rand.Text(), strings.Repeat(rand.Text(), 2)[:43]
		call := func(method, path, body string, want int) map[string]any {
			t.Helper()
			got := portalAction(t, f, portal, method, path, csrf, body, want)
			if strings.Contains(fmt.Sprint(got), secret) || strings.Contains(fmt.Sprint(got), token) || strings.Contains(fmt.Sprint(got), key) {
				t.Fatal("secret in response")
			}
			return got
		}
		org := "organizations/" + f.member.OrganizationID
		call("GET", "organizations/"+f.otherMember.OrganizationID+"/directory-sync", "", 403)
		call("GET", org+"/directory-sync", "", 200)
		call("GET", org+"/directory-sync?after=invalid", "", 400)
		call("POST", org+"/members/"+f.member.ID+"/directory-sync", fmt.Sprintf(`{"action":"retryProfile","bindingId":%q,"mappingRevision":1,"usernameSource":"none"}`, f.member.ID), 409)
		sources := org + "/providers"
		foreign := "organizations/" + f.otherMember.OrganizationID + "/providers"
		call("GET", foreign, "", 403)
		call("GET", sources+"?unused=1", "", 400)
		single := org + "/dingtalk-application"
		call("GET", single, "", 404)
		credentials := fmt.Sprintf(`{"corpId":"example-corp","clientId":"example-client","clientSecret":%q,"expectedRevision":0}`, secret)
		id := call("PUT", single, credentials, 200)["providerId"].(string)
		call("PUT", single, credentials, 409)
		call("GET", single, "", 200)
		path := sources + "/dingtalk/" + id
		update := `{"displayName":"Team","tenantId":"example-corp","clientId":"example-client","enabled":true,"expectedRevision":1}`
		call("PUT", path, update, 200)
		call("PUT", path, update, 409)
		callback := fmt.Sprintf(`{"displayName":"Team","tenantId":"example-corp","clientId":"example-client","enabled":true,"expectedRevision":2,"directoryCallback":{"expectedRevision":0,"token":%q,"encryptionKey":%q}}`, token, key)
		call("PUT", foreign+"/dingtalk/"+id, callback, 403)
		call("PUT", path, strings.Replace(callback, key, "short", 1), 400)
		call("PUT", path, callback, 200)
		call("PUT", path, callback, 409)
		item := call("GET", sources, "", 200)["items"].([]any)[0].(map[string]any)
		if item["callbackRevision"] != float64(1) || item["revision"] != float64(2) || !strings.HasSuffix(fmt.Sprint(item["directoryCallbackUrl"]), "/directory-events/dingtalk/"+id) {
			t.Fatal("missing callback status")
		}
		rotate := fmt.Sprintf(`{"corpId":"example-corp","clientId":"example-client","clientSecret":%q,"expectedRevision":2}`, config.RandomSecret())
		if item := call("PUT", single, rotate, 200); item["displayName"] != "Team" || item["enabled"] != true {
			t.Fatal("presentation changed")
		}
		create := fmt.Sprintf(`{"displayName":"Feishu","tenantId":"example-tenant","clientId":"cli_first","clientSecret":%q,"enabled":true,"usernameSource":"jobNumber"}`, secret)
		call("POST", foreign+"/feishu", create, 403)
		call("POST", sources+"/unknown", create, 400)
		other := sources + "/feishu/" + call("POST", sources+"/feishu", create, 200)["id"].(string)
		feishuConfig := fmt.Sprintf(`{"displayName":"Feishu","tenantId":"example-tenant","clientId":"cli_first","enabled":true,"expectedRevision":1,"directoryEventsEnabled":true,"profileMapping":{"email":"enterpriseEmail","displayName":"englishName","workFields":["jobTitle","department"],"revision":0},"directoryCallback":{"expectedRevision":0,"token":%q,"encryptionKey":%q}}`, token, key)
		call("PUT", strings.Replace(other, sources, foreign, 1), feishuConfig, 403)
		call("PUT", other, feishuConfig, 200)
		call("PUT", other, feishuConfig, 409)
		saved := call("GET", sources, "", 200)["items"].([]any)[1].(map[string]any)
		if mapping, ok := saved["profileMapping"].(map[string]any); !ok || fmt.Sprint(mapping["workFields"]) != "[department jobTitle]" || mapping["displayName"] != "englishName" || mapping["email"] != "enterpriseEmail" || mapping["revision"] != float64(1) {
			t.Fatal("profile mapping not saved")
		}
		if saved["directoryEventsEnabled"] != true || saved["callbackRevision"] != float64(1) || saved["revision"] != float64(1) || !strings.Contains(fmt.Sprint(saved["directoryCallbackUrl"]), "/directory-events/feishu/") {
			t.Fatal("missing Feishu event settings")
		}
		call("PUT", other, `{"displayName":"Feishu","tenantId":"example-tenant","clientId":"cli_first","enabled":true,"expectedRevision":1,"profileMapping":{"email":"enterpriseEmail","workFields":[],"revision":1}}`, 200)
		cleared := call("GET", sources, "", 200)["items"].([]any)[1].(map[string]any)["profileMapping"].(map[string]any)
		if cleared["workFields"] != nil || cleared["displayName"] != "englishName" || cleared["revision"] != float64(2) {
			t.Fatal("clearing work fields changed other mappings")
		}
		fei.revoked.Store(true)
		if result := call("POST", other+"/check", "", 200); result["status"] != "denied" {
			t.Fatal("missing denial")
		}
		fei.revoked.Store(false)
		for _, p := range []string{path, other} {
			call("POST", p+"/check", "{}", 400)
			if result := call("POST", p+"/check", "", 200); result["status"] != "accepted" {
				t.Fatal("missing acceptance")
			}
			call("POST", p+"/directory-check", `{"query":"Example"}`, 200)
		}
		if len(call("GET", sources, "", 200)["items"].([]any)) != 2 {
			t.Fatal("wrong organization list")
		}
		impact := call("GET", path+"/deletion-impact", "", 200)
		deletion := fmt.Sprintf(`{"expectedRevision":%.0f,"affectedMembers":0,"losingLastSignIn":0}`, impact["revision"])
		call("DELETE", path, deletion, 400)
		reviewedAction(t, f, portal, "DELETE", path, csrf, deletion, 409, strings.Repeat("a", 64))
		reviewedAction(t, f, portal, "DELETE", path, csrf, deletion, 200, impact["confirmation"].(string))
		call("GET", path+"/deletion-impact", "", 404)
		call("GET", other+"/deletion-impact", "", 200)
	})
}
