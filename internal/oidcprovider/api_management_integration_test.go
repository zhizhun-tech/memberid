//go:build integration

package oidcprovider

import (
	"fmt"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestApplicationManagementAuthorization(t *testing.T) {
	a := newApplicationAPI(t)
	sourceOwner, publisher, consumer := a.third, a.owner, a.consumer
	resources := appRoot + sourceOwner.OrganizationID + "/api-resources"
	const fields = `"displayName":"Reports","resourceUri":"https://reports.example.test","scopes":[{"name":"read","description":"Read totals"}]`
	a.request(consumer, "GET", resources, "", 403)
	a.request(sourceOwner, "POST", resources, `{"displayName":"Reports","resourceUri":"https://reports.example.test","scopes":[{"name":"write","name":"read","description":"Read totals"}]}`, 400)
	a.request(sourceOwner, "POST", resources, `{"displayName":"Reports","resourceUri":"https://reports.example.test","scopes":[{"Name":"read","description":"Read totals"}]}`, 400)
	a.seedAPIDomain(a.platform.OrganizationID, "example.test")
	for _, caller := range []identity.Member{sourceOwner, a.platform} {
		if got := a.request(caller, "POST", resources, "{"+fields+"}", 409); got["code"] != "verified_domain_required" {
			t.Fatal("expected proof by the API owner", got)
		}
	}
	a.seedAPIDomain(sourceOwner.OrganizationID, "reports.example.test")
	a.seedAPIDomain(publisher.OrganizationID, "details.example.test")
	source := a.request(sourceOwner, "POST", resources, "{"+fields+"}", 200)["id"].(string)
	sourcePath := resources + "/" + source
	a.request(sourceOwner, "GET", resources, "", 200)
	a.request(a.platform, "GET", sourcePath, "", 200)
	a.request(sourceOwner, "PATCH", sourcePath, `{"expectedRevision":1,"displayName":"Annual reports","scopes":[{"name":"read","description":"Read totals"}]}`, 200)
	a.request(sourceOwner, "PATCH", sourcePath, `{"expectedRevision":1,"enabled":false}`, 409)

	verifiers := sourcePath + "/verifiers"
	issue := fmt.Sprintf(`{"operation":"issue","expectedResourceRevision":2,"displayName":"Regional service","organizationIds":[%q]}`, consumer.OrganizationID)
	a.request(publisher, "POST", verifiers, issue, 403)
	v := a.request(sourceOwner, "POST", verifiers, issue, 200)
	if v["secret"] == nil || v["current"] != true {
		t.Fatal("missing initial credential")
	}
	stage := fmt.Sprintf(`{"operation":"stage","id":%q,"overlapMinutes":5,"expectedResourceRevision":2,"expectedRevision":1}`, v["id"])
	next := a.request(sourceOwner, "POST", verifiers, stage, 200)
	if next["secret"] == nil || next["secret"] == v["secret"] || next["overlapping"] != true {
		t.Fatal("expected a distinct overlapping credential")
	}
	a.request(sourceOwner, "POST", verifiers, stage, 409)
	a.request(sourceOwner, "GET", verifiers, "", 200)

	app := "/oidc-applications/" + exampleClientID
	a.request(publisher, "PUT", appRoot+publisher.OrganizationID+app+"/audience", `{"audience":"enrollable","expectedRevision":1}`, 200)
	enroll := appRoot + consumer.OrganizationID + app + "/enablement"
	a.request(consumer, "PUT", enroll, `{"enabled":true}`, 200)
	access := func(m identity.Member) string {
		return appRoot + m.OrganizationID + "/api-access/" + exampleClientID + "/" + source
	}
	propose := func(m identity.Member, decision string) string {
		t.Helper()
		review := a.request(m, "GET", access(m), "", 200)
		return fmt.Sprintf(`{"expectedReview":%q,"decisions":[%s]}`, review["review"], decision)
	}
	if review := a.request(consumer, "GET", access(consumer), "", 200); len(review["available"].([]any)) == 0 {
		t.Fatal("missing dynamic review")
	}
	offer := propose(sourceOwner, `{"authority":"resource","scopes":["read"]}`)
	domain := a.publisherDomain(publisher.OrganizationID, "publisher.example.test")
	a.request(publisher, "PUT", appRoot+publisher.OrganizationID+app+"/publisher-domain", setPublisher("", domain), 200)
	if review := a.request(sourceOwner, "GET", access(sourceOwner), "", 200); review["publisherDomain"] != "publisher.example.test" || review["resourceDomain"] != "reports.example.test" {
		t.Fatal("client and API domains", review)
	}
	a.request(sourceOwner, "PUT", access(sourceOwner), offer, 200)
	a.request(sourceOwner, "PUT", access(sourceOwner), offer, 409)
	pick := propose(publisher, `{"authority":"client","scopes":["read"]}`)
	a.request(publisher, "PUT", access(publisher), pick, 200)
	accept := propose(consumer, fmt.Sprintf(`{"authority":"consumer","scopes":["read"],"selections":[{"scope":"read","mode":"selected","memberIds":[%q],"groupIds":[]}]}`, consumer.ID))
	preview := access(consumer) + "/preview/" + consumer.ID
	before := a.request(consumer, "POST", preview, accept, 200)
	if len(before["before"].([]any)) != 0 || !before["after"].([]any)[0].(map[string]any)["eligible"].(bool) {
		t.Fatal("unexpected permission preview")
	}
	a.request(consumer, "PUT", access(consumer), accept, 200)
	a.request(consumer, "POST", preview, accept, 409)
	decision := a.request(consumer, "GET", access(consumer), "", 200)
	if decision["selectionNames"].(map[string]any)[consumer.ID] != consumer.DisplayName {
		t.Fatal("missing Member selection")
	}

	target := a.request(publisher, "POST", appRoot+publisher.OrganizationID+"/api-resources", `{"displayName":"Details","resourceUri":"https://details.example.test","scopes":[{"name":"read","description":"Read details"}]}`, 200)["id"].(string)
	body := fmt.Sprintf(`{"clientId":%q,"sourceId":%q,"sourceScope":"read","targetId":%q,"targetScopes":["read"]}`, exampleClientID, source, target)
	created := a.request(consumer, "POST", appRoot+consumer.OrganizationID+"/api-delegations", body, 200)
	delegation := func(m identity.Member) string {
		return appRoot + m.OrganizationID + "/api-delegations/" + created["id"].(string)
	}
	a.request(consumer, "GET", delegation(consumer), "", 200)
	a.request(sourceOwner, "GET", delegation(consumer), "", 403)
	if a.request(consumer, "PUT", delegation(consumer), `{"operation":"approve","expectedRevision":1}`, 200)["secret"] != nil {
		t.Fatal("consumer received actor secret")
	}
	a.request(sourceOwner, "PUT", delegation(sourceOwner), `{"operation":"approve","expectedRevision":1}`, 409)
	actor := a.request(sourceOwner, "PUT", delegation(sourceOwner), `{"operation":"approve","expectedRevision":2}`, 200)
	if actor["secret"] == nil || actor["actorClientId"] != created["id"] {
		t.Fatal("missing source credential")
	}
	final := a.request(publisher, "PUT", delegation(publisher), `{"operation":"approve","expectedRevision":3}`, 200)
	if final["active"] != true || final["secret"] != nil {
		t.Fatal("wrong activation or credential disclosure")
	}
	a.request(consumer, "PUT", delegation(consumer), `{"operation":"withdraw","expectedRevision":4}`, 200)
	a.request(sourceOwner, "PUT", delegation(sourceOwner), `{"operation":"approve","expectedRevision":5}`, 409)
	a.request(consumer, "PUT", enroll, `{"enabled":false}`, 200)
	a.request(consumer, "PUT", enroll, `{"enabled":true}`, 200)
	review := a.request(consumer, "GET", access(consumer), "", 200)
	if len(review["decisions"].([]any)[0].(map[string]any)["scopes"].([]any)) != 0 {
		t.Fatal("withdrawal revived API permissions")
	}
	a.request(consumer, "PUT", access(consumer), accept, 409)
}

func TestApplicationManagementAssignments(t *testing.T) {
	a := newApplicationAPI(t)
	_, apps := enableDingTalk(t, a.fixture, true)
	provider, err := apps.Inspect(t.Context(), a.owner.OrganizationID)
	if err != nil {
		t.Fatal(err)
	}
	base := appRoot + a.owner.OrganizationID
	reg := a.request(a.owner, "POST", base+"/oidc-applications", `{"displayName":"Provisioning service","clientCredentials":true,"redirectUris":[]}`, 200)
	client := reg["application"].(map[string]any)["clientId"].(string)
	path := base + "/application-identities/" + client
	admin := path + "/administrator"
	provision := path + "/directory-provisioning"
	directory := path + "/directory-access/" + provider.ProviderID
	a.request(a.consumer, "PUT", admin, `{"enabled":true}`, 403)
	a.request(a.owner, "PUT", admin, `{"enabled":true}`, 200)
	a.request(a.owner, "PUT", provision, `{"enabled":true}`, 200)
	if a.request(a.owner, "GET", directory, "", 200)["access"] != "provision" {
		t.Fatal("missing snapshot grant")
	}
	a.request(a.owner, "PUT", provision, `{"enabled":false}`, 200)
	if a.request(a.owner, "GET", directory, "", 200)["access"] != "none" {
		t.Fatal("snapshot grant survived removal")
	}
	a.request(a.third, "PUT", directory, `{"access":"provision"}`, 403)
	a.request(a.owner, "PUT", directory, `{"access":"search"}`, 200)
	a.request(a.owner, "PUT", admin, `{"enabled":false}`, 200)
	state := a.request(a.owner, "GET", path, "", 200)
	if state["assigned"] != false || state["directoryProvisioning"] != false || state["memberDirectoryRead"] != false || state["groupDirectoryRead"] != false || state["enrollmentRead"] != false {
		t.Fatal("unexpected coupling between access decisions")
	}
	if a.request(a.owner, "GET", directory, "", 200)["access"] != "search" {
		t.Fatal("independent connection decision lost")
	}
}
