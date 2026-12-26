//go:build integration

package oidcprovider

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"reflect"
	"testing"

	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/managementsdk"
)

func TestDirectoryGrantReview(t *testing.T) {
	a := newApplicationAPI(t)
	ctx := t.Context()
	owner, consumer := appRoot+a.owner.OrganizationID, appRoot+a.consumer.OrganizationID
	reg := a.request(a.owner, "POST", owner+"/oidc-applications", `{"displayName":"Records","clientCredentials":true,"audience":"enrollable","redirectUris":[]}`, 200)
	client := reg["application"].(map[string]any)["clientId"].(string)
	own := owner + "/directory-grants/" + client
	list := consumer + "/directory-grants"
	item := list + "/" + client
	use := consumer + "/oidc-applications/" + client
	initial := a.request(a.owner, "GET", own, "", 200)
	domain := a.publisherDomain(a.owner.OrganizationID, "directory.example.test")
	a.request(a.owner, "PUT", owner+"/oidc-applications/"+client+"/publisher-domain", setPublisher("", domain), 200)
	if view := a.request(a.owner, "GET", own, "", 200); view["publisherDomain"] != "directory.example.test" {
		t.Fatal(view)
	}
	if initial["revision"] != float64(0) || initial["configured"].(map[string]any)["enrollmentRead"] != false || initial["reason"] != "notGranted" {
		t.Fatal(initial)
	}
	a.request(a.owner, "GET", owner+"/directory-grants/"+exampleClientID, "", 404)
	a.request(a.consumer, "GET", item, "", 404)
	a.request(a.owner, "GET", list, "", 403)
	a.request(a.platform, "GET", appRoot+a.platform.OrganizationID+"/directory-grants", "", 403)
	a.request(a.third, "GET", own, "", 403)
	a.request(a.owner, "PUT", own, `{"expectedRevision":0,"memberAccess":"read","groupDirectoryRead":false}`, 400)
	a.request(a.owner, "PUT", own, `{"expectedRevision":0,"memberAccess":"none","groupDirectoryRead":false,"enrollmentRead":true}`, 200)
	a.request(a.owner, "PUT", owner+"/application-identities/"+client+"/administrator", `{"enabled":true}`, 200)
	secret := "Basic " + base64.StdEncoding.EncodeToString([]byte(client+":"+reg["clientSecret"].(string)))
	app := identity.Member{ID: client}
	a.tokens[client] = a.applicationToken(secret, a.owner.OrganizationID, 200)
	a.request(app, "GET", own, "", 403)
	a.request(app, "GET", owner+"/api-access", "", 403)
	a.request(app, "GET", owner+"/applications/"+exampleClientID+"/configuration-check", "", 403)
	a.request(app, "PUT", own, `{"expectedRevision":1,"memberAccess":"read","groupDirectoryRead":false,"enrollmentRead":true}`, 403)

	a.request(a.consumer, "PUT", use+"/enablement", `{"enabled":true}`, 200)
	review := a.request(a.consumer, "GET", item, "", 200)
	if review["publisherDomain"] != "directory.example.test" {
		t.Fatal("publisher missing at external enrollment", review)
	}
	write := func(activation any, selection int) string {
		return fmt.Sprintf(`{"expectedRevision":0,"expectedActivationId":%q,"memberAccess":"lookup","groupDirectoryRead":true,"expectedGroupSelectionRevision":%d}`, activation, selection)
	}
	a.request(a.consumer, "PUT", use+"/enablement", `{"enabled":false}`, 200)
	a.request(a.consumer, "PUT", use+"/enablement", `{"enabled":true}`, 200)
	a.request(a.consumer, "PUT", item, write(review["activationId"], 1), 409)
	activation := a.request(a.consumer, "GET", item, "", 200)["activationId"]
	group := a.request(a.consumer, "POST", consumer+"/groups", `{"displayName":"Selected"}`, 200)
	a.request(a.consumer, "PUT", use+"/group-visibility", fmt.Sprintf(`{"revision":1,"activationId":%q,"groupIds":[%q]}`, activation, group["id"]), 200)
	a.request(a.consumer, "PUT", item, write(activation, 1), 409)
	for _, body := range []string{
		`{"expectedRevision":0,"memberAccess":"read","groupDirectoryRead":false,"enrollmentRead":false}`,
		`{"expectedRevision":0,"memberAccess":"lookup","groupDirectoryRead":null}`,
		`{"expectedRevision":0,"memberAccess":"read","MemberAccess":"lookup","groupDirectoryRead":true}`,
		`{"expectedRevision":0,"memberAccess":"read","memberAccess":"none","groupDirectoryRead":false}`,
		`{"memberAccess":"lookup","groupDirectoryRead":true}`,
		`{"expectedRevision":0,"memberAccess":"lookup","groupDirectoryRead":true}`,
	} {
		a.request(a.consumer, "PUT", item, body, 400)
	}
	granted := a.request(a.consumer, "PUT", item, write(activation, 2), 200)
	if granted["selectedGroupCount"] != float64(1) || granted["relationship"] != "consumer" ||
		!reflect.DeepEqual(granted["effective"], map[string]any{"memberAccess": "lookup", "groupDirectoryRead": true}) {
		t.Fatal(granted)
	}
	items := a.request(a.consumer, "GET", list+"?permission=lookup&status=active&limit=1&clientId="+client, "", 200)["items"].([]any)
	if len(items) != 1 || !reflect.DeepEqual(items[0], granted) {
		t.Fatal(items)
	}
	if len(a.request(a.consumer, "GET", list+"?permission=read", "", 200)["items"].([]any)) != 0 {
		t.Fatal("lookup implied enumeration")
	}
	for _, q := range []string{"?limit=101", "?status=other", "?clientId=bad", "?permission=read&permission=lookup", "?other=true"} {
		a.request(a.consumer, "GET", list+q, "", 400)
	}
	a.request(a.consumer, "PUT", item, `{"expectedRevision":1,"memberAccess":"read","groupDirectoryRead":false,"enrollmentRead":true}`, 400)
	a.request(a.consumer, "PUT", item, write(activation, 2), 409)

	roots := x509.NewCertPool()
	roots.AddCert(a.server.Certificate())
	sdk, err := managementsdk.New(managementsdk.Config{Origin: a.server.URL, RootCAs: roots, AccessToken: func(context.Context) (string, error) { return a.tokens[a.consumer.ID], nil }})
	if err != nil {
		t.Fatal(err)
	}
	input := api.DirectoryGrantChange{ExpectedRevision: 1, MemberAccess: "read", GroupDirectoryRead: true}
	updated, err := sdk.ReplaceDirectoryGrantWithResponse(ctx, a.consumer.OrganizationID, client, nil, input)
	if err != nil || updated.JSON200 == nil || updated.JSON200.Revision != 2 {
		t.Fatal("SDK change", err)
	}
	events, err := a.store.ManagementEvents(ctx, a.consumer.OrganizationID, "", 0)
	if err != nil || len(events) == 0 || events[0].Actor != a.consumer.ID || events[0].Snapshot.CallingClientID != a.clientID ||
		events[0].Snapshot.RequestID != updated.HTTPResponse.Header.Get("X-Request-ID") || events[0].Links.ApplicationID != client {
		t.Fatal("incorrect audit", err)
	}
	one, err := sdk.GetDirectoryGrantWithResponse(ctx, a.consumer.OrganizationID, client, nil)
	if err != nil || !reflect.DeepEqual(one.JSON200, updated.JSON200) {
		t.Fatal("SDK review", err)
	}
	input.ExpectedRevision = 2
	unchanged, err := sdk.ReplaceDirectoryGrantWithResponse(ctx, a.consumer.OrganizationID, client, nil, input)
	if err != nil || !reflect.DeepEqual(one.JSON200, unchanged.JSON200) {
		t.Fatal("no-op edit", err)
	}
	a.request(a.owner, "PUT", owner+"/oidc-applications/"+client+"/status", `{"expectedRevision":1,"enabled":false}`, 200)
	disabled := a.request(a.platform, "GET", list+"?status=inactive", "", 200)["items"].([]any)[0].(map[string]any)
	if disabled["reason"] != "clientDisabled" || disabled["configured"].(map[string]any)["memberAccess"] != "read" ||
		disabled["effective"].(map[string]any)["memberAccess"] != "none" {
		t.Fatal(disabled)
	}
	revoked := a.request(a.consumer, "PUT", item, `{"expectedRevision":2,"memberAccess":"none","groupDirectoryRead":false}`, 200)
	if revoked["revision"] != float64(3) {
		t.Fatal(revoked)
	}
	a.request(a.consumer, "PUT", item, `{"expectedRevision":3,"memberAccess":"lookup","groupDirectoryRead":false}`, 403)
	ageManagementLogin(t, a.fixture)
	a.request(a.owner, "PUT", own, `{"expectedRevision":1,"memberAccess":"none","groupDirectoryRead":false,"enrollmentRead":false}`, 401)
}

func TestDirectoryMigrationDecisions(t *testing.T) {
	a := newApplicationAPI(t)
	ctx := t.Context()
	owner, consumer := appRoot+a.owner.OrganizationID, appRoot+a.consumer.OrganizationID
	base := consumer + "/directory-grants"
	db := a.store.Database()
	pending := func(name string) string {
		t.Helper()
		reg := a.request(a.owner, "POST", owner+"/oidc-applications", fmt.Sprintf(`{"displayName":%q,"clientCredentials":true,"audience":"enrollable","redirectUris":[]}`, name), 200)
		client := reg["application"].(map[string]any)["clientId"].(string)
		evidence := identity.DirectoryPreflightPair{OrganizationID: a.consumer.OrganizationID, ClientID: client, OwnerOrganizationID: a.owner.OrganizationID,
			MemberRead:         identity.DirectoryDisposition{Status: "pendingReview", Reason: "withdrawn"},
			GroupDirectoryRead: identity.DirectoryDisposition{Status: "pendingReview", Reason: "withdrawn"},
			EnrollmentRead:     identity.DirectoryDisposition{Status: "inactive", Reason: "notGranted"}}
		_, err := db.Exec(ctx, `WITH history AS (
   INSERT INTO directory_grant_migrations(organization_id,client_id,source_version,snapshot,pending_review) VALUES ($1,$2,58,$3,true)
  ), withdrawal AS (
   INSERT INTO application_withdrawals(organization_id,application_id,resource_kind) VALUES ($1,$2,'oidcApplication')
  ) INSERT INTO management_application_identities(id,organization_id,client_id,assigned,revision,directory_revision)
  VALUES(gen_random_uuid(),$1,$2,false,1,1)`, a.consumer.OrganizationID, client, evidence)
		if err != nil {
			t.Fatal(err)
		}
		return client
	}
	client, another, disabled := pending("Reader"), pending("Existing customer"), pending("Inactive")
	item := base + "/" + client
	path := item + "/migration-decisions"
	page := a.request(a.consumer, "GET", base+"?status=pendingReview&limit=1", "", 200)
	cursor := page["nextAfter"].(string)
	rest := a.request(a.consumer, "GET", base+"?status=pendingReview&after="+cursor, "", 200)
	if len(rest["items"].([]any)) != 2 || rest["nextAfter"] != nil {
		t.Fatal(rest)
	}
	before := a.request(a.consumer, "GET", item, "", 200)
	if !reflect.DeepEqual(before["pending"].(map[string]any)["decisions"], []any{"revoke", "enroll"}) ||
		before["effective"].(map[string]any)["memberAccess"] != "none" {
		t.Fatal(before)
	}
	const enroll = `{"expectedRevision":1,"decision":"enroll","signInPolicy":"block","memberAccess":"lookup"}`
	a.request(a.owner, "POST", path, enroll, 403)
	for _, bad := range []string{
		`{"expectedRevision":1,"decision":"enroll","memberAccess":"read"}`,
		`{"expectedRevision":1,"decision":"enroll","memberAccess":"read","signInPolicy":"allow"}`,
		`{"expectedRevision":1,"decision":"enroll","memberAccess":"read","signInPolicy":"block","groupDirectoryRead":true}`,
		`{"expectedRevision":1,"decision":"grant","memberAccess":"read","signInPolicy":"block"}`,
		`{"expectedRevision":1,"decision":"revoke","memberAccess":"none"}`,
	} {
		a.request(a.consumer, "POST", path, bad, 400)
	}
	a.request(a.consumer, "PUT", item, `{"expectedRevision":1,"memberAccess":"read","groupDirectoryRead":false}`, 409)
	a.request(a.consumer, "POST", path, `{"expectedRevision":1,"decision":"grant","memberAccess":"read"}`, 403)
	// Fail at the last statement. Neither enrollment, policy nor grant may escape.
	if _, err := db.Exec(ctx, `ALTER TABLE management_events ADD CONSTRAINT refuse_enroll CHECK (action<>'oidc.application.directoryGrant.enroll')`); err != nil {
		t.Fatal(err)
	}
	a.request(a.consumer, "POST", path, enroll, 500)
	if got := a.request(a.consumer, "GET", item, "", 200); !reflect.DeepEqual(before, got) {
		t.Fatal("failed audit left partial state")
	}
	if _, err := db.Exec(ctx, `ALTER TABLE management_events DROP CONSTRAINT refuse_enroll`); err != nil {
		t.Fatal(err)
	}
	after := a.request(a.consumer, "POST", path, enroll, 200)
	if after["pending"] != nil || after["revision"] != float64(2) || after["relationship"] != "consumer" || after["signInPolicy"] != "block" ||
		after["policyAllowsSignIn"] != false || after["selectedGroupCount"] != float64(0) ||
		!reflect.DeepEqual(after["effective"], map[string]any{"memberAccess": "lookup", "groupDirectoryRead": false}) {
		t.Fatal(after)
	}
	events, err := a.store.ManagementEvents(ctx, a.consumer.OrganizationID, "", 0)
	if err != nil || len(events) == 0 || events[0].Actor != a.consumer.ID || events[0].Snapshot.CallingClientID != a.clientID ||
		events[0].Action != "oidc.application.directoryGrant.enroll" || events[0].Snapshot.RequestID == "" || events[0].Links.ApplicationID != client {
		t.Fatal("incorrect decision audit", err)
	}
	a.request(a.consumer, "POST", path, enroll, 409)
	a.request(a.consumer, "POST", path, `{"expectedRevision":2,"decision":"revoke"}`, 409)

	existing := consumer + "/oidc-applications/" + another
	path = base + "/" + another + "/migration-decisions"
	a.request(a.consumer, "PUT", existing+"/enablement", `{"enabled":true}`, 200)
	a.request(a.consumer, "PUT", existing+"/sign-in-policy", `{"policy":"allow"}`, 200)
	a.request(a.consumer, "POST", path, enroll, 409)
	approved := a.request(a.consumer, "POST", path, `{"expectedRevision":2,"decision":"grant","memberAccess":"read"}`, 200)
	if approved["signInPolicy"] != "allow" || approved["policyAllowsSignIn"] != true || approved["effective"].(map[string]any)["memberAccess"] != "read" {
		t.Fatal(approved)
	}

	a.request(a.owner, "PUT", owner+"/oidc-applications/"+disabled+"/status", `{"expectedRevision":1,"enabled":false}`, 200)
	path = base + "/" + disabled + "/migration-decisions"
	a.request(a.consumer, "POST", path, enroll, 403)
	discarded := a.request(a.platform, "POST", path, `{"expectedRevision":1,"decision":"revoke"}`, 200)
	if discarded["pending"] != nil || discarded["relationship"] != "none" || discarded["revision"] != float64(2) {
		t.Fatal(discarded)
	}
	a.request(a.consumer, "GET", base+"/"+disabled, "", 404)
	var retained int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM directory_grant_migrations WHERE NOT pending_review AND snapshot->'memberRead'->>'reason'='withdrawn'`).Scan(&retained); err != nil || retained != 3 {
		t.Fatal("original evidence lost", err)
	}
}
