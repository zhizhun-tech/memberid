//go:build integration

package identity

import (
	"bytes"
	"encoding/json"
	"net/url"
	"testing"
)

func TestIDMigrationPlan(t *testing.T) {
	ctx := t.Context()
	store := testStore(t)
	org, _ := organizationAndMember(t, store)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := store.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO authentication_factors(id,type,subject,organization_id)
 VALUES(uuidv7(),'password','private-fixture',system_organization_id());
 INSERT INTO oidc_clients(client_id,display_name,enabled,system,revision,registration,owner_organization_id)
 VALUES(uuidv7(),'private-fixture',true,true,1,
 '{"subjectKind":"member","redirect_uris":["https://admin.example.test/auth/callback"],"secret_sha256":"private-fixture"}',system_organization_id());
 INSERT INTO management_application_identities(id,organization_id,client_id,assigned,revision)
 SELECT uuidv7(),system_organization_id(),client_id,true,1 FROM oidc_clients;
 INSERT INTO saml_service_providers(id,entity_id,organization_id,revision,data,retired_at)
 VALUES(uuidv7(),'urn:private-fixture',system_organization_id(),1,'{}',now());
 INSERT INTO application_ids(id) VALUES(uuidv7());
 INSERT INTO oauth_api_resources(id,owner_organization_id,resource_uri,display_name,scopes,enabled,revision)
 VALUES(uuidv7(),system_organization_id(),'https://api.example.test','private-fixture','["read"]',true,1);
 INSERT INTO authentication_requests(id,client_id,data,expires_at)
 SELECT gen_random_uuid(),client_id,jsonb_build_object('clientId',resource_id(client_id,'app'),'nonce','private-fixture'),now()+interval '1 hour' FROM oidc_clients;
 INSERT INTO authentication_requests(id,client_id,data,expires_at)
 VALUES(gen_random_uuid(),uuidv7(),'{}',now()-interval '1 day');
 INSERT INTO authentication_sessions(id,secret_hash,verification,expires_at,absolute_expires_at)
 VALUES(gen_random_uuid(),'private-fixture','{}',now()+interval '1 hour',now()+interval '1 day');
 INSERT INTO oidc_logout_sessions(session_id,client_id,subject,destination_hash)
 SELECT s.id,c.client_id,resource_id(m.id,'mbr'),'private-fixture'
 FROM authentication_sessions s CROSS JOIN oidc_clients c CROSS JOIN members m;
 INSERT INTO member_updates(id,organization_id,member_id,request_hash,response,created_at,request_hash_version)
 SELECT gen_random_uuid(),organization_id,id,decode(repeat('00',32),'hex'),'{"displayName":"private-fixture"}',now(),2 FROM members`)
	ref := ConsoleReference{Origin: "https://admin.example.test"}
	if err := store.pool.QueryRow(ctx, "SELECT client_id FROM oidc_clients").Scan(ScanKey[OIDCApplication](&ref.ClientID)); err != nil {
		t.Fatal(err)
	}
	address, err := url.Parse(store.pool.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	query := address.Query()
	query.Set("default_transaction_read_only", "on")
	address.RawQuery = query.Encode()
	reader, err := Open(ctx, address.String())
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	read := func(console *ConsoleReference) IDMigrationPlan {
		t.Helper()
		plan, err := reader.PlanIDMigration(ctx, console)
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	plan := read(&ref)
	first, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	second, err := json.Marshal(read(&ref))
	if err != nil || !bytes.Equal(first, second) || bytes.Contains(first, []byte("private-fixture")) {
		t.Fatal("unstable or sensitive inventory", err)
	}
	if len(plan.Blockers) != 0 || plan.ConsoleClientID != ref.ClientID || plan.Review["authenticationRequests"] != 1 ||
		plan.Review["memberUpdateReceipts"] != 1 || plan.Review["protocolDocuments"] != 3 ||
		plan.Review["logoutAssociations"] != 1 || plan.Review["authenticationSessions"] != 1 {
		t.Fatal(plan.Blockers, plan.Review)
	}
	kinds := map[string]bool{}
	states := map[string]string{}
	for _, entry := range plan.Mappings {
		mapping, err := MapPublicID(entry.ID)
		if err != nil || mapping != entry.ResourceMapping {
			t.Fatal("mapping cannot be reproduced")
		}
		kinds[entry.Kind] = true
		if entry.Kind == "application" {
			states[entry.State] = entry.Protocol
		}
	}
	if len(kinds) != 6 || len(states) != 3 || states["registered"] != "oidc" || states["retired"] != "saml" || states["reserved"] != "" {
		t.Fatal(kinds, states)
	}
	if read(nil).Review["consoleConfigurationUnchecked"] != 1 {
		t.Fatal("missing console check not reported")
	}
	// Simulate inconsistent references and a pre-guard login name on this isolated database.
	exec("INSERT INTO members(id,organization_id,display_name) VALUES($1,$1,'Duplicate')", ParseKey[Organization](org.ID))
	exec(`ALTER TABLE organization_login_slugs DROP CONSTRAINT organization_login_slugs_no_uuid`)
	exec("INSERT INTO organization_login_slugs(slug,organization_id) VALUES(uuidv7()::text,$1)", ParseKey[Organization](org.ID))
	exec(`UPDATE authentication_requests SET data='{"clientId":"invalid","factorId":"unknown","apiAccess":{"bad":{}}}' WHERE expires_at>now()`)
	exec("UPDATE oidc_logout_sessions SET subject='unknown'")
	ref.Origin = "https://other.example.test"
	conflict := read(&ref)
	for _, code := range []string{"uuidLoginNames", "uuidCollisions", "inconsistentClientReferences", "unresolvedIdentityReferences", "unresolvedAPIReferences", "unresolvedLogoutSubjects", "consoleClientMismatch"} {
		if conflict.Blockers[code] != 1 {
			t.Fatal(code, conflict.Blockers)
		}
	}
	var marked int
	for _, entry := range conflict.Mappings {
		if entry.Collision {
			marked++
		}
	}
	if marked != 2 || conflict.ConsoleClientID != "" {
		t.Fatal("ambiguous resources or unmatched console", marked)
	}
}
