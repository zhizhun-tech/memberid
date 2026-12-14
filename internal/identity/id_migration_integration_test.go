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
	seedNativeInventory(t, store)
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
		if entry.IDMigrationSource != nil || entry.Kind != "application" && (entry.State != "" || entry.Protocol != "") {
			t.Fatal("default mappings included extended fields")
		}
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
	t.Run("extended", func(t *testing.T) {
		checkExtendedInventory(t, reader, store, ref, plan)
	})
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

func seedNativeInventory(t *testing.T, store *Store) {
	t.Helper()
	// Reproduce IDs carried forward from before the schema 52 insert guard.
	_, err := store.pool.Exec(t.Context(), `
 INSERT INTO feishu_applications(organization_id,provider_id,display_name,enabled,tenant_key,client_id,revision,secret_ciphertext)
 SELECT organization_id,uuidv7(),'private-fixture',true,'private-fixture','private-fixture',1,'private-fixture' FROM members;
 INSERT INTO dingtalk_applications(organization_id,provider_id,corp_id,client_id,revision,secret_ciphertext)
 SELECT organization_id,uuidv7(),'private-fixture','private-fixture',1,'private-fixture' FROM members;
 INSERT INTO authentication_factors(id,type,provider_id,subject)
 SELECT uuidv7(),type,id,'private-fixture' FROM authentication_providers;
 INSERT INTO authentication_factors(id,type,subject) VALUES(uuidv7(),'phone','private-fixture');
 DELETE FROM dingtalk_applications;
 ALTER TABLE member_auth_factor_bindings DISABLE TRIGGER validate_binding_id;
 INSERT INTO member_auth_factor_bindings(id,member_id,organization_id,authentication_factor_id,factor_type,provider_id,status,revoked_at,source_deleted)
 SELECT CASE f.type WHEN 'dingtalk' THEN '00000000-0000-0000-0000-000000000000'::uuid
                    WHEN 'feishu' THEN '12345678-0000-5000-8000-000000000001'::uuid ELSE gen_random_uuid() END,
        m.id,m.organization_id,f.id,f.type,f.provider_id,CASE WHEN f.type='phone' THEN 'active' ELSE 'revoked' END,
        CASE WHEN f.type<>'phone' THEN now() END,f.type='dingtalk'
 FROM members m CROSS JOIN authentication_factors f WHERE f.type<>'password';
 ALTER TABLE member_auth_factor_bindings ENABLE TRIGGER validate_binding_id;
 INSERT INTO authentication_factors(id,type,subject,organization_id)
 SELECT uuidv7(),'password','private-fixture',organization_id FROM members;
 INSERT INTO member_auth_factor_bindings(id,member_id,organization_id,authentication_factor_id,factor_type)
 SELECT uuidv7(),m.id,m.organization_id,f.id,f.type FROM members m JOIN authentication_factors f ON f.organization_id=m.organization_id;
 INSERT INTO oauth_api_resources(id,owner_organization_id,resource_uri,display_name,scopes,enabled,revision)
 VALUES(uuidv7(),system_organization_id(),'https://target.example.test','private-fixture','["read"]',false,1);
 INSERT INTO oauth_api_delegations(id,organization_id,client_id,source_id,source_scope,target_id,target_scopes,reviewed,withdrawn)
 SELECT uuidv7(),system_organization_id(),c.client_id,s.id,'read',t.id,'{read}','private-fixture',t.enabled
 FROM oidc_clients c CROSS JOIN oauth_api_resources s JOIN oauth_api_resources t ON t.id<>s.id;
 INSERT INTO oauth_api_verifiers(resource_id,organization_id,verifier_id,secret_sha256,revision,resource_revision,owner_lifecycle,consumer_lifecycle)
 SELECT id,system_organization_id(),CASE WHEN enabled THEN '_verify.12345678-0000-4000-8000-000000000001' END,
        CASE WHEN enabled THEN 'private-fixture' END,1,1,1,1 FROM oauth_api_resources`)
	if err != nil {
		t.Fatal(err)
	}
}

func checkExtendedInventory(t *testing.T, reader, store *Store, ref ConsoleReference, basic IDMigrationPlan) {
	t.Helper()
	read := func() (IDMigrationPlan, []byte) {
		t.Helper()
		plan, err := reader.PlanExtendedIDMigration(t.Context(), &ref)
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(plan)
		if err != nil || bytes.Contains(data, []byte("private-fixture")) || bytes.Contains(data, []byte(VerifierPrefix)) ||
			bytes.Contains(data, []byte("12345678-0000-4000-8000-000000000001")) {
			t.Fatal("sensitive inventory", err)
		}
		return plan, data
	}
	plan, first := read()
	_, second := read()
	if !bytes.Equal(first, second) || len(plan.Blockers) != 0 || plan.ConsoleClientID != ref.ClientID ||
		plan.Review["legacyBindingUUIDs"] != 2 || plan.Review["verifierIdentifiers"] != 1 {
		t.Fatal("unexpected extended report", plan.Blockers, plan.Review)
	}
	native := map[string]struct {
		action  string
		version int // -1 represents an unversioned UUID.
	}{
		"provider/dingtalk/deleted":      {"rekey", 7},
		"provider/feishu/registered":     {"rekey", 7},
		"binding/dingtalk/sourceDeleted": {"rekey", -1},
		"binding/feishu/revoked":         {"rekey", 5},
		"binding/phone/active":           {"retain", 4},
		"binding/password/active":        {"rekey", 7},
		"apiDelegation//withdrawn":       {"rekey", 7},
		"apiDelegation//registered":      {"rekey", 7},
	}
	var previous string
	var prefixed int
	for _, entry := range plan.Mappings {
		if entry.IDMigrationSource == nil || entry.State == "" || entry.UUID <= previous || entry.Collision {
			t.Fatal("missing metadata, duplicate or unsorted entry", entry.Kind)
		}
		previous = entry.UUID
		version := -1
		if entry.UUIDVersion != nil {
			version = *entry.UUIDVersion
		}
		if entry.Encoding == "prefixed" {
			if prefixed >= len(basic.Mappings) {
				t.Fatal("unexpected prefixed mapping", entry.Kind)
			}
			want := basic.Mappings[prefixed]
			prefixed++
			action := "rekey"
			if want.State == "reserved" {
				action = "retain"
			}
			if entry.ResourceMapping != want.ResourceMapping || entry.Action != action || version != 7 ||
				entry.Kind == "application" && (entry.State != want.State || entry.Protocol != want.Protocol) {
				t.Fatal("changed prefixed mapping", entry.Kind)
			}
			continue
		}
		key := entry.Kind + "/" + entry.SourceType + "/" + entry.State
		want, ok := native[key]
		if !ok || entry.Encoding != "uuid" || entry.ID != entry.UUID || want.action != entry.Action || want.version != version ||
			entry.Kind == "apiDelegation" && entry.Protocol != "oauth" {
			t.Fatal("unexpected native entry", key, version, entry.Action)
		}
		delete(native, key)
	}
	if len(native) != 0 || prefixed != len(basic.Mappings) {
		t.Fatal("incomplete mappings", native, prefixed)
	}

	_, err := store.pool.Exec(t.Context(), `
 UPDATE oauth_api_verifiers SET verifier_id='_verify.'||(SELECT id::text FROM member_auth_factor_bindings WHERE factor_type='phone')
 WHERE verifier_id IS NOT NULL;
 UPDATE oauth_api_verifiers SET verifier_id='private-fixture',secret_sha256='private-fixture' WHERE verifier_id IS NULL;
 UPDATE oauth_api_delegations SET id=(SELECT client_id FROM oidc_clients) WHERE withdrawn;
 INSERT INTO application_ids(id) SELECT id FROM authentication_providers WHERE deleted_at IS NOT NULL`)
	if err != nil {
		t.Fatal(err)
	}
	conflict, _ := read()
	var marked int
	for _, entry := range conflict.Mappings {
		if entry.Collision {
			marked++
		}
	}
	if marked != 5 || conflict.Blockers["uuidCollisions"] != 3 || conflict.Blockers["invalidVerifierIDs"] != 1 {
		t.Fatal("missing client, verifier or reservation conflict", marked, conflict.Blockers)
	}
	// The first alias makes a three-way collision. The second conflicts
	// with the other delegation. Both spellings are invalid for a verifier.
	_, err = store.pool.Exec(t.Context(), `
 UPDATE oauth_api_verifiers SET verifier_id=CASE WHEN verifier_id='private-fixture'
 THEN (SELECT resource_id(client_id,'app') FROM oidc_clients)
 ELSE (SELECT '_delegate.'||id FROM oauth_api_delegations WHERE NOT withdrawn) END`)
	if err != nil {
		t.Fatal(err)
	}
	alias, _ := read()
	if alias.Blockers["uuidCollisions"] != 3 || alias.Blockers["invalidVerifierIDs"] != 2 {
		t.Fatal("ambiguous client aliases", alias.Blockers)
	}
}
