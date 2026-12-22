//go:build integration

package identity

import (
	"slices"
	"testing"
)

func TestSchema60SAMLDisclosure(t *testing.T) {
	ctx, dsn := t.Context(), schema53Database(t)
	db := recoveryConnection(t, dsn)
	for _, sql := range []string{upgrade54, upgrade55, upgrade56, upgrade57, upgrade58, upgrade59, upgrade60, `
 WITH org AS (INSERT INTO organizations(id,display_name) VALUES(gen_random_uuid(),'Consumer') RETURNING id),
 sp AS (INSERT INTO saml_service_providers(id,organization_id,entity_id,revision,data)
 VALUES(gen_random_uuid(),system_organization_id(),'urn:example:shared',3,
 '{"enabled":true,"acsUrl":"https://example.test/acs","nameIdFormat":"persistent","published":true,"allowUnsignedRequests":true,"attributes":["OrganizationID","DisplayName"]}'),
 (gen_random_uuid(),system_organization_id(),'urn:example:empty',3,
 '{"enabled":true,"published":true,"attributes":null}') RETURNING id)
 INSERT INTO saml_application_enablements(service_provider_id,organization_id)
 SELECT sp.id,org.id FROM sp CROSS JOIN org`} {
		if _, err := db.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	closeUpgradeFixture(t, db)
	if _, err := UpgradeDatabase(ctx, dsn, syntheticBackup); err != nil {
		t.Fatal(err)
	}
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	sp, err := s.SAMLServiceProviderByEntityID(ctx, "urn:example:shared")
	if err != nil || !slices.Equal(sp.Attributes, []string{"DisplayName", "OrganizationID"}) {
		t.Fatal(sp.Attributes, err)
	}
	sp.DisplayName = "Renamed"
	if _, err := s.PutSAMLServiceProvider(ctx, OperatorPrincipal(), sp, false); err != nil {
		t.Fatal(err)
	}
	var preserved bool
	if err := s.pool.QueryRow(ctx, `SELECT count(*)=4 AND count(DISTINCT e.activation_id)=4
 AND NOT EXISTS(SELECT FROM saml_attribute_mappings)
 AND bool_and(NOT(s.data ? 'additionalOutputs'))
 AND bool_and(e.attributes=CASE WHEN s.entity_id='urn:example:shared' THEN ARRAY['DisplayName','OrganizationID'] ELSE ARRAY[]::text[] END)
 AND bool_and(NOT(s.data ? 'attributes')) AND (SELECT count(*) FROM admission_uses WHERE protocol='saml')=4
 FROM saml_application_enablements e JOIN saml_service_providers s ON s.id=e.service_provider_id`).Scan(&preserved); err != nil || !preserved {
		t.Fatal("upgrade or unrelated save changed disclosure or duplicated enrollment", err)
	}
}
