//go:build integration

package oidcprovider

import (
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestManagementLiveSAMLMetadata(t *testing.T) {
	f := newFixture(t)
	if err := f.store.SetAdministrator(t.Context(), identity.OperatorPrincipal(), f.member.OrganizationID, f.member.ID, true); err != nil {
		t.Fatal(err)
	}
	server := adminFixture(t, f)
	server.signIn(f, f.member.ID)
	path := "/api/v1/organizations/" + f.member.OrganizationID + "/saml-identity-provider"
	unavailable := server.request("GET", path, "", 200)
	if unavailable["status"] != "unavailable" || unavailable["certificate"] != nil {
		t.Fatal(unavailable)
	}
	enableSAML(t, f)
	// The console was initialized before SAML was enabled: inspect the live issuer,
	// not the management process's startup snapshot or signing-key configuration.
	result := server.request("GET", path, "", 200)
	certificate, ok := result["certificate"].(map[string]any)
	if result["status"] != "available" || !ok || !strings.HasPrefix(certificate["pem"].(string), "-----BEGIN CERTIFICATE-----") || result["entityId"] != f.server.URL+"/saml/metadata" {
		t.Fatal(result)
	}
	server.request("GET", "/api/v1/organizations/"+f.otherMember.OrganizationID+"/saml-identity-provider", "", 403)
}
