//go:build contracts

package contracts_test

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/managementapi"
)

func TestApplicationRequestContracts(t *testing.T) {
	installation := &config.Loaded{Installation: config.Installation{Issuer: "https://issuer.example.test"}}
	server := httptest.NewServer(managementapi.BearerHandler(&identity.ManagementService{}, installation,
		func(context.Context, string) (identity.Principal, error) {
			return identity.ManagementBearerPrincipal(member, grant, client), nil
		}))
	defer server.Close()
	c, err := api.NewClientWithResponses(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{`{}`, `{"enabled":null}`, `{"enabled":false,"enabled":true}`, `{"Enabled":true}`, `{"enabled":true,"other":true}`} {
		got, err := c.SetOIDCEnrollmentWithBodyWithResponse(t.Context(), org, client, nil, "application/json", strings.NewReader(body), bearer)
		if err != nil || got.ApplicationProblemJSON400 == nil || got.ApplicationProblemJSON400.Code != "invalid_request" {
			t.Fatalf("expected invalid enrollment request for %s: %v", body, err)
		}
	}
	// A mismatched ID cannot replace a different registration at a known URL.
	got, err := c.ReplaceSAMLServiceProviderWithResponse(t.Context(), org, client, nil, api.SAMLReplacement{ID: first, Revision: 1}, bearer)
	if err != nil || got.ApplicationProblemJSON400 == nil || got.ApplicationProblemJSON400.Code != "invalid_request" {
		t.Fatal("SAML replacement did not reject a mismatched ID", err)
	}
}
