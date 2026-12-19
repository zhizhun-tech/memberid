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
	for _, field := range []string{`"name":"read","name":"write"`, `"Name":"read"`, `"name":"read","extra":false`, `"name":null`} {
		body := `{"displayName":"Reports","resourceUri":"https://reports.example.test","scopes":[{` + field + `,"description":"Read totals"}]}`
		got, err := c.CreateAPIResourceWithBodyWithResponse(t.Context(), org, nil, "application/json", strings.NewReader(body), bearer)
		if err != nil || got.ApplicationProblemJSON400 == nil || got.ApplicationProblemJSON400.Code != "invalid_request" {
			t.Fatal("expected invalid scope definition", err)
		}
	}
	change := `{"expectedReview":"example","decisions":[{"authority":"consumer","scopes":["read"],"selections":[{"scope":"read","mode":"selected","mode":"all"}]}]}`
	access, err := c.PutAPIAccessWithBodyWithResponse(t.Context(), org, client, first, nil, "application/json", strings.NewReader(change), bearer)
	if err != nil || access.ApplicationProblemJSON400 == nil || access.ApplicationProblemJSON400.Code != "invalid_request" {
		t.Fatal("duplicate selection mode accepted", err)
	}
	// A mismatched ID cannot replace a different registration at a known URL.
	got, err := c.ReplaceSAMLServiceProviderWithResponse(t.Context(), org, client, nil, api.SAMLReplacement{ID: first, Revision: 1}, bearer)
	if err != nil || got.ApplicationProblemJSON400 == nil || got.ApplicationProblemJSON400.Code != "invalid_request" {
		t.Fatal("SAML replacement did not reject a mismatched ID", err)
	}
}
