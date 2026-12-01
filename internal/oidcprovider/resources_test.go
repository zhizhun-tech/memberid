package oidcprovider

import (
	"errors"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

func TestResourceIndicatorsRespectClientPolicy(t *testing.T) {
	const issuer = "https://id.example.test"
	const api = "https://api.example.test"
	c := client{registration: config.Client{SubjectKind: "member", EvidenceScope: "member:evidence", EvidenceAudience: api}}
	g := grant{Scopes: grantScopes{"openid", organizationReadScope, "member:evidence"}, Audience: []string{issuer + currentOrganizationPath, api}, ExplicitResources: true}
	if !c.permitsAudiences(issuer, &g) {
		t.Fatal("configured resources and scopes must remain eligible")
	}
	c.registration.EvidenceAudience = api + "/v2"
	if c.permitsAudiences(issuer, &g) {
		t.Fatal("changed evidence audience kept the old grant eligible")
	}
	c.registration.EvidenceAudience = api
	c.registration.SubjectKind = "factor"
	if c.permitsAudiences(issuer, &g) {
		t.Fatal("factor-only client retained an organization grant")
	}
	legacy := grant{Scopes: grantScopes{"openid"}, Audience: []string{issuer + "/oauth/userinfo"}}
	_, err := c.accessForResource(issuer, legacy, []string{api}, nil)
	var protocolError *oidc.Error
	if !errors.As(err, &protocolError) || protocolError.ErrorType != oidc.InvalidTarget {
		t.Fatal("resource selection must use an explicit authorization")
	}
}
