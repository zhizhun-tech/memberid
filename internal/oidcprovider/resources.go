package oidcprovider

import (
	"context"
	"slices"

	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

type resourceIndicatorsKey struct{}

func requestedResources(ctx context.Context) []string {
	targets, _ := ctx.Value(resourceIndicatorsKey{}).([]string)
	return targets
}

// Each legacy API has one permission. Match exact registered URIs without
// resolving or fetching client-supplied resource indicators.
func (c client) resourceScope(issuer, target string) string {
	switch target {
	case issuer + identity.ManagementResourcePath:
		if c.registration.ManagementAccess {
			return identity.ManagementScope
		}
		return ""
	case issuer + currentOrganizationPath:
		if c.registration.SubjectKind == "member" {
			return organizationReadScope
		}
	case "", issuer + identity.UserInfoPath:
		return ""
	case c.registration.EvidenceAudience:
		return c.registration.EvidenceScope
	}
	return ""
}

func (c client) validateResources(issuer string, scopes, targets []string) error {
	if c.localPolicy && slices.Equal(targets, []string{issuer + identity.UserInfoPath}) {
		for _, scope := range scopes {
			if !userInfoScope(scope) && scope != "offline_access" {
				return oidc.ErrInvalidScope()
			}
		}
		return nil
	}
	var permissions []string
	for _, target := range targets {
		scope := c.resourceScope(issuer, target)
		if scope == "" || !slices.Contains(scopes, scope) || slices.Contains(permissions, scope) {
			return oidc.ErrInvalidTarget()
		}
		permissions = append(permissions, scope)
	}
	for _, scope := range scopes {
		if scope != "openid" && scope != "offline_access" && !slices.Contains(permissions, scope) {
			return oidc.ErrInvalidScope().WithDescription("Request a scope supported by the selected resources")
		}
	}
	return nil
}

func (c client) permitsAudiences(issuer string, g *grant) bool {
	if g.ExplicitResources {
		return len(g.Audience) > 0 && c.validateResources(issuer, g.Scopes, g.Audience) == nil
	}
	audiences, err := c.accessAudiences(issuer, g.Scopes)
	if err != nil {
		return false
	}
	// Legacy refresh grants can retain their registered audience after downscoping.
	retainedEvidence := !slices.Contains(g.Scopes, organizationReadScope) && c.registration.EvidenceAudience != "" && slices.Equal(g.Audience, []string{c.registration.EvidenceAudience})
	return slices.Equal(g.Audience, audiences) || retainedEvidence
}

// Only the access token gets the selected resource and its effective permission.
// The stored authorization and rotating refresh token retain the full grant.
func (c client) accessForResource(issuer string, g grant, targets, requestedScopes []string) (grant, error) {
	if !g.ExplicitResources {
		if len(targets) != 0 {
			return grant{}, oidc.ErrInvalidTarget()
		}
		return g, nil
	}
	if len(g.APIAccess) > 0 {
		return g.selectAPI(targets, requestedScopes, issuer+identity.UserInfoPath)
	}
	if len(targets) == 0 {
		targets = g.Audience
	}
	if len(targets) != 1 || !slices.Contains(g.Audience, targets[0]) {
		return grant{}, oidc.ErrInvalidTarget()
	}
	userinfo := issuer + identity.UserInfoPath
	if targets[0] == userinfo {
		return g.resourceToken(targets[0], userinfo, requestedScopes)
	}
	scope := c.resourceScope(issuer, targets[0])
	if scope == "" || !slices.Contains(g.Scopes, scope) || len(requestedScopes) != 0 && !slices.Contains(requestedScopes, scope) {
		return grant{}, oidc.ErrInvalidScope()
	}
	g.Audience = []string{targets[0]}
	g.Scopes = grantScopes{scope}
	return g, nil
}
