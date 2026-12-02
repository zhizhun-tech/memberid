package oidcprovider

import (
	"context"
	"errors"
	"slices"

	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

type applicationOrganizationKey struct{}

type applicationTokenRequest struct {
	identity.ApplicationIdentity
	resource string
}

func (r *applicationTokenRequest) GetSubject() string    { return r.ID }
func (r *applicationTokenRequest) GetAudience() []string { return []string{r.resource} }
func (r *applicationTokenRequest) GetScopes() []string   { return []string{identity.ManagementScope} }

func (s *storage) ClientCredentials(ctx context.Context, id, secret string) (op.Client, error) {
	if err := s.AuthorizeClientIDSecret(ctx, id, secret); err != nil {
		return nil, err
	}
	return s.client(ctx, id)
}

func (s *storage) ClientCredentialsTokenRequest(ctx context.Context, id string, scopes []string) (op.TokenRequest, error) {
	org, _ := ctx.Value(applicationOrganizationKey{}).(string)
	if !identity.ValidID(org, identity.OrganizationKind) {
		return nil, oidc.ErrInvalidRequest().WithDescription("Select an organization using memberid_organization")
	}
	resource := s.service.configuration.Issuer + identity.ManagementResourcePath
	if !slices.Equal(requestedResources(ctx), []string{resource}) {
		return nil, oidc.ErrInvalidTarget()
	}
	if !slices.Equal(scopes, []string{identity.ManagementScope}) {
		return nil, oidc.ErrInvalidScope()
	}
	assigned, err := s.service.store.AssignedApplicationIdentity(ctx, id, org)
	if errors.Is(err, identity.ErrNotFound) {
		return nil, oidc.ErrUnauthorizedClient()
	}
	if err != nil {
		return nil, oidc.ErrServerError()
	}
	return &applicationTokenRequest{assigned, resource}, nil
}
