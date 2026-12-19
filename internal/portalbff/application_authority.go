package portalbff

import (
	"context"

	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
)

func (s *Service) registerApplicationAuthority(routes routeMux) {
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/application-identities/{clientId}", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetApplicationIdentityWithResponse(ctx, p.org, p.PathValue("clientId"), &api.GetApplicationIdentityParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/application-identities/{clientId}/administrator", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.SetApplicationAdministratorJSONRequestBody) (any, error) {
		result, err := s.sdk.SetApplicationAdministratorWithResponse(ctx, p.org, p.PathValue("clientId"), &api.SetApplicationAdministratorParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/application-identities/{clientId}/directory-provisioning", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.SetDirectoryProvisioningJSONRequestBody) (any, error) {
		result, err := s.sdk.SetDirectoryProvisioningWithResponse(ctx, p.org, p.PathValue("clientId"), &api.SetDirectoryProvisioningParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/application-identities/{clientId}/directory-access/{providerId}", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		if !validID(p.PathValue("providerId")) {
			return nil, errInput
		}
		result, err := s.sdk.GetDirectoryAccessWithResponse(ctx, p.org, p.PathValue("clientId"), p.PathValue("providerId"), &api.GetDirectoryAccessParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/application-identities/{clientId}/directory-access/{providerId}", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.SetDirectoryAccessJSONRequestBody) (any, error) {
		if !validID(p.PathValue("providerId")) {
			return nil, errInput
		}
		result, err := s.sdk.SetDirectoryAccessWithResponse(ctx, p.org, p.PathValue("clientId"), p.PathValue("providerId"), &api.SetDirectoryAccessParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
}
