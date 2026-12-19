package portalbff

import (
	"context"

	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
)

func (s *Service) registerOIDCApplications(routes routeMux) {
	routes.HandleFunc("GET /bff/v1/oidc-applications", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListOIDCApplicationsWithResponse(ctx, &api.ListOIDCApplicationsParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return registrationList(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/oidc-applications", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.CreateOIDCApplicationJSONRequestBody) (any, error) {
		result, err := s.sdk.CreateOIDCApplicationWithResponse(ctx, &api.CreateOIDCApplicationParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PATCH /bff/v1/oidc-applications/{clientId}", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.UpdateOIDCApplicationJSONRequestBody) (any, error) {
		result, err := s.sdk.UpdateOIDCApplicationWithResponse(ctx, p.PathValue("clientId"), &api.UpdateOIDCApplicationParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/oidc-applications/{clientId}/rotate-secret", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.RotateOIDCSecretJSONRequestBody) (any, error) {
		result, err := s.sdk.RotateOIDCSecretWithResponse(ctx, p.PathValue("clientId"), &api.RotateOIDCSecretParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/oidc-applications", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListOwnedOIDCApplicationsWithResponse(ctx, p.org, &api.ListOwnedOIDCApplicationsParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return registrationList(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/oidc-applications", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.CreateOwnedOIDCApplicationJSONRequestBody) (any, error) {
		result, err := s.sdk.CreateOwnedOIDCApplicationWithResponse(ctx, p.org, &api.CreateOwnedOIDCApplicationParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PATCH /bff/v1/organizations/{organizationId}/oidc-applications/{clientId}", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.UpdateOwnedOIDCApplicationJSONRequestBody) (any, error) {
		result, err := s.sdk.UpdateOwnedOIDCApplicationWithResponse(ctx, p.org, p.PathValue("clientId"), &api.UpdateOwnedOIDCApplicationParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/rotate-secret", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.RotateOwnedOIDCSecretJSONRequestBody) (any, error) {
		result, err := s.sdk.RotateOwnedOIDCSecretWithResponse(ctx, p.org, p.PathValue("clientId"), &api.RotateOwnedOIDCSecretParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/status", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.SetOIDCStatusJSONRequestBody) (any, error) {
		result, err := s.sdk.SetOIDCStatusWithResponse(ctx, p.org, p.PathValue("clientId"), &api.SetOIDCStatusParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/audience", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetOIDCAudienceWithResponse(ctx, p.org, p.PathValue("clientId"), &api.GetOIDCAudienceParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/audience", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.SetOIDCAudienceJSONRequestBody) (any, error) {
		result, err := s.sdk.SetOIDCAudienceWithResponse(ctx, p.org, p.PathValue("clientId"), &api.SetOIDCAudienceParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/oidc-private-logout-destinations", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListLogoutDestinationsWithResponse(ctx, &api.ListLogoutDestinationsParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/oidc-private-logout-destinations", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.CreateLogoutDestinationJSONRequestBody) (any, error) {
		result, err := s.sdk.CreateLogoutDestinationWithResponse(ctx, &api.CreateLogoutDestinationParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/oidc-private-logout-destinations/{id}", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.ReplaceLogoutDestinationJSONRequestBody) (any, error) {
		result, err := s.sdk.ReplaceLogoutDestinationWithResponse(ctx, p.PathValue("id"), &api.ReplaceLogoutDestinationParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("DELETE /bff/v1/oidc-private-logout-destinations/{id}", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.DeleteLogoutDestinationJSONRequestBody) (any, error) {
		result, err := s.sdk.DeleteLogoutDestinationWithResponse(ctx, p.PathValue("id"), &api.DeleteLogoutDestinationParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
}
