package portalbff

import api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"

func (s *Service) registerOIDCApplications(routes routeMux) {
	const oidcRegistration = "displayName redirectUris postLogoutRedirectUris accountReturnUris backchannelLogoutUri backchannelLogoutSessionRequired grantIdleMinutes grantMaxAgeMinutes clientCredentials audience refresh sessionRefresh preauthorized evidenceScope evidenceAudience"
	routes.HandleFunc("GET /bff/v1/oidc-applications", s.application("", func(a applicationRequest) (any, error) {
		result, err := s.sdk.ListOIDCApplicationsWithResponse(a.ctx, &api.ListOIDCApplicationsParams{XRequestID: a.id})
		if err != nil {
			return nil, err
		}
		return registrationList(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/oidc-applications", s.application(oidcRegistration, func(a applicationRequest) (any, error) {
		result, err := s.sdk.CreateOIDCApplicationWithBodyWithResponse(a.ctx, &api.CreateOIDCApplicationParams{XRequestID: a.id}, "application/json", a.body)
		if err != nil {
			return nil, err
		}
		return applicationResult(result.JSON200)
	}))
	routes.HandleFunc("PATCH /bff/v1/oidc-applications/{clientId}", s.application(oidcRegistration+" expectedRevision enabled", func(a applicationRequest) (any, error) {
		result, err := s.sdk.UpdateOIDCApplicationWithBodyWithResponse(a.ctx, a.path("clientId"), &api.UpdateOIDCApplicationParams{XRequestID: a.id}, "application/json", a.body)
		if err != nil {
			return nil, err
		}
		return applicationResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/oidc-applications/{clientId}/rotate-secret", s.application("expectedRevision", func(a applicationRequest) (any, error) {
		result, err := s.sdk.RotateOIDCSecretWithBodyWithResponse(a.ctx, a.path("clientId"), &api.RotateOIDCSecretParams{XRequestID: a.id}, "application/json", a.body)
		if err != nil {
			return nil, err
		}
		return applicationResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/oidc-applications", s.application("", func(a applicationRequest) (any, error) {
		result, err := s.sdk.ListOwnedOIDCApplicationsWithResponse(a.ctx, a.path("organizationId"), &api.ListOwnedOIDCApplicationsParams{XRequestID: a.id})
		if err != nil {
			return nil, err
		}
		return registrationList(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/oidc-applications", s.application(oidcRegistration, func(a applicationRequest) (any, error) {
		result, err := s.sdk.CreateOwnedOIDCApplicationWithBodyWithResponse(a.ctx, a.path("organizationId"), &api.CreateOwnedOIDCApplicationParams{XRequestID: a.id}, "application/json", a.body)
		if err != nil {
			return nil, err
		}
		return applicationResult(result.JSON200)
	}))
	routes.HandleFunc("PATCH /bff/v1/organizations/{organizationId}/oidc-applications/{clientId}", s.application(oidcRegistration+" expectedRevision enabled", func(a applicationRequest) (any, error) {
		result, err := s.sdk.UpdateOwnedOIDCApplicationWithBodyWithResponse(a.ctx, a.path("organizationId"), a.path("clientId"), &api.UpdateOwnedOIDCApplicationParams{XRequestID: a.id}, "application/json", a.body)
		if err != nil {
			return nil, err
		}
		return applicationResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/rotate-secret", s.application("expectedRevision", func(a applicationRequest) (any, error) {
		result, err := s.sdk.RotateOwnedOIDCSecretWithBodyWithResponse(a.ctx, a.path("organizationId"), a.path("clientId"), &api.RotateOwnedOIDCSecretParams{XRequestID: a.id}, "application/json", a.body)
		if err != nil {
			return nil, err
		}
		return applicationResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/status", s.application("expectedRevision enabled", func(a applicationRequest) (any, error) {
		result, err := s.sdk.SetOIDCStatusWithBodyWithResponse(a.ctx, a.path("organizationId"), a.path("clientId"), &api.SetOIDCStatusParams{XRequestID: a.id}, "application/json", a.body)
		if err != nil {
			return nil, err
		}
		return applicationResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/audience", s.application("", func(a applicationRequest) (any, error) {
		result, err := s.sdk.GetOIDCAudienceWithResponse(a.ctx, a.path("organizationId"), a.path("clientId"), &api.GetOIDCAudienceParams{XRequestID: a.id})
		if err != nil {
			return nil, err
		}
		return applicationResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/audience", s.application("expectedRevision audience", func(a applicationRequest) (any, error) {
		result, err := s.sdk.SetOIDCAudienceWithBodyWithResponse(a.ctx, a.path("organizationId"), a.path("clientId"), &api.SetOIDCAudienceParams{XRequestID: a.id}, "application/json", a.body)
		if err != nil {
			return nil, err
		}
		return applicationResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/oidc-private-logout-destinations", s.application("", func(a applicationRequest) (any, error) {
		result, err := s.sdk.ListLogoutDestinationsWithResponse(a.ctx, &api.ListLogoutDestinationsParams{XRequestID: a.id})
		if err != nil {
			return nil, err
		}
		return applicationResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/oidc-private-logout-destinations", s.application("hostname port networks enabled note expectedRevision", func(a applicationRequest) (any, error) {
		result, err := s.sdk.CreateLogoutDestinationWithBodyWithResponse(a.ctx, &api.CreateLogoutDestinationParams{XRequestID: a.id}, "application/json", a.body)
		if err != nil {
			return nil, err
		}
		return applicationResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/oidc-private-logout-destinations/{id}", s.application("hostname port networks enabled note expectedRevision", func(a applicationRequest) (any, error) {
		result, err := s.sdk.ReplaceLogoutDestinationWithBodyWithResponse(a.ctx, a.path("id"), &api.ReplaceLogoutDestinationParams{XRequestID: a.id}, "application/json", a.body)
		if err != nil {
			return nil, err
		}
		return applicationResult(result.JSON200)
	}))
	routes.HandleFunc("DELETE /bff/v1/oidc-private-logout-destinations/{id}", s.application("expectedRevision", func(a applicationRequest) (any, error) {
		result, err := s.sdk.DeleteLogoutDestinationWithBodyWithResponse(a.ctx, a.path("id"), &api.DeleteLogoutDestinationParams{XRequestID: a.id}, "application/json", a.body)
		if err != nil {
			return nil, err
		}
		return applicationResult(result.JSON200)
	}))
}
