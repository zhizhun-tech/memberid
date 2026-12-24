package portalbff

import (
	"context"

	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
)

func (s *Service) registerServiceAccounts(routes routeMux) {
	policies := organizationPath + "/continuing-delegations"
	routes.HandleFunc("GET "+policies, s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListContinuingPoliciesWithResponse(ctx, p.org, &api.ListContinuingPoliciesParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST "+policies, peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.ContinuingPolicyInput) (any, error) {
		result, err := s.sdk.ProposeContinuingPolicyWithResponse(ctx, p.org, &api.ProposeContinuingPolicyParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT "+policies+"/{id}", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.ContinuingDecision) (any, error) {
		result, err := s.sdk.DecideContinuingPolicyWithResponse(ctx, p.org, p.PathValue("id"), &api.DecideContinuingPolicyParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	batches := organizationPath + "/service-grant-batches/{resourceId}"
	routes.HandleFunc("POST "+batches, peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.ServiceGrantBatchInput) (any, error) {
		result, err := s.sdk.PreviewServiceGrantBatchWithResponse(ctx, p.org, p.PathValue("resourceId"), &api.PreviewServiceGrantBatchParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT "+batches+"/{id}", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.ServiceGrantBatchApproval) (any, error) {
		result, err := s.sdk.ApproveServiceGrantBatchWithResponse(ctx, p.org, p.PathValue("resourceId"), p.PathValue("id"), &api.ApproveServiceGrantBatchParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET "+batches+"/{id}", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetServiceGrantBatchWithResponse(ctx, p.org, p.PathValue("resourceId"), p.PathValue("id"), &api.GetServiceGrantBatchParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/service-activity/{id}", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetServiceActivityWithResponse(ctx, p.org, p.PathValue("id"), &api.GetServiceActivityParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/service-enrollments/{id}", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetServiceEnrollmentWithResponse(ctx, p.org, p.PathValue("id"), &api.GetServiceEnrollmentParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/service-enrollments/{id}", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.ServiceEnrollmentChange) (any, error) {
		result, err := s.sdk.ChangeServiceEnrollmentWithResponse(ctx, p.org, p.PathValue("id"), &api.ChangeServiceEnrollmentParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/service-grants/{id}/{resourceId}", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetServiceGrantWithResponse(ctx, p.org, p.PathValue("id"), p.PathValue("resourceId"), &api.GetServiceGrantParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/service-grants/{id}/{resourceId}", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.ServiceGrantChange) (any, error) {
		result, err := s.sdk.SetServiceGrantWithResponse(ctx, p.org, p.PathValue("id"), p.PathValue("resourceId"), &api.SetServiceGrantParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/service-keys", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetApplicationServiceKeysWithResponse(ctx, p.org, p.PathValue("clientId"), &api.GetApplicationServiceKeysParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/service-keys", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.ServiceKeyChange) (any, error) {
		result, err := s.sdk.ChangeApplicationServiceKeyWithResponse(ctx, p.org, p.PathValue("clientId"), &api.ChangeApplicationServiceKeyParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/service-accounts/{serviceAccountId}/service-keys", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetServiceAccountServiceKeysWithResponse(ctx, p.org, p.PathValue("serviceAccountId"), &api.GetServiceAccountServiceKeysParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/service-accounts/{serviceAccountId}/service-keys", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.ServiceKeyChange) (any, error) {
		result, err := s.sdk.ChangeServiceAccountServiceKeyWithResponse(ctx, p.org, p.PathValue("serviceAccountId"), &api.ChangeServiceAccountServiceKeyParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/application-identities/{clientId}/service-access", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetApplicationServiceAccessWithResponse(ctx, p.org, p.PathValue("clientId"), &api.GetApplicationServiceAccessParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/application-identities/{clientId}/service-access", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.ServiceAccessChange) (any, error) {
		result, err := s.sdk.SetApplicationServiceAccessWithResponse(ctx, p.org, p.PathValue("clientId"), &api.SetApplicationServiceAccessParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/service-accounts/{serviceAccountId}/hosts/{clientId}", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetServiceAccountHostWithResponse(ctx, p.org, p.PathValue("serviceAccountId"), p.PathValue("clientId"), &api.GetServiceAccountHostParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/service-accounts/{serviceAccountId}/hosts/{clientId}", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.ServiceAccessChange) (any, error) {
		result, err := s.sdk.SetServiceAccountHostWithResponse(ctx, p.org, p.PathValue("serviceAccountId"), p.PathValue("clientId"), &api.SetServiceAccountHostParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/service-accounts", s.peopleRead([]string{"after"}, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListServiceAccountsWithResponse(ctx, p.org, &api.ListServiceAccountsParams{XRequestID: p.id, After: p.value("after")})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/service-accounts", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.CreateServiceAccount) (any, error) {
		result, err := s.sdk.CreateServiceAccountWithResponse(ctx, p.org, &api.CreateServiceAccountParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/service-accounts/{serviceAccountId}", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetServiceAccountWithResponse(ctx, p.org, p.PathValue("serviceAccountId"), &api.GetServiceAccountParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PATCH /bff/v1/organizations/{organizationId}/service-accounts/{serviceAccountId}", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.ServiceAccountChange) (any, error) {
		result, err := s.sdk.UpdateServiceAccountWithResponse(ctx, p.org, p.PathValue("serviceAccountId"), &api.UpdateServiceAccountParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
}
