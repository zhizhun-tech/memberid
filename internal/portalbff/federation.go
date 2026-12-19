package portalbff

import (
	"context"

	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
)

func (s *Service) registerFederation(routes routeMux) {
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/saml-identity-provider", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetSAMLIdentityProviderWithResponse(ctx, p.org, &api.GetSAMLIdentityProviderParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/saml-service-providers", s.peopleRead([]string{"limit", "after"}, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListSAMLServiceProvidersWithResponse(ctx, p.org, &api.ListSAMLServiceProvidersParams{XRequestID: p.id, After: p.value("after"), Limit: p.limit})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/saml-service-providers", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.CreateSAMLServiceProviderJSONRequestBody) (any, error) {
		result, err := s.sdk.CreateSAMLServiceProviderWithResponse(ctx, p.org, &api.CreateSAMLServiceProviderParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON201)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/saml-service-providers/{serviceProviderId}", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetSAMLServiceProviderWithResponse(ctx, p.org, p.PathValue("serviceProviderId"), &api.GetSAMLServiceProviderParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/saml-service-providers/{serviceProviderId}", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.ReplaceSAMLServiceProviderJSONRequestBody) (any, error) {
		result, err := s.sdk.ReplaceSAMLServiceProviderWithResponse(ctx, p.org, p.PathValue("serviceProviderId"), &api.ReplaceSAMLServiceProviderParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/saml-service-providers/{serviceProviderId}/retire", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.RetireSAMLServiceProviderJSONRequestBody) (any, error) {
		result, err := s.sdk.RetireSAMLServiceProviderWithResponse(ctx, p.org, p.PathValue("serviceProviderId"), &api.RetireSAMLServiceProviderParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/saml-application-uses", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListSAMLUsesWithResponse(ctx, p.org, &api.ListSAMLUsesParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/saml-application-uses/{serviceProviderId}", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetSAMLUseWithResponse(ctx, p.org, p.PathValue("serviceProviderId"), &api.GetSAMLUseParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/saml-service-providers/{serviceProviderId}/enablement", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.SetSAMLEnrollmentJSONRequestBody) (any, error) {
		result, err := s.sdk.SetSAMLEnrollmentWithResponse(ctx, p.org, p.PathValue("serviceProviderId"), &api.SetSAMLEnrollmentParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/saml-application-uses/{serviceProviderId}/name-ids/{memberId}", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.InspectEnrolledSAMLNameIDWithResponse(ctx, p.org, p.PathValue("serviceProviderId"), p.member, &api.InspectEnrolledSAMLNameIDParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/saml-application-uses/{serviceProviderId}/name-ids/{memberId}", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.AllocateEnrolledSAMLNameIDJSONRequestBody) (any, error) {
		result, err := s.sdk.AllocateEnrolledSAMLNameIDWithResponse(ctx, p.org, p.PathValue("serviceProviderId"), p.member, &api.AllocateEnrolledSAMLNameIDParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/saml-service-providers/{applicationId}/authentication-policy", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetSAMLAuthenticationPolicyWithResponse(ctx, p.org, p.PathValue("applicationId"), &api.GetSAMLAuthenticationPolicyParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/saml-service-providers/{applicationId}/authentication-policy", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.SetSAMLAuthenticationPolicyJSONRequestBody) (any, error) {
		result, err := s.sdk.SetSAMLAuthenticationPolicyWithResponse(ctx, p.org, p.PathValue("applicationId"), &api.SetSAMLAuthenticationPolicyParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/saml-service-providers/{applicationId}/member-admission", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetSAMLAdmissionWithResponse(ctx, p.org, p.PathValue("applicationId"), &api.GetSAMLAdmissionParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/saml-service-providers/{applicationId}/member-admission", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.PutSAMLAdmissionJSONRequestBody) (any, error) {
		result, err := s.sdk.PutSAMLAdmissionWithResponse(ctx, p.org, p.PathValue("applicationId"), &api.PutSAMLAdmissionParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/saml-service-providers/{applicationId}/member-admission/members/{memberId}", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.EvaluateSAMLAdmissionWithResponse(ctx, p.org, p.PathValue("applicationId"), p.member, &api.EvaluateSAMLAdmissionParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
}
