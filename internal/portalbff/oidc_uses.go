package portalbff

import (
	"context"

	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
)

func (s *Service) registerOIDCUses(routes routeMux) {
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/oidc-application-uses", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListOIDCUsesWithResponse(ctx, p.org, &api.ListOIDCUsesParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/oidc-application-uses/{clientId}", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetOIDCUseWithResponse(ctx, p.org, p.PathValue("clientId"), &api.GetOIDCUseParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/enablement", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.SetOIDCEnrollmentJSONRequestBody) (any, error) {
		result, err := s.sdk.SetOIDCEnrollmentWithResponse(ctx, p.org, p.PathValue("clientId"), &api.SetOIDCEnrollmentParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/oidc-sign-in-policy", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetOIDCSignInDefaultWithResponse(ctx, p.org, &api.GetOIDCSignInDefaultParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/oidc-sign-in-policy", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.SetOIDCSignInDefaultJSONRequestBody) (any, error) {
		result, err := s.sdk.SetOIDCSignInDefaultWithResponse(ctx, p.org, &api.SetOIDCSignInDefaultParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/email-sharing", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetOIDCEmailSharingWithResponse(ctx, p.org, p.PathValue("clientId"), &api.GetOIDCEmailSharingParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/email-sharing", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.SetOIDCEmailSharingJSONRequestBody) (any, error) {
		result, err := s.sdk.SetOIDCEmailSharingWithResponse(ctx, p.org, p.PathValue("clientId"), &api.SetOIDCEmailSharingParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/sign-in-policy", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetOIDCSignInPolicyWithResponse(ctx, p.org, p.PathValue("clientId"), &api.GetOIDCSignInPolicyParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/sign-in-policy", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.SetOIDCSignInPolicyJSONRequestBody) (any, error) {
		result, err := s.sdk.SetOIDCSignInPolicyWithResponse(ctx, p.org, p.PathValue("clientId"), &api.SetOIDCSignInPolicyParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/oidc-applications/{applicationId}/authentication-policy", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetOIDCAuthenticationPolicyWithResponse(ctx, p.org, p.PathValue("applicationId"), &api.GetOIDCAuthenticationPolicyParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/oidc-applications/{applicationId}/authentication-policy", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.SetOIDCAuthenticationPolicyJSONRequestBody) (any, error) {
		result, err := s.sdk.SetOIDCAuthenticationPolicyWithResponse(ctx, p.org, p.PathValue("applicationId"), &api.SetOIDCAuthenticationPolicyParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/oidc-applications/{applicationId}/member-admission", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetOIDCAdmissionWithResponse(ctx, p.org, p.PathValue("applicationId"), &api.GetOIDCAdmissionParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/oidc-applications/{applicationId}/member-admission", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.PutOIDCAdmissionJSONRequestBody) (any, error) {
		result, err := s.sdk.PutOIDCAdmissionWithResponse(ctx, p.org, p.PathValue("applicationId"), &api.PutOIDCAdmissionParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/oidc-applications/{applicationId}/member-admission/members/{memberId}", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.EvaluateOIDCAdmissionWithResponse(ctx, p.org, p.PathValue("applicationId"), p.member, &api.EvaluateOIDCAdmissionParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/group-visibility", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetGroupVisibilityWithResponse(ctx, p.org, p.PathValue("clientId"), &api.GetGroupVisibilityParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/oidc-applications/{clientId}/group-visibility", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.PutGroupVisibilityJSONRequestBody) (any, error) {
		result, err := s.sdk.PutGroupVisibilityWithResponse(ctx, p.org, p.PathValue("clientId"), &api.PutGroupVisibilityParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
}
