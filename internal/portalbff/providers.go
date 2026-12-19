package portalbff

import (
	"context"
	"net/http"

	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
)

func validProvider(p peopleRequest) bool {
	return api.Kind(p.PathValue("kind")).Valid() && validID(p.PathValue("providerId"))
}

func (s *Service) checkProviderCredentials(w http.ResponseWriter, r *http.Request) {
	p, ok := peopleParams(r, nil)
	if !ok || !validProvider(p) || r.ContentLength != 0 || len(r.Header.Values(impactHeader)) != 0 {
		problem(w, 400, "invalid_request")
		return
	}
	s.submit(w, r, nil, func(ctx context.Context, id, impact string) (any, error) {
		result, err := s.sdk.CheckProviderCredentialsWithResponse(ctx, p.org, api.Kind(p.PathValue("kind")), p.PathValue("providerId"), &api.CheckProviderCredentialsParams{XRequestID: &id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	})
}

func (s *Service) registerProviders(routes routeMux) {
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/providers", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListProvidersWithResponse(ctx, p.org, &api.ListProvidersParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/providers/{kind}", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.CreateProviderInput) (any, error) {
		if !api.Kind(p.PathValue("kind")).Valid() {
			return nil, errInput
		}
		result, err := s.sdk.CreateProviderWithResponse(ctx, p.org, api.Kind(p.PathValue("kind")), &api.CreateProviderParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/providers/{kind}/{providerId}", peopleWrite(s, true, func(ctx context.Context, p peopleRequest, body api.UpdateProviderInput) (any, error) {
		if !validProvider(p) {
			return nil, errInput
		}
		result, err := s.sdk.UpdateProviderWithResponse(ctx, p.org, api.Kind(p.PathValue("kind")), p.PathValue("providerId"), &api.UpdateProviderParams{XRequestID: p.id, MemberIDConfirmImpact: p.impact}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("DELETE /bff/v1/organizations/{organizationId}/providers/{kind}/{providerId}", peopleWrite(s, true, func(ctx context.Context, p peopleRequest, body api.ProviderDeletion) (any, error) {
		if !validProvider(p) || p.impact == nil {
			return nil, errInput
		}
		result, err := s.sdk.DeleteProviderWithResponse(ctx, p.org, api.Kind(p.PathValue("kind")), p.PathValue("providerId"), &api.DeleteProviderParams{XRequestID: p.id, MemberIDConfirmImpact: p.impact}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/providers/{kind}/{providerId}/check", s.checkProviderCredentials)
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/providers/{kind}/{providerId}/directory-check", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.ProviderCheckQuery) (any, error) {
		if !validProvider(p) {
			return nil, errInput
		}
		result, err := s.sdk.CheckProviderDirectoryWithResponse(ctx, p.org, api.Kind(p.PathValue("kind")), p.PathValue("providerId"), &api.CheckProviderDirectoryParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		if result.JSON200 == nil {
			return nil, errUnavailable
		}
		if p.PathValue("kind") == "dingtalk" {
			report, err := result.JSON200.AsDingTalkDirectoryCheck()
			if err != nil || report.SourceID != p.PathValue("providerId") {
				return nil, errUnavailable
			}
			return report, nil
		}
		report, err := result.JSON200.AsFeishuDirectoryCheck()
		if err != nil || report.CheckedAt.IsZero() {
			return nil, errUnavailable
		}
		return report, nil
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/providers/{kind}/{providerId}/deletion-impact", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		if !validProvider(p) {
			return nil, errInput
		}
		result, err := s.sdk.PreviewProviderDeletionWithResponse(ctx, p.org, api.Kind(p.PathValue("kind")), p.PathValue("providerId"), &api.PreviewProviderDeletionParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/dingtalk-application", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetDingTalkApplicationWithResponse(ctx, p.org, &api.GetDingTalkApplicationParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/dingtalk-application", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.DingTalkCredentials) (any, error) {
		result, err := s.sdk.ConfigureDingTalkApplicationWithResponse(ctx, p.org, &api.ConfigureDingTalkApplicationParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
}
