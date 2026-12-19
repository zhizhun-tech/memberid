package portalbff

import (
	"context"
	"errors"
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/contracts/generated/bff"
	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
	"github.com/zhizhun-tech/memberid/internal/managementsdk"
)

// Preserve the reviewed directory diagnostics. Never forward provider payloads,
// raw failure text or the management response as a whole.
func directoryProblem(w http.ResponseWriter, err error) bool {
	upstream, ok := errors.AsType[*managementsdk.HTTPError](err)
	if !ok || upstream.Problem == nil {
		return false
	}
	p := upstream.Problem
	switch p.Code {
	case "review_changed", "directory_ineligible", "directory_identity_unverified", "directory_permission_denied", "provider_authorization_denied", "provider_authorization_revoked", "provider_rate_limited", "provider_unavailable":
		writeProblem(w, upstream.StatusCode, p.Code, bff.Problem{Operation: p.Operation, RequestReference: p.RequestReference})
		return true
	}
	return false
}

func (s *Service) registerEmployees(routes routeMux) {
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/directory/sources", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListDirectorySourcesWithResponse(ctx, p.org, &api.ListDirectorySourcesParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/dingtalk-directory/sources", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListDingTalkDirectorySourcesWithResponse(ctx, p.org, &api.ListDingTalkDirectorySourcesParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/dingtalk-directory/search", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.DingTalkSearch) (any, error) {
		result, err := s.sdk.SearchDingTalkEmployeesWithResponse(ctx, p.org, &api.SearchDingTalkEmployeesParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/dingtalk-directory/preview", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.DingTalkSelection) (any, error) {
		result, err := s.sdk.PreviewDingTalkEmployeeWithResponse(ctx, p.org, &api.PreviewDingTalkEmployeeParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/dingtalk-directory/provision", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.DingTalkSelection) (any, error) {
		result, err := s.sdk.ProvisionDingTalkEmployeeWithResponse(ctx, p.org, &api.ProvisionDingTalkEmployeeParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/dingtalk-directory/batch-evidence", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.BatchSelection) (any, error) {
		result, err := s.sdk.VerifyDingTalkBatchRowWithResponse(ctx, p.org, &api.VerifyDingTalkBatchRowParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/dingtalk-directory/batch-preview", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.BatchReviewInput) (any, error) {
		result, err := s.sdk.ReviewDingTalkBatchRowsWithResponse(ctx, p.org, &api.ReviewDingTalkBatchRowsParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/dingtalk-directory/batch-confirm", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.BatchConfirmation) (any, error) {
		result, err := s.sdk.ConfirmDingTalkBatchRowWithResponse(ctx, p.org, &api.ConfirmDingTalkBatchRowParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/feishu-directory/sources", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListFeishuDirectorySourcesWithResponse(ctx, p.org, &api.ListFeishuDirectorySourcesParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/feishu-directory/search", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.FeishuSearch) (any, error) {
		result, err := s.sdk.SearchFeishuEmployeesWithResponse(ctx, p.org, &api.SearchFeishuEmployeesParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/feishu-directory/preview", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.FeishuSelection) (any, error) {
		result, err := s.sdk.PreviewFeishuEmployeeWithResponse(ctx, p.org, &api.PreviewFeishuEmployeeParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/feishu-directory/provision", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.FeishuSelection) (any, error) {
		result, err := s.sdk.ProvisionFeishuEmployeeWithResponse(ctx, p.org, &api.ProvisionFeishuEmployeeParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/feishu-directory/batch-evidence", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.BatchSelection) (any, error) {
		result, err := s.sdk.VerifyFeishuBatchRowWithResponse(ctx, p.org, &api.VerifyFeishuBatchRowParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/feishu-directory/batch-preview", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.BatchReviewInput) (any, error) {
		result, err := s.sdk.ReviewFeishuBatchRowsWithResponse(ctx, p.org, &api.ReviewFeishuBatchRowsParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/feishu-directory/batch-confirm", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.BatchConfirmation) (any, error) {
		result, err := s.sdk.ConfirmFeishuBatchRowWithResponse(ctx, p.org, &api.ConfirmFeishuBatchRowParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
}
