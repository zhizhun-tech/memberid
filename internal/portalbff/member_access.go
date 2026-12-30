package portalbff

import (
	"context"
	"net/http"

	"github.com/google/uuid"

	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
)

func (s *Service) registerMemberAccess(routes routeMux) {
	const lifecycle = memberPath + "/lifecycle"
	const bindings = memberPath + "/bindings"
	const grants = memberPath + "/grants"
	const update = memberPath + "/updates/{updateId}"
	routes.HandleFunc("GET "+lifecycle, s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetMemberLifecycleWithResponse(ctx, p.org, p.member, &api.GetMemberLifecycleParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST "+lifecycle+"/preview", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.LifecycleChange) (any, error) {
		result, err := s.sdk.PreviewMemberLifecycleWithResponse(ctx, p.org, p.member, &api.PreviewMemberLifecycleParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT "+lifecycle, peopleWrite(s, true, func(ctx context.Context, p peopleRequest, body api.LifecycleChange) (any, error) {
		result, err := s.sdk.ChangeMemberLifecycleWithResponse(ctx, p.org, p.member, &api.ChangeMemberLifecycleParams{XRequestID: p.id, MemberIDConfirmImpact: p.impact}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET "+bindings, s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListMemberBindingsWithResponse(ctx, p.org, p.member, &api.ListMemberBindingsParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST "+memberPath+"/directory-bindings", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.DirectoryBindingInput) (any, error) {
		result, err := s.sdk.BindDirectoryEmployeeWithResponse(ctx, p.org, p.member, &api.BindDirectoryEmployeeParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST "+bindings, peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.BindFactor) (any, error) {
		result, err := s.sdk.BindMemberFactorWithResponse(ctx, p.org, p.member, &api.BindMemberFactorParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("DELETE "+bindings+"/{factorId}", func(w http.ResponseWriter, r *http.Request) {
		p, ok := peopleParams(r, nil)
		if !ok || r.ContentLength != 0 {
			problem(w, 400, "invalid_request")
			return
		}
		s.submit(w, r, nil, func(ctx context.Context, id, impact string) (any, error) {
			result, err := s.sdk.RevokeMemberBindingWithResponse(ctx, p.org, p.member, r.PathValue("factorId"), &api.RevokeMemberBindingParams{XRequestID: &id, MemberIDConfirmImpact: optionalPeople[string](impact)})
			if err != nil {
				return nil, err
			}
			if result.StatusCode() != http.StatusNoContent {
				return nil, errUnavailable
			}
			return struct{}{}, nil
		})
	})
	routes.HandleFunc("GET /bff/v1/factors/{factorId}", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetFactorWithResponse(ctx, p.PathValue("factorId"), &api.GetFactorParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/eligibility", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.EligibilityRequest) (any, error) {
		result, err := s.sdk.CheckMemberEligibilityWithResponse(ctx, &api.CheckMemberEligibilityParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST "+organizationPath+"/member-eligibility", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.MemberEligibilityRequest) (any, error) {
		result, err := s.sdk.QueryEligibleMembersWithResponse(ctx, p.org, &api.QueryEligibleMembersParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET "+grants, s.peopleRead([]string{"after", "limit"}, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListMemberGrantsWithResponse(ctx, p.org, p.member, &api.ListMemberGrantsParams{XRequestID: p.id, After: p.value("after"), Limit: p.limit})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET "+grants+"/{grantId}/api-scopes", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListGrantAPIScopesWithResponse(ctx, p.org, p.member, p.PathValue("grantId"), &api.ListGrantAPIScopesParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		if result.JSON200 == nil {
			return nil, errUnavailable
		}
		checked, err := result.JSON200.AsCheckedScopes()
		if err == nil && checked.Status == "checked" && checked.Resources != nil {
			return checked, nil
		}
		unavailable, err := result.JSON200.AsUnavailableScopes()
		if err != nil || !unavailable.Status.Valid() {
			return nil, errUnavailable
		}
		return unavailable, nil
	}))
	selectors := []string{"q", "after", "result", "applicationId", "includeAccess", "resourceAfter"}
	routes.HandleFunc("GET "+memberPath+"/sign-in-checks", s.peopleRead(selectors, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.CheckMemberSignInWithResponse(ctx, p.org, p.member, &api.CheckMemberSignInParams{
			XRequestID: p.id, Q: p.value("q"), After: p.value("after"), Result: optionalPeople[api.CheckMemberSignInParamsResult](p.q.Get("result")),
			ApplicationID: p.value("applicationId"), IncludeAccess: optionalPeople[api.CheckMemberSignInParamsIncludeAccess](p.q.Get("includeAccess")), ResourceAfter: p.value("resourceAfter"),
		})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	// updateId is supplied by the caller and is not an allocated Member ID.
	validateUpdate := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if _, err := uuid.Parse(r.PathValue("updateId")); err != nil {
				problem(w, 400, "invalid_request")
				return
			}
			next(w, r)
		}
	}
	routes.HandleFunc("GET "+update, validateUpdate(s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetMemberUpdateReceiptWithResponse(ctx, p.org, p.member, uuid.MustParse(p.PathValue("updateId")), &api.GetMemberUpdateReceiptParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	})))
	routes.HandleFunc("PUT "+update, validateUpdate(peopleWrite(s, true, func(ctx context.Context, p peopleRequest, body api.UpdateMember) (any, error) {
		result, err := s.sdk.ApplyMemberUpdateOnceWithResponse(ctx, p.org, p.member, uuid.MustParse(p.PathValue("updateId")), &api.ApplyMemberUpdateOnceParams{XRequestID: p.id, MemberIDConfirmImpact: p.impact}, body)
		if err != nil {
			return nil, err
		}
		if result.JSON201 != nil {
			return result.JSON201, nil
		}
		return peopleResult(result.JSON200)
	})))
}
