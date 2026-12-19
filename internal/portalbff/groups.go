package portalbff

import (
	"context"

	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
)

func (s *Service) registerGroups(routes routeMux) {
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/groups", s.peopleRead([]string{"q", "after"}, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListGroupsWithResponse(ctx, p.org, &api.ListGroupsParams{XRequestID: p.id, Q: p.value("q"), After: p.value("after")})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/groups", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.CreateGroup) (any, error) {
		result, err := s.sdk.CreateGroupWithResponse(ctx, p.org, &api.CreateGroupParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/groups/{groupId}", s.peopleRead([]string{"after"}, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetGroupWithResponse(ctx, p.org, p.PathValue("groupId"), &api.GetGroupParams{XRequestID: p.id, After: p.value("after")})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/groups/{groupId}", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.ReplaceGroup) (any, error) {
		result, err := s.sdk.ReplaceGroupWithResponse(ctx, p.org, p.PathValue("groupId"), &api.ReplaceGroupParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("DELETE /bff/v1/organizations/{organizationId}/groups/{groupId}", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.DeleteGroup) (any, error) {
		result, err := s.sdk.DeleteGroupWithResponse(ctx, p.org, p.PathValue("groupId"), &api.DeleteGroupParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/groups/{groupId}/candidates", s.peopleRead([]string{"q", "after"}, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListGroupCandidatesWithResponse(ctx, p.org, p.PathValue("groupId"), &api.ListGroupCandidatesParams{XRequestID: p.id, Q: p.value("q"), After: p.value("after")})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/groups/{groupId}/members", s.peopleRead([]string{"q", "after"}, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListGroupMembersWithResponse(ctx, p.org, p.PathValue("groupId"), &api.ListGroupMembersParams{XRequestID: p.id, Q: p.value("q"), After: p.value("after")})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PATCH /bff/v1/organizations/{organizationId}/groups/{groupId}/members", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.RosterChange) (any, error) {
		result, err := s.sdk.ChangeGroupMembersWithResponse(ctx, p.org, p.PathValue("groupId"), &api.ChangeGroupMembersParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/groups/{groupId}/members/preview", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.GroupRemovalInput) (any, error) {
		result, err := s.sdk.PreviewGroupMembersWithResponse(ctx, p.org, p.PathValue("groupId"), &api.PreviewGroupMembersParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT /bff/v1/organizations/{organizationId}/groups/{groupId}/members/{memberId}", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.RosterAdd) (any, error) {
		result, err := s.sdk.AddGroupMemberWithResponse(ctx, p.org, p.PathValue("groupId"), p.member, &api.AddGroupMemberParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("DELETE /bff/v1/organizations/{organizationId}/groups/{groupId}/members/{memberId}", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.RosterRemove) (any, error) {
		result, err := s.sdk.RemoveGroupMemberWithResponse(ctx, p.org, p.PathValue("groupId"), p.member, &api.RemoveGroupMemberParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/members/{memberId}/groups", s.peopleRead([]string{"q", "after"}, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListMemberGroupsWithResponse(ctx, p.org, p.member, &api.ListMemberGroupsParams{XRequestID: p.id, Q: p.value("q"), After: p.value("after")})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PATCH /bff/v1/organizations/{organizationId}/members/{memberId}/groups", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.GroupTransferCommit) (any, error) {
		result, err := s.sdk.ChangeMemberGroupsWithResponse(ctx, p.org, p.member, &api.ChangeMemberGroupsParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET /bff/v1/organizations/{organizationId}/members/{memberId}/groups/candidates", s.peopleRead([]string{"q", "after"}, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListMemberGroupCandidatesWithResponse(ctx, p.org, p.member, &api.ListMemberGroupCandidatesParams{XRequestID: p.id, Q: p.value("q"), After: p.value("after")})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organizations/{organizationId}/members/{memberId}/groups/preview", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.GroupTransferInput) (any, error) {
		result, err := s.sdk.PreviewMemberGroupsWithResponse(ctx, p.org, p.member, &api.PreviewMemberGroupsParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
}
