package portalbff

import (
	"context"
	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
)

func (s *Service) registerMemberFields(routes routeMux) {
	routes.HandleFunc("GET "+organizationPath+"/member-fields", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListMemberFieldsWithResponse(ctx, p.org, &api.ListMemberFieldsParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST "+organizationPath+"/member-fields", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.CreateFieldInput) (any, error) {
		result, err := s.sdk.CreateMemberFieldWithResponse(ctx, p.org, &api.CreateMemberFieldParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT "+organizationPath+"/member-fields", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.RenameFieldInput) (any, error) {
		result, err := s.sdk.RenameMemberFieldWithResponse(ctx, p.org, &api.RenameMemberFieldParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST "+organizationPath+"/member-fields/delete", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.DeleteFieldInput) (any, error) {
		result, err := s.sdk.DeleteMemberFieldWithResponse(ctx, p.org, &api.DeleteMemberFieldParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET "+memberPath+"/custom-fields", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListMemberFieldValuesWithResponse(ctx, p.org, p.member, &api.ListMemberFieldValuesParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT "+memberPath+"/custom-fields", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.FieldValueInput) (any, error) {
		result, err := s.sdk.PutMemberFieldValueWithResponse(ctx, p.org, p.member, &api.PutMemberFieldValueParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
}
