package portalbff

import (
	"context"

	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
)

func (s *Service) registerDirectoryGrants(routes routeMux) {
	const list = organizationPath + "/directory-grants"
	const item = list + "/{clientId}"
	routes.HandleFunc("GET "+list, s.peopleRead([]string{"clientId", "after", "limit", "permission", "status"}, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListDirectoryGrantsWithResponse(ctx, p.org, &api.ListDirectoryGrantsParams{
			XRequestID: p.id, ClientID: p.value("clientId"), After: p.value("after"), Limit: p.limit,
			Permission: optionalPeople[api.ListDirectoryGrantsParamsPermission](p.q.Get("permission")),
			Status:     optionalPeople[api.ListDirectoryGrantsParamsStatus](p.q.Get("status")),
		})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET "+item, s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetDirectoryGrantWithResponse(ctx, p.org, p.PathValue("clientId"), &api.GetDirectoryGrantParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT "+item, peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.DirectoryGrantChange) (any, error) {
		result, err := s.sdk.ReplaceDirectoryGrantWithResponse(ctx, p.org, p.PathValue("clientId"), &api.ReplaceDirectoryGrantParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST "+item+"/migration-decisions", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body migrationDecision) (any, error) {
		result, err := s.sdk.ResolveDirectoryGrantMigrationWithResponse(ctx, p.org, p.PathValue("clientId"), &api.ResolveDirectoryGrantMigrationParams{XRequestID: p.id}, body.DirectoryMigrationDecision)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
}

// The generated union stores arbitrary JSON. Decode a concrete variant before
// the standard round-trip check so extra keys cannot reach the management API.
type migrationDecision struct{ api.DirectoryMigrationDecision }

func (d *migrationDecision) UnmarshalJSON(raw []byte) error {
	var revoke api.RevokeDirectoryMigration
	var enroll api.EnrollDirectoryMigration
	var grant api.GrantDirectoryMigration
	switch {
	case exactPeopleInput(raw, &revoke) && revoke.Decision.Valid():
		return d.FromRevokeDirectoryMigration(revoke)
	case exactPeopleInput(raw, &enroll) && enroll.Decision.Valid() && enroll.MemberAccess.Valid() && enroll.SignInPolicy.Valid():
		return d.FromEnrollDirectoryMigration(enroll)
	case exactPeopleInput(raw, &grant) && grant.Decision.Valid() && grant.MemberAccess.Valid():
		return d.FromGrantDirectoryMigration(grant)
	default:
		return errInput
	}
}
