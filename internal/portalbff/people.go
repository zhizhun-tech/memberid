package portalbff

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"

	"github.com/zhizhun-tech/memberid/internal/contracts"
	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
)

const (
	organizationsPath = "/bff/v1/organizations"
	organizationPath  = organizationsPath + "/{organizationId}"
	membersPath       = organizationPath + "/members"
	memberPath        = membersPath + "/{memberId}"
)

// A route chooses its SDK method and input shape before any browser input is
// examined. Only single, named query values and approved headers reach the SDK.
type peopleRequest struct {
	*http.Request
	id, impact  *string
	org, member string
	q           url.Values
	limit       *int
}

func peopleParams(r *http.Request, names []string) (peopleRequest, bool) {
	p := peopleRequest{Request: r, org: r.PathValue("organizationId"), member: r.PathValue("memberId")}
	for _, key := range []string{
		"organizationId", "groupId", "memberId", "factorId", "grantId", "serviceAccountId",
		"clientId", "id", "applicationId", "serviceProviderId", "resourceId", "delegationId", "domainId",
	} {
		if value := r.PathValue(key); value != "" && !validID(value) {
			return p, false
		}
	}
	q, ok := query(r, names...)
	if !ok {
		return p, false
	}
	p.q = q
	if q.Has("limit") {
		limit, err := strconv.Atoi(q.Get("limit"))
		if err != nil || limit < 1 || limit > 100 {
			return p, false
		}
		p.limit = &limit
	}
	return p, true
}

func optionalPeople[T ~string](s string) *T {
	if s == "" {
		return nil
	}
	v := T(s)
	return &v
}

func (p peopleRequest) value(name string) *string { return optionalPeople[string](p.q.Get(name)) }

func peopleResult[T any](v *T) (any, error) {
	if v == nil {
		return nil, errUnavailable
	}
	return v, nil
}

func (s *Service) peopleRead(names []string, read func(context.Context, peopleRequest) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := peopleParams(r, names)
		if !ok || r.ContentLength != 0 || len(r.Header.Values(confirmationHeader)) != 0 || len(r.Header.Values(impactHeader)) != 0 {
			problem(w, 400, "invalid_request")
			return
		}
		id := w.Header().Get("X-Request-ID")
		session, _, err := s.live(r, id, false, false)
		if err != nil {
			failure(w, err)
			return
		}
		p.id = &id
		v, err := read(context.WithValue(r.Context(), accessKey{}, session.Access), p)
		if err != nil {
			failure(w, err)
			return
		}
		respond(w, v)
	}
}

// Round-trip only closed request objects. Comparing their sorted keys and
// values rejects missing required fields, case aliases and unknown fields,
// including nested input. Never normalize the bytes bound to the review.
func exactPeopleInput(raw []byte, target any) bool {
	d := jsontext.NewDecoder(bytes.NewReader(raw))
	for {
		token, err := d.ReadToken()
		if err == io.EOF {
			break
		}
		if err != nil || token.Kind() == 'n' {
			return false
		}
	}
	if json.Unmarshal(raw, target) != nil {
		return false
	}
	encoded, err := json.Marshal(target)
	original, typed := jsontext.Value(raw).Clone(), jsontext.Value(encoded)
	sort := jsontext.ReorderRawObjects(true)
	return err == nil && original.Kind() == '{' && original.Format(sort) == nil && typed.Format(sort) == nil && bytes.Equal(original, typed)
}

func peopleWrite[T any](s *Service, impact bool, write func(context.Context, peopleRequest, T) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := peopleParams(r, nil)
		if !ok || !impact && len(r.Header.Values(impactHeader)) != 0 {
			problem(w, 400, "invalid_request")
			return
		}
		var body T
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 {
			problem(w, 415, "json_required")
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, contracts.ManagementBodyLimit(r)))
		if err != nil || !exactPeopleInput(raw, &body) {
			problem(w, 400, "invalid_request")
			return
		}
		s.submit(w, r, raw, func(ctx context.Context, id, confirmation string) (any, error) {
			p.id = &id
			p.impact = optionalPeople[string](confirmation)
			return write(ctx, p, body)
		})
	}
}

func (s *Service) registerPeople(routes routeMux) {
	s.registerMemberFields(routes)
	s.registerEmployees(routes)
	s.registerProviders(routes)
	s.registerGroups(routes)
	s.registerServiceAccounts(routes)
	s.registerHistory(routes)
	s.registerMemberAccess(routes)
	routes.HandleFunc("GET "+organizationsPath, s.peopleRead([]string{"after", "limit"}, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListOrganizationsWithResponse(ctx, &api.ListOrganizationsParams{XRequestID: p.id, After: p.value("after"), Limit: p.limit})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST "+organizationsPath, peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.CreateOrganization) (any, error) {
		result, err := s.sdk.CreateOrganizationWithResponse(ctx, &api.CreateOrganizationParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON201)
	}))
	routes.HandleFunc("GET "+organizationPath, s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		view := api.GetOrganizationParamsViewDetail
		result, err := s.sdk.GetOrganizationWithResponse(ctx, p.org, &api.GetOrganizationParams{XRequestID: p.id, View: &view})
		if err != nil {
			return nil, err
		}
		if result.JSON200 == nil {
			return nil, errUnavailable
		}
		detail, err := result.JSON200.AsOrganizationDetail()
		if err != nil || detail.ID != p.org {
			return nil, errUnavailable
		}
		return detail, nil
	}))
	routes.HandleFunc("PATCH "+organizationPath, peopleWrite(s, true, func(ctx context.Context, p peopleRequest, body api.UpdateOrganization) (any, error) {
		result, err := s.sdk.UpdateOrganizationWithResponse(ctx, p.org, &api.UpdateOrganizationParams{XRequestID: p.id, MemberIDConfirmImpact: p.impact}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT "+organizationPath+"/login-slug", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.ChangeLoginSlug) (any, error) {
		result, err := s.sdk.PutOrganizationLoginSlugWithResponse(ctx, p.org, &api.PutOrganizationLoginSlugParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST /bff/v1/organization-enrollments", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.OrganizationEnrollment) (any, error) {
		result, err := s.sdk.EnrollOrganizationWithResponse(ctx, &api.EnrollOrganizationParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET "+organizationPath+"/enrollment", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetOrganizationEnrollmentWithResponse(ctx, p.org, &api.GetOrganizationEnrollmentParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	filters := []string{"q", "after", "limit", "status", "administrator"}
	routes.HandleFunc("GET /bff/v1/members", s.peopleRead(filters, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListAllMembersWithResponse(ctx, &api.ListAllMembersParams{
			XRequestID: p.id, Q: p.value("q"), After: p.value("after"), Limit: p.limit,
			Status:        optionalPeople[api.ListAllMembersParamsStatus](p.q.Get("status")),
			Administrator: optionalPeople[api.ListAllMembersParamsAdministrator](p.q.Get("administrator")),
		})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET "+membersPath, s.peopleRead(filters, func(ctx context.Context, p peopleRequest) (any, error) {
		view := api.Assignments
		result, err := s.sdk.ListMembersWithResponse(ctx, p.org, &api.ListMembersParams{
			XRequestID: p.id, Q: p.value("q"), After: p.value("after"), Limit: p.limit, View: &view,
			Status:        optionalPeople[api.ListMembersParamsStatus](p.q.Get("status")),
			Administrator: optionalPeople[api.ListMembersParamsAdministrator](p.q.Get("administrator")),
		})
		if err != nil {
			return nil, err
		}
		if result.JSON200 == nil {
			return nil, errUnavailable
		}
		page, err := result.JSON200.AsMemberAssignments()
		if err != nil || page.Items == nil || page.AdministratorIds == nil {
			return nil, errUnavailable
		}
		return page, nil
	}))
	routes.HandleFunc("POST "+membersPath, peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.CreateMember) (any, error) {
		result, err := s.sdk.CreateMemberWithResponse(ctx, p.org, &api.CreateMemberParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON201)
	}))
	routes.HandleFunc("GET "+memberPath, s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		view := api.GetMemberParamsViewDetail
		result, err := s.sdk.GetMemberWithResponse(ctx, p.org, p.member, &api.GetMemberParams{XRequestID: p.id, View: &view})
		if err != nil {
			return nil, err
		}
		if result.JSON200 == nil {
			return nil, errUnavailable
		}
		detail, err := result.JSON200.AsMemberDetail()
		if err != nil || detail.Member.ID != p.member || detail.Member.OrganizationID != p.org {
			return nil, errUnavailable
		}
		return detail, nil
	}))
	routes.HandleFunc("PATCH "+memberPath, peopleWrite(s, true, func(ctx context.Context, p peopleRequest, body api.UpdateMember) (any, error) {
		result, err := s.sdk.UpdateMemberWithResponse(ctx, p.org, p.member, &api.UpdateMemberParams{XRequestID: p.id, MemberIDConfirmImpact: p.impact}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET "+organizationPath+"/directory-sync", s.peopleRead([]string{"after"}, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.ListDirectorySyncWithResponse(ctx, p.org, &api.ListDirectorySyncParams{XRequestID: p.id, After: p.value("after")})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST "+memberPath+"/directory-sync", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.SyncRequest) (any, error) {
		result, err := s.sdk.RecoverDirectorySyncWithResponse(ctx, p.org, p.member, &api.RecoverDirectorySyncParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET "+memberPath+"/work-profile", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetMemberWorkProfileWithResponse(ctx, p.org, p.member, &api.GetMemberWorkProfileParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT "+memberPath+"/work-profile", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.MemberWorkProfile) (any, error) {
		result, err := s.sdk.PutMemberWorkProfileWithResponse(ctx, p.org, p.member, &api.PutMemberWorkProfileParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("GET "+memberPath+"/email", s.peopleRead(nil, func(ctx context.Context, p peopleRequest) (any, error) {
		result, err := s.sdk.GetMemberEmailWithResponse(ctx, p.org, p.member, &api.GetMemberEmailParams{XRequestID: p.id})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT "+memberPath+"/email", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.MemberEmailInput) (any, error) {
		result, err := s.sdk.PutMemberEmailWithResponse(ctx, p.org, p.member, &api.PutMemberEmailParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST "+memberPath+"/password", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.MemberLoginName) (any, error) {
		result, err := s.sdk.CreateMemberPasswordWithResponse(ctx, p.org, p.member, &api.CreateMemberPasswordParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST "+memberPath+"/sign-ins/revoke", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body struct{}) (any, error) {
		result, err := s.sdk.RevokeMemberSignInsWithResponse(ctx, p.org, p.member, &api.RevokeMemberSignInsParams{XRequestID: p.id}, api.RevokeMemberSignInsInput{})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("POST "+memberPath+"/password/reset", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body struct{}) (any, error) {
		result, err := s.sdk.ResetMemberPasswordWithResponse(ctx, p.org, p.member, &api.ResetMemberPasswordParams{XRequestID: p.id}, api.ResetPasswordInput{})
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
	routes.HandleFunc("PUT "+memberPath+"/login-name", peopleWrite(s, false, func(ctx context.Context, p peopleRequest, body api.ChangeMemberLoginName) (any, error) {
		result, err := s.sdk.PutMemberLoginNameWithResponse(ctx, p.org, p.member, &api.PutMemberLoginNameParams{XRequestID: p.id}, body)
		if err != nil {
			return nil, err
		}
		return peopleResult(result.JSON200)
	}))
}
