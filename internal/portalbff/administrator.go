package portalbff

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"slices"

	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
)

func (s *Service) administrator(w http.ResponseWriter, r *http.Request) {
	org, member := r.PathValue("organizationId"), r.PathValue("memberId")
	if !validID(org) || !validID(member) || r.URL.RawQuery != "" {
		problem(w, 400, "invalid_request")
		return
	}
	if r.Method == http.MethodGet {
		if r.ContentLength != 0 {
			problem(w, 400, "invalid_request")
			return
		}
		id := w.Header().Get("X-Request-ID")
		session, _, err := s.live(r, id, false, false)
		if err != nil {
			failure(w, err)
			return
		}
		view := api.GetMemberParamsViewDetail
		result, err := s.sdk.GetMemberWithResponse(context.WithValue(r.Context(), accessKey{}, session.Access), org, member, &api.GetMemberParams{XRequestID: &id, View: &view})
		if err != nil {
			failure(w, err)
			return
		}
		if result.JSON200 == nil {
			failure(w, errUnavailable)
			return
		}
		detail, err := result.JSON200.AsMemberDetail()
		if err != nil || detail.Member.ID != member || detail.Member.OrganizationID != org {
			failure(w, errUnavailable)
			return
		}
		respond(w, map[string]any{"memberId": member, "organizationId": org, "displayName": detail.Member.DisplayName, "enabled": slices.Contains(detail.AdministratorIds, member)})
		return
	}
	var body bytes.Buffer
	// field bounds and consumes the complete request before submission.
	r.Body = io.NopCloser(io.TeeReader(r.Body, &body))
	var enabled bool
	if !field(w, r, "enabled", &enabled) {
		problem(w, 400, "invalid_request")
		return
	}
	s.submit(w, r, body.Bytes(), func(ctx context.Context, id, impact string) (any, error) {
		params := &api.SetMemberAdministratorParams{XRequestID: &id}
		if impact != "" {
			params.MemberIDConfirmImpact = &impact
		}
		result, err := s.sdk.SetMemberAdministratorWithResponse(ctx, org, member, params, api.AdministratorAssignment{Enabled: enabled})
		if err != nil {
			return nil, err
		}
		if result.JSON200 == nil || result.JSON200.Enabled != enabled {
			return nil, errUnavailable
		}
		return result.JSON200, nil
	})
}
