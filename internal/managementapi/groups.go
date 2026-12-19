package managementapi

import (
	"net/http"
	"net/url"

	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/management"
)

func (s *operations) registerGroups(prefix string) {
	collection := prefix + "/organizations/{organizationId}/groups"
	group := collection + "/{groupId}"
	member := group + "/members/{memberId}"
	memberships := prefix + "/organizations/{organizationId}/members/{memberId}/groups"
	s.routes.HandleFunc("GET "+memberships, s.groupsForMember(false))
	s.routes.HandleFunc("GET "+memberships+"/candidates", s.groupsForMember(true))
	s.routes.HandleFunc("POST "+memberships+"/preview", s.transferGroups)
	s.routes.HandleFunc("PATCH "+memberships, s.transferGroups)
	s.routes.HandleFunc("GET "+collection, s.readGroups)
	s.routes.HandleFunc("GET "+group, s.readGroups)
	s.routes.HandleFunc("GET "+group+"/candidates", s.groupRoster(true))
	s.routes.HandleFunc("GET "+group+"/members", s.groupRoster(false))
	s.routes.HandleFunc("PATCH "+group+"/members", s.writeGroup)
	s.routes.HandleFunc("POST "+group+"/members/preview", s.previewGroupRemoval)
	s.routes.HandleFunc("POST "+collection, s.writeGroup)
	s.routes.HandleFunc("PUT "+group, s.writeGroup)
	s.routes.HandleFunc("DELETE "+group, s.writeGroup)
	s.routes.HandleFunc("PUT "+member, s.writeGroup)
	s.routes.HandleFunc("DELETE "+member, s.writeGroup)
}

func (s *operations) transferGroups(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		Respond(w, nil, identity.ErrInvalid)
		return
	}
	var input struct {
		Add    []identity.GroupRevision `json:"add"`
		Remove []identity.GroupRevision `json:"remove"`
		Review *string                  `json:"review"`
	}
	if !management.DecodeRequest(w, r, &input) {
		return
	}
	result, err := s.management.TransferGroups(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("memberId"),
		identity.GroupTransfer{Add: input.Add, Remove: input.Remove}, r.Method == http.MethodPost, input.Review)
	Respond(w, result, err)
}

func (s *operations) previewGroupRemoval(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		Respond(w, nil, identity.ErrInvalid)
		return
	}
	var input struct {
		Revision int64    `json:"revision"`
		Remove   []string `json:"remove"`
	}
	if !management.DecodeRequest(w, r, &input) {
		return
	}
	result, err := s.management.PreviewGroupRemoval(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("groupId"), input.Revision, input.Remove)
	Respond(w, result, err)
}

func (s *operations) groupsForMember(candidates bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if query := groupQuery(w, r, true); query != nil {
			page, err := s.management.GroupsForMember(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("memberId"), candidates, query.Get("q"), query.Get("after"), 50)
			Respond(w, page, err)
		}
	}
}

func groupQuery(w http.ResponseWriter, r *http.Request, search bool) url.Values {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		Respond(w, nil, identity.ErrInvalid)
		return nil
	}
	for key, values := range query {
		if len(values) != 1 || key != "after" && !(key == "q" && search) {
			Respond(w, nil, identity.ErrInvalid)
			return nil
		}
	}
	return query
}

func (s *operations) groupRoster(candidates bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if query := groupQuery(w, r, true); query != nil {
			page, err := s.management.GroupRoster(r.Context(), management.RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("groupId"), query.Get("q"), query.Get("after"), 50, candidates)
			Respond(w, page, err)
		}
	}
}

func (s *operations) readGroups(w http.ResponseWriter, r *http.Request) {
	org, id := r.PathValue("organizationId"), r.PathValue("groupId")
	query := groupQuery(w, r, id == "")
	if query == nil {
		return
	}
	if id == "" {
		page, err := s.management.Groups(r.Context(), management.RequestPrincipal(r), org, query.Get("q"), query.Get("after"), 50)
		Respond(w, page, err)
		return
	}
	detail, err := s.management.Group(r.Context(), management.RequestPrincipal(r), org, id, query.Get("after"), 50)
	Respond(w, detail, err)
}

func (s *operations) writeGroup(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		Respond(w, nil, identity.ErrInvalid)
		return
	}
	ctx, p := r.Context(), management.RequestPrincipal(r)
	org, id, member := r.PathValue("organizationId"), r.PathValue("groupId"), r.PathValue("memberId")
	switch {
	case r.Method == http.MethodPatch:
		var input identity.GroupRosterChange
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		result, err := s.management.ChangeGroupMembers(ctx, p, org, id, input)
		Respond(w, result, err)
	case member != "" && r.Method == http.MethodDelete:
		var input struct {
			Revision      int64   `json:"revision"`
			RemovalReview *string `json:"removalReview"`
		}
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		result, err := s.management.ChangeGroupMembers(ctx, p, org, id, identity.GroupRosterChange{
			Revision: input.Revision, Remove: []string{member}, RemovalReview: input.RemovalReview,
		})
		Respond(w, result.Group, err)
	case member != "":
		var input struct {
			Revision int64 `json:"revision"`
		}
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		result, err := s.management.SetGroupMember(ctx, p, org, id, member, input.Revision, true)
		Respond(w, result, err)
	case id == "":
		var input struct {
			DisplayName string `json:"displayName"`
			Description string `json:"description"`
		}
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		result, err := s.management.CreateGroup(ctx, p, org, input.DisplayName, input.Description)
		Respond(w, result, err)
	case r.Method == http.MethodDelete:
		var input struct {
			Revision          int64  `json:"revision"`
			MemberCount       *int   `json:"memberCount"`
			ApplicationImpact string `json:"applicationImpact"`
		}
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		if input.MemberCount == nil {
			Respond(w, nil, identity.ErrInvalid)
			return
		}
		err := s.management.DeleteGroup(ctx, p, org, id, input.Revision, *input.MemberCount, input.ApplicationImpact)
		Respond(w, map[string]bool{"deleted": true}, err)
	default:
		var input struct {
			Revision    int64  `json:"revision"`
			DisplayName string `json:"displayName"`
			Description string `json:"description"`
		}
		if !management.DecodeRequest(w, r, &input) {
			return
		}
		result, err := s.management.UpdateGroup(ctx, p, org, id, input.Revision, input.DisplayName, input.Description)
		Respond(w, result, err)
	}
}
