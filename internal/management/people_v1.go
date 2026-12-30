package management

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

// WithQuery rejects malformed, repeated and unknown selectors before invoking
// handlers shared with older listeners. With no names the route takes no query.
func WithQuery(next http.HandlerFunc, names ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if len(names) == 0 {
			if noQuery(w, r) {
				next(w, r)
			}
			return
		}
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			problem(w, http.StatusBadRequest, "invalid_request")
			return
		}
		for name, values := range q {
			if !slices.Contains(names, name) || len(values) != 1 || values[0] == "" {
				problem(w, http.StatusBadRequest, "invalid_request")
				return
			}
		}
		next(w, r)
	}
}

func (h *Handler) registerPeopleV1() {
	h.identityRoutes("/api/v1")
	const organization = "/api/v1/organizations/{organizationId}"
	h.routes.HandleFunc("GET "+organization, WithQuery(h.organizationView, "view"))
	h.routes.HandleFunc("GET /api/v1/members", WithQuery(h.memberList, "q", "after", "limit", "status", "administrator"))
	h.routes.HandleFunc("GET "+organization+"/members", WithQuery(h.memberList, "q", "after", "limit", "status", "administrator", "view"))
	h.routes.HandleFunc("GET "+organization+"/members/{memberId}", WithQuery(h.memberView, "view"))
}

func (h *Handler) organizationView(w http.ResponseWriter, r *http.Request) {
	view := r.URL.Query().Get("view")
	if view != "" && view != "detail" {
		problem(w, http.StatusBadRequest, "invalid_request")
		return
	}
	value, err := h.service.Organization(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"))
	if view == "detail" {
		respond(w, http.StatusOK, value, err)
		return
	}
	respond(w, http.StatusOK, value.Organization, err)
}

func (h *Handler) memberView(w http.ResponseWriter, r *http.Request) {
	ctx, p := r.Context(), RequestPrincipal(r)
	org, member := r.PathValue("organizationId"), r.PathValue("memberId")
	switch r.URL.Query().Get("view") {
	case "detail":
		value, err := h.service.Member(ctx, p, org, member)
		respond(w, http.StatusOK, value, err)
	case "":
		value, err := h.service.MemberRecord(ctx, p, org, member)
		respond(w, http.StatusOK, value, err)
	default:
		problem(w, http.StatusBadRequest, "invalid_request")
	}
}

func (h *Handler) memberList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 50
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 100 {
			problem(w, http.StatusBadRequest, "invalid_request")
			return
		}
		limit = n
	}
	ctx, p := r.Context(), RequestPrincipal(r)
	org, after := r.PathValue("organizationId"), q.Get("after")
	filter := identity.MemberDirectoryFilter{Query: q.Get("q"), Status: q.Get("status"), Administrator: q.Get("administrator")}
	switch {
	case org == "":
		page, err := h.service.MemberDirectory(ctx, p, after, limit, filter)
		respond(w, http.StatusOK, page, err)
	case q.Get("view") == "assignments":
		page, err := h.service.Members(ctx, p, org, after, limit, filter)
		respond(w, http.StatusOK, page, err)
	case q.Get("view") == "":
		page, err := h.service.MemberRecords(ctx, p, org, after, limit, filter)
		respond(w, http.StatusOK, page, err)
	default:
		problem(w, http.StatusBadRequest, "invalid_request")
	}
}

// identityRoutes keeps the two bearer listeners on the same mutation,
// receipt, binding and lifecycle semantics until the old prefix retires.
func (h *Handler) identityRoutes(prefix string) {
	register := func(pattern string, next http.HandlerFunc) {
		h.routes.HandleFunc(pattern, WithQuery(next))
	}
	register("POST "+prefix+"/organizations", h.createOrganization)
	register("POST "+prefix+"/organization-enrollments", h.enrollOrganization)
	register("GET "+prefix+"/organizations/{organizationId}/enrollment", func(w http.ResponseWriter, r *http.Request) {
		value, err := h.service.Enrollment(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"))
		respond(w, http.StatusOK, value, err)
	})
	h.routes.HandleFunc("GET "+prefix+"/organizations", h.organizations)
	register("PATCH "+prefix+"/organizations/{organizationId}", h.updateOrganization)
	register("POST "+prefix+"/organizations/{organizationId}/members", h.createMember)
	register("PATCH "+prefix+"/organizations/{organizationId}/members/{memberId}", h.updateMember)
	memberUpdateRoute := prefix + "/organizations/{organizationId}/members/{memberId}/updates/{updateId}"
	register("GET "+memberUpdateRoute, h.memberUpdate)
	register("PUT "+memberUpdateRoute, func(w http.ResponseWriter, r *http.Request) {
		h.putMemberUpdate(w, r, prefix)
	})
	register("GET "+prefix+"/organizations/{organizationId}/members/{memberId}/bindings", func(w http.ResponseWriter, r *http.Request) {
		value, err := h.service.Bindings(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("memberId"))
		respond(w, http.StatusOK, map[string]any{"items": value}, err)
	})
	register("POST "+prefix+"/organizations/{organizationId}/members/{memberId}/bindings", h.bind)
	register("DELETE "+prefix+"/organizations/{organizationId}/members/{memberId}/bindings/{factorId}", func(w http.ResponseWriter, r *http.Request) {
		err := h.service.RevokeBinding(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("memberId"), r.PathValue("factorId"))
		respond(w, http.StatusNoContent, nil, err)
	})
	register("GET "+prefix+"/factors/{factorId}", func(w http.ResponseWriter, r *http.Request) {
		value, err := h.service.Factor(r.Context(), RequestPrincipal(r), r.PathValue("factorId"))
		respond(w, http.StatusOK, value, err)
	})
	register("POST "+prefix+"/eligibility", h.eligibility)
	register("POST "+prefix+"/organizations/{organizationId}/member-eligibility", h.memberEligibility)
	h.memberEmailRoutes(prefix)
	h.routes.HandleFunc("GET "+prefix+"/organizations/{organizationId}/directory-sync", WithQuery(func(w http.ResponseWriter, r *http.Request) {
		value, err := h.service.DirectorySync(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.URL.Query().Get("after"))
		respond(w, http.StatusOK, value, err)
	}, "after"))
	register("POST "+prefix+"/organizations/{organizationId}/members/{memberId}/directory-sync", func(w http.ResponseWriter, r *http.Request) {
		var input identity.SyncRequest
		if !DecodeRequest(w, r, &input) {
			return
		}
		value, err := h.service.RecoverDirectorySync(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("memberId"), input)
		respond(w, http.StatusOK, value, err)
	})
	h.memberWorkProfileRoutes(prefix)
	h.memberFieldRoutes(prefix)
	lifecycle := prefix + "/organizations/{organizationId}/members/{memberId}/lifecycle"
	register("GET "+lifecycle, func(w http.ResponseWriter, r *http.Request) {
		value, err := h.service.MemberLifecycle(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("memberId"))
		respond(w, http.StatusOK, value, err)
	})
	changeLifecycle := func(w http.ResponseWriter, r *http.Request) {
		var input identity.LifecycleChange
		if !DecodeRequest(w, r, &input) {
			return
		}
		value, err := h.service.ChangeLifecycle(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("memberId"), input, r.Method == http.MethodPut)
		respond(w, http.StatusOK, value, err)
	}
	register("POST "+lifecycle+"/preview", changeLifecycle)
	register("PUT "+lifecycle, changeLifecycle)
}
