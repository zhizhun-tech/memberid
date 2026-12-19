package management

import (
	"net/http"
	"strconv"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func (h *Handler) registerDirectoryGrants() {
	const collection = "/api/v1/organizations/{organizationId}/directory-grants"
	const item = collection + "/{clientId}"
	h.routes.HandleFunc("GET "+collection, WithQuery(h.listDirectoryGrants, "after", "limit", "clientId", "status", "permission"))
	h.routes.HandleFunc("GET "+item, WithQuery(func(w http.ResponseWriter, r *http.Request) {
		view, err := h.service.DirectoryGrant(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("clientId"))
		respond(w, http.StatusOK, view, err)
	}))
	h.routes.HandleFunc("PUT "+item, WithQuery(func(w http.ResponseWriter, r *http.Request) {
		var input identity.DirectoryGrantChange
		if !decode(w, r, &input) {
			return
		}
		view, err := h.service.ReplaceDirectoryGrant(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("clientId"), input)
		respond(w, http.StatusOK, view, err)
	}))
	h.routes.HandleFunc("POST "+item+"/migration-decisions", WithQuery(func(w http.ResponseWriter, r *http.Request) {
		var input identity.DirectoryMigrationDecision
		if !decode(w, r, &input) {
			return
		}
		view, err := h.service.ResolveDirectoryGrantMigration(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("clientId"), input)
		respond(w, http.StatusOK, view, err)
	}))
}

func (h *Handler) listDirectoryGrants(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 50
	if raw := q.Get("limit"); raw != "" {
		var err error
		if limit, err = strconv.Atoi(raw); err != nil {
			problem(w, http.StatusBadRequest, "invalid_request")
			return
		}
	}
	page, err := h.service.DirectoryGrants(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), q.Get("after"), limit,
		identity.DirectoryGrantFilter{ClientID: q.Get("clientId"), Status: q.Get("status"), Permission: q.Get("permission")})
	respond(w, http.StatusOK, page, err)
}
