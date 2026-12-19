package management

import "net/http"

type directorySearch struct {
	Query string `json:"query"`
	After string `json:"after"`
	Limit int    `json:"limit"`
}

func (h *Handler) searchEnrolledOrganizations(w http.ResponseWriter, r *http.Request) {
	in := directorySearch{Limit: 50}
	if !decode(w, r, &in) {
		return
	}
	page, err := h.service.SearchEnrolledOrganizations(r.Context(), RequestPrincipal(r), in.Query, in.After, in.Limit)
	respond(w, http.StatusOK, page, err)
}

func (h *Handler) enrolledOrganization(w http.ResponseWriter, r *http.Request) {
	item, err := h.service.EnrolledOrganization(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"))
	respond(w, http.StatusOK, item, err)
}

func (h *Handler) searchDirectoryMembers(w http.ResponseWriter, r *http.Request) {
	in := directorySearch{Limit: 50}
	if !decode(w, r, &in) {
		return
	}
	page, err := h.service.SearchDirectoryMembers(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), in.Query, in.After, in.Limit)
	respond(w, http.StatusOK, page, err)
}

func (h *Handler) directoryMember(w http.ResponseWriter, r *http.Request) {
	item, err := h.service.DirectoryMember(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("memberId"))
	respond(w, http.StatusOK, item, err)
}
