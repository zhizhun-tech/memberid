package management

import "net/http"

func (h *Handler) searchDirectoryMembers(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Query string `json:"query"`
		After string `json:"after"`
		Limit int    `json:"limit"`
	}
	in.Limit = 50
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
