package management

import (
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func (h *Handler) memberUpdate(w http.ResponseWriter, r *http.Request) {
	value, err := h.service.MemberUpdate(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("memberId"), r.PathValue("updateId"))
	respond(w, http.StatusOK, value, err)
}

func (h *Handler) putMemberUpdate(w http.ResponseWriter, r *http.Request, prefix string) {
	var change identity.MemberChange
	if !decode(w, r, &change) {
		return
	}
	receipt, created, err := h.service.UpdateMemberOnce(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("memberId"), r.PathValue("updateId"), change)
	status := http.StatusOK
	if err == nil && created {
		status = http.StatusCreated
		w.Header().Set("Location", prefix+"/organizations/"+receipt.OrganizationID+"/members/"+receipt.MemberID+"/updates/"+receipt.ID)
	}
	respond(w, status, receipt, err)
}
