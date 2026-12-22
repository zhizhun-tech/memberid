package management

import (
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func (h *Handler) memberWorkProfileRoutes(prefix string) {
	path := prefix + "/organizations/{organizationId}/members/{memberId}/work-profile"
	h.routes.HandleFunc("GET "+path, WithQuery(func(w http.ResponseWriter, r *http.Request) {
		value, err := h.service.MemberWorkProfile(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("memberId"))
		respond(w, http.StatusOK, value, err)
	}))
	h.routes.HandleFunc("PUT "+path, WithQuery(func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			EmployeeID       *string `json:"employeeId"`
			Department       *string `json:"department"`
			JobTitle         *string `json:"jobTitle"`
			EmployeeHireDate *string `json:"employeeHireDate"`
			Revision         *int64  `json:"revision"`
		}
		if !DecodeRequest(w, r, &input) {
			return
		}
		if input.EmployeeID == nil || input.Department == nil || input.JobTitle == nil || input.EmployeeHireDate == nil || input.Revision == nil {
			problem(w, http.StatusBadRequest, "invalid_request")
			return
		}
		value, err := h.service.PutMemberWorkProfile(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("memberId"), identity.MemberWorkProfile{
			EmployeeID: *input.EmployeeID, Department: *input.Department, JobTitle: *input.JobTitle, EmployeeHireDate: *input.EmployeeHireDate, Revision: *input.Revision,
		})
		respond(w, http.StatusOK, value, err)
	}))
}
