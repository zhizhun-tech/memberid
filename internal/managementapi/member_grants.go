package managementapi

import (
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/management"
)

func (s *operations) memberGrants(w http.ResponseWriter, r *http.Request) {
	after, limit, ok := management.DecodePageRequest(w, r)
	if !ok {
		return
	}
	principal := management.RequestPrincipal(r)
	page, err := s.management.MemberGrants(r.Context(), principal, r.PathValue("organizationId"), r.PathValue("memberId"), after, limit)
	Respond(w, page, err)
}
