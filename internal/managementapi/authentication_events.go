package managementapi

import (
	"github.com/zhizhun-tech/memberid/internal/management"
	"net/http"
	"strconv"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func (s *operations) authenticationEvents(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	limit := 50
	if query.Get("limit") != "" {
		value, err := strconv.Atoi(query.Get("limit"))
		if err != nil {
			Problem(w, 400, "invalid_request")
			return
		}
		limit = value
	}
	principal := management.RequestPrincipal(r)
	page, err := s.management.AuthenticationEvents(r.Context(), principal, r.PathValue("organizationId"), identity.AuthenticationEventFilter{
		Type: query.Get("type"), Outcome: query.Get("outcome"), Method: query.Get("method"),
		MemberID: query.Get("memberId"), ClientID: query.Get("clientId"), GrantID: query.Get("grantId"),
		RequestID: query.Get("requestId"), InteractionID: query.Get("interactionId"),
		From: query.Get("from"), To: query.Get("to"), After: query.Get("after"), Limit: limit,
	})
	Respond(w, page, err)
}

func (s *operations) authenticationEvent(w http.ResponseWriter, r *http.Request) {
	principal := management.RequestPrincipal(r)
	event, err := s.management.AuthenticationEvent(r.Context(), principal, r.PathValue("organizationId"), r.PathValue("eventId"))
	Respond(w, event, err)
}
