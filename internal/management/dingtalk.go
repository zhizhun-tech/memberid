package management

import (
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func (h *Handler) dingTalkRoutes(prefix string) {
	path := prefix + "/organizations/{organizationId}/dingtalk-application"
	h.routes.HandleFunc("GET "+path, WithQuery(func(w http.ResponseWriter, r *http.Request) {
		app, err := h.service.DingTalkApplication(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"))
		respond(w, http.StatusOK, app, err)
	}))
	h.routes.HandleFunc("PUT "+path, WithQuery(func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			CorpID           string `json:"corpId"`
			ClientID         string `json:"clientId"`
			ClientSecret     string `json:"clientSecret"`
			ExpectedRevision *int64 `json:"expectedRevision"`
		}
		if !decode(w, r, &input) {
			return
		}
		if input.ExpectedRevision == nil {
			problem(w, http.StatusBadRequest, "invalid_request")
			return
		}
		app, err := h.service.ConfigureDingTalkApplication(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), identity.DingTalkApplicationInput{CorpID: input.CorpID, ClientID: input.ClientID, ClientSecret: input.ClientSecret, ExpectedRevision: *input.ExpectedRevision})
		respond(w, http.StatusOK, app, err)
	}))
}
