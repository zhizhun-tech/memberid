package management

import (
	"net/http"
)

func (h *Handler) memberFieldRoutes(prefix string) {
	path := prefix + "/organizations/{organizationId}"
	h.routes.HandleFunc("GET "+path+"/member-fields", WithQuery(func(w http.ResponseWriter, r *http.Request) {

		value, err := h.service.MemberFields(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"))
		respond(w, http.StatusOK, map[string]any{"items": value}, err)
	}))
	h.routes.HandleFunc("POST "+path+"/member-fields", WithQuery(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Key   *string `json:"key"`
			Label *string `json:"label"`
		}
		if !DecodeRequest(w, r, &body) {
			return
		}
		if body.Key == nil || body.Label == nil {
			problem(w, http.StatusBadRequest, "invalid_request")
			return
		}
		value, err := h.service.CreateMemberField(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), *body.Key, *body.Label)
		respond(w, http.StatusOK, value, err)
	}))
	h.routes.HandleFunc("PUT "+path+"/member-fields", WithQuery(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ID       *string `json:"id"`
			Label    *string `json:"label"`
			Revision *int64  `json:"revision"`
		}
		if !DecodeRequest(w, r, &body) {
			return
		}
		if body.ID == nil || body.Label == nil || body.Revision == nil {
			problem(w, http.StatusBadRequest, "invalid_request")
			return
		}
		value, err := h.service.RenameMemberField(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), *body.ID, *body.Label, *body.Revision)
		respond(w, http.StatusOK, value, err)
	}))
	h.routes.HandleFunc("POST "+path+"/member-fields/delete", WithQuery(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ID     *string `json:"id"`
			Review *string `json:"review"`
		}
		if !DecodeRequest(w, r, &body) {
			return
		}
		if body.ID == nil || body.Review == nil {
			problem(w, http.StatusBadRequest, "invalid_request")
			return
		}
		err := h.service.DeleteMemberField(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), *body.ID, *body.Review)
		respond(w, http.StatusOK, map[string]string{"id": *body.ID}, err)
	}))
	h.routes.HandleFunc("GET "+path+"/members/{memberId}/custom-fields", WithQuery(func(w http.ResponseWriter, r *http.Request) {

		value, err := h.service.MemberFieldValues(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("memberId"))
		respond(w, http.StatusOK, map[string]any{"items": value}, err)
	}))
	h.routes.HandleFunc("PUT "+path+"/members/{memberId}/custom-fields", WithQuery(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			FieldID  *string `json:"fieldId"`
			Value    *string `json:"value"`
			Revision *int64  `json:"revision"`
		}
		if !DecodeRequest(w, r, &body) {
			return
		}
		if body.FieldID == nil || body.Value == nil || body.Revision == nil {
			problem(w, http.StatusBadRequest, "invalid_request")
			return
		}
		value, err := h.service.PutMemberFieldValue(r.Context(), RequestPrincipal(r), r.PathValue("organizationId"), r.PathValue("memberId"), *body.FieldID, *body.Value, *body.Revision)
		respond(w, http.StatusOK, value, err)
	}))
}
