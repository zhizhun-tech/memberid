package management

import "net/http"

// ApplicationRoutes rejects undocumented selectors on application operations.
// Paged lists validate their documented selectors in their own handlers.
type ApplicationRoutes struct{ RouteMux }

func (m ApplicationRoutes) HandleFunc(pattern string, handle func(http.ResponseWriter, *http.Request)) {
	switch pattern {
	case "GET /api/v1/organizations/{organizationId}/saml-service-providers",
		"GET /api/v1/organizations/{organizationId}/api-consents/{clientId}",
		"GET /api/v1/organizations/{organizationId}/applications/{clientId}/configuration-check",
		"GET /api/v1/organizations/{organizationId}/api-access",
		"GET /api/v1/organizations/{organizationId}/api-access/{clientId}":
		m.RouteMux.HandleFunc(pattern, handle)
		return
	}
	m.RouteMux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		if noQuery(w, r) {
			handle(w, r)
		}
	})
}

func (h *Handler) registerApplicationsV1() {
	apps := &Handler{service: h.service, routes: ApplicationRoutes{h.routes}}
	apps.oidcRoutes("/api/v1")
	apps.samlRoutes("/api/v1")
}
