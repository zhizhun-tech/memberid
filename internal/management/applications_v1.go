package management

import "net/http"

// ApplicationRoutes rejects undocumented selectors on application operations.
// Only the service provider directory accepts a cursor and page size.
type ApplicationRoutes struct{ RouteMux }

func (m ApplicationRoutes) HandleFunc(pattern string, handle func(http.ResponseWriter, *http.Request)) {
	if pattern == "GET /api/v1/organizations/{organizationId}/saml-service-providers" {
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
