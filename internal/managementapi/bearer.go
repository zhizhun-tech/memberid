package managementapi

import (
	"context"
	"net/http"
	"strings"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/management"
)

// BearerHandler keeps legacy clients available during the migration. Both
// dispatch paths authenticate before resolving the requested operation.
func BearerHandler(service *identity.ManagementService, installation *config.Loaded, verify func(context.Context, string) (identity.Principal, error)) http.Handler {
	routes := http.NewServeMux()
	RegisterBearerRoutes(routes, http.NewServeMux(), service, installation)
	legacy := management.Authenticate(routes, verify)
	v1Routes := http.NewServeMux()
	RegisterV1(v1Routes, service, installation)
	v1 := management.NewV1(v1Routes, verify)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1" || strings.HasPrefix(r.URL.Path, "/api/v1/") {
			v1.ServeHTTP(w, r)
			return
		}
		legacy.ServeHTTP(w, r)
	})
}

// RegisterV1 registers the live operations and supplies the same set to contract tests.
func RegisterV1(routes management.RouteMux, service *identity.ManagementService, installation *config.Loaded) {
	management.RegisterV1(routes, service, installation.Issuer)
	RegisterApplicationsV1(routes, service, installation)
	RegisterPeopleV1(routes, service)
	s := &operations{routes: routes, management: service, principal: management.RequestPrincipal}
	s.registerProviderRoutes("/api/v1", installation)
	s.registerDirectoryProvisioning("/api/v1")
}

// RegisterBearerRoutes mounts the versioned router behind the shared operations.
func RegisterBearerRoutes(routes, versioned management.RouteMux, service *identity.ManagementService, installation *config.Loaded) {
	Register(routes, service, installation, management.RequestPrincipal)
	routes.Handle("/", management.NewWithMux(service, versioned))
}
