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
	canonical := http.NewServeMux()
	RegisterV1(canonical, service, installation)
	v1 := management.NewV1(canonical, verify)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1" || strings.HasPrefix(r.URL.Path, "/api/v1/") {
			v1.ServeHTTP(w, r)
			return
		}
		legacy.ServeHTTP(w, r)
	})
}

// RegisterV1 mounts only the business operations documented under /api/v1.
// The listener and the contract check use exactly the same registrations.
func RegisterV1(routes management.RouteMux, service *identity.ManagementService, installation *config.Loaded) {
	management.RegisterV1(routes, service, installation.Issuer)
	RegisterPeopleV1(routes, service)
}

// RegisterBearerRoutes mounts the versioned router behind the shared operations.
func RegisterBearerRoutes(routes, versioned management.RouteMux, service *identity.ManagementService, installation *config.Loaded) {
	Register(routes, service, installation, management.RequestPrincipal)
	routes.Handle("/", management.NewWithMux(service, versioned))
}
