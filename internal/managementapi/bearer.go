package managementapi

import (
	"context"
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/management"
)

// BearerHandler exposes both management representations with one verifier.
func BearerHandler(service *identity.ManagementService, installation *config.Loaded, verify func(context.Context, string) (identity.Principal, error)) http.Handler {
	routes := http.NewServeMux()
	RegisterBearerRoutes(routes, http.NewServeMux(), service, installation)
	return management.Authenticate(routes, verify)
}

// RegisterBearerRoutes mounts the versioned router behind the shared operations.
func RegisterBearerRoutes(routes, versioned management.RouteMux, service *identity.ManagementService, installation *config.Loaded) {
	Register(routes, service, installation, management.RequestPrincipal)
	routes.Handle("/", management.NewWithMux(service, versioned))
}
