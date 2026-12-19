package managementapi

import (
	"context"
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/management"
)

// BearerHandler authenticates all management requests, including the health probe.
func BearerHandler(service *identity.ManagementService, installation *config.Loaded, verify func(context.Context, string) (identity.Principal, error)) http.Handler {
	routes := http.NewServeMux()
	RegisterV1(routes, service, installation)
	routes.HandleFunc("GET /healthz", management.WithQuery(func(w http.ResponseWriter, r *http.Request) {
		management.RespondV1(w, map[string]string{"status": "ok"}, nil)
	}))
	return management.NewV1(routes, verify)
}

// RegisterV1 registers the live operations and supplies the same set to contract tests.
func RegisterV1(routes management.RouteMux, service *identity.ManagementService, installation *config.Loaded) {
	management.RegisterV1(routes, service, installation.Issuer)
	RegisterApplicationsV1(routes, service, installation)
	RegisterPeopleV1(routes, service)
	s := &operations{routes: routes, management: service}
	s.registerProviderRoutes("/api/v1", installation)
	s.registerDirectoryProvisioning("/api/v1")
}
