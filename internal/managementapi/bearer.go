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
	Register(routes, service, installation, management.RequestPrincipal)
	routes.Handle("/", management.New(service))
	return management.Authenticate(routes, verify)
}
