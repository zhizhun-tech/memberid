package managementapi

import (
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/management"
)

// RegisterApplicationsV1 shares the registration and consumer handlers with
// the transitional listener. Audience, admission, sign-in policies and SAML
// registration use the narrower versioned representations in management.
func RegisterApplicationsV1(routes management.RouteMux, service *identity.ManagementService, installation *config.Loaded) {
	s := &operations{routes: management.ApplicationRoutes{RouteMux: routes}, management: service, principal: management.RequestPrincipal}
	s.oidcRegistrations("/api/v1", installation)
	s.samlUses("/api/v1")
	s.registerSAMLIdentityProviderRoute("/api/v1", installation.Issuer)
	s.registerAPIResourceRoutes("/api/v1", installation.Issuer)
	s.applicationIdentities("/api/v1")
}
