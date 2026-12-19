package portalbff

import (
	"github.com/zhizhun-tech/memberid/internal/contracts/generated/bff"
	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
)

func (s *Service) registerApplications(routes routeMux) {
	s.registerOIDCApplications(routes)
	s.registerOIDCUses(routes)
	s.registerFederation(routes)
	s.registerAPIPolicy(routes)
	s.registerApplicationAuthority(routes)
	s.registerDirectoryGrants(routes)
}

// The picker needs a stable identifier and a name, not administrator health
// or the owner's account configuration.
func registrationList(list *api.OIDCApplicationList) (any, error) {
	if list == nil {
		return nil, errUnavailable
	}
	names := make([]bff.ApplicationOrganization, 0, len(list.Organizations))
	for _, org := range list.Organizations {
		names = append(names, bff.ApplicationOrganization{ID: org.ID, DisplayName: org.DisplayName})
	}
	return map[string]any{"items": list.Items, "organizations": names, "issuer": list.Issuer, "allowLoopbackHttpRegistration": list.AllowLoopbackHTTPRegistration, "allowLoopbackHttpForOtherUrls": list.AllowLoopbackHTTPForOtherUrls}, nil
}
