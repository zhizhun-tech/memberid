package oidcprovider

import (
	"context"
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func (p loginPolicy) authentication(ctx context.Context, db databaseReader, request *authorizationRequest, org string) (*identity.AuthenticationPolicy, error) {
	if request.SAML == nil && p.activation == nil {
		return nil, nil
	}
	policy, err := identity.ApplicationAuthentication(ctx, db, request.SAML != nil, org, request.ClientID)
	return &policy, err
}

func (s *Service) allowLoginMethod(w http.ResponseWriter, r *http.Request, request *authorizationRequest, p loginPolicy, method, provider string) bool {
	allowed, err := s.loginMethodAllowed(r, request, p, method, provider)
	if err != nil {
		http.Error(w, "Login temporarily unavailable", http.StatusServiceUnavailable)
		return false
	}
	if !allowed {
		http.Error(w, "This sign-in method is unavailable for this application.", http.StatusForbidden)
		return false
	}
	return true
}

func (s *Service) loginMethodAllowed(r *http.Request, request *authorizationRequest, p loginPolicy, method, provider string) (bool, error) {
	policy, err := p.authentication(r.Context(), s.store.Database(), request, loginOrganizationID(request, p))
	return policy == nil || policy.Allows(method, provider), err
}

func checkAuthentication(ctx context.Context, db databaseReader, request *authorizationRequest, factor identity.Factor) error {
	policy, err := identity.ApplicationAuthentication(ctx, db, request.SAML != nil, request.ProviderOrganizationID, request.ClientID)
	if err != nil {
		return err
	}
	if !policy.Allows(factor.Type, factor.ProviderID) {
		return identity.ErrIneligible
	}
	return nil
}
