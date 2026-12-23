package oidcprovider

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

var errAdminConsent = errors.New("administrator consent required")

// Filter only Member eligibility. The caller must validate the complete
// resource and approval bindings before projecting a smaller permission set.
func (g grant) continuousScopes(ctx context.Context, db databaseReader) (grantScopes, error) {
	if len(g.APIAccess) == 0 {
		return g.consentScopes(ctx, db, g.Scopes)
	}
	requested := g.Scopes
	if g.Delegated {
		if g.Delegation == nil {
			return nil, oidc.ErrInvalidGrant()
		}
		requested = grantScopes{g.Delegation.Source.ScopeToken(g.Delegation.SourceScope)}
	}
	names := make(map[string][]string)
	for _, token := range requested {
		if id, name, ok := strings.Cut(token, "/"); ok {
			if _, bound := g.APIAccess[id]; !bound {
				return nil, oidc.ErrInvalidGrant()
			}
			names[id] = append(names[id], name)
		}
	}
	for id, scopes := range names {
		eligible, err := identity.EligibleAPIScopes(ctx, db, g.OrganizationID, g.ClientID, id, g.MemberID, scopes, g.ScopeLossRevision)
		if err != nil {
			return nil, grantEligibilityError(err)
		}
		names[id] = eligible
	}
	remaining := slices.DeleteFunc(slices.Clone(requested), func(token string) bool {
		id, name, ok := strings.Cut(token, "/")
		return ok && !slices.Contains(names[id], name)
	})
	return g.consentScopes(ctx, db, remaining)
}

// A signed token is indivisible. A delegated token depends on the source
// permission, not on the Member having a direct grant for the target.
func (g grant) checkIssuedScopes(ctx context.Context, db databaseReader) error {
	effective, err := g.continuousScopes(ctx, db)
	if err != nil {
		return err
	}
	if g.Delegated && len(effective) != 1 || !g.Delegated && len(effective) != len(g.Scopes) {
		return oidc.ErrInvalidGrant()
	}
	return nil
}

// Issuance and inspection both project independently available recipients.
func (g grant) availableScopes(ctx context.Context, db databaseReader) (grantScopes, error) {
	scopes, err := g.continuousScopes(ctx, db)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(slices.Clone(scopes), func(s string) bool {
		id, ok := apiScope(s)
		return ok && g.APIAccess[id].suspended
	}), nil
}

// Rotate the original grant unchanged. Only the access token gets the
// projection. An independently authorized UserInfo audience can survive.
func (g grant) effectiveGrant(ctx context.Context, db databaseReader, issuer string) (grant, error) {
	if len(g.APIAccess) == 0 {
		_, err := g.consentScopes(ctx, db, g.Scopes)
		return g, err
	}
	scopes, err := g.availableScopes(ctx, db)
	if err != nil {
		return grant{}, err
	}
	if !slices.ContainsFunc(scopes, isAPIScope) && !slices.Contains(g.Audience, issuer+identity.UserInfoPath) {
		return grant{}, oidc.ErrInvalidGrant()
	}
	g.Scopes = scopes
	return g.currentRecipients(ctx, db)
}

func isAPIScope(scope string) bool { _, ok := apiScope(scope); return ok }

// Until consent the request can only narrow. Persist the exact recipients
// and permissions shown so that a later addition cannot expand that choice.
func (service *Service) limitAPIRequest(ctx context.Context, r *authorizationRequest, org, member string) (bool, error) {
	if len(r.APIAccess) == 0 {
		return false, nil
	}
	view := r.grant
	view.OrganizationID, view.MemberID = org, member
	if err := view.checkAPIs(ctx, service.store.Database(), false); err != nil {
		return false, err
	}
	// A browser can start an authorization before selecting a Member and
	// authenticate after a departure and rehire. The new session does not
	// make that older request current. Pre-upgrade requests have no order
	// and retain their existing session and grant checks.
	if r.RequestOrder != 0 {
		var current bool
		if err := service.store.Database().QueryRow(ctx, "SELECT sign_in_floor<=$2 FROM members WHERE id=$1",
			identity.ParseKey[identity.Member](member), r.RequestOrder).Scan(&current); err != nil {
			return false, err
		}
		if !current {
			return false, oidc.ErrAccessDenied()
		}
	}
	scopes, err := view.continuousScopes(ctx, service.store.Database())
	if err != nil {
		return false, err
	}
	if !slices.ContainsFunc(scopes, isAPIScope) {
		return false, oidc.ErrAccessDenied()
	}
	for _, scope := range scopes {
		id, name, _ := strings.Cut(scope, "/")
		if approved, required := view.APIAccess[id].adminConsent[name]; required && !approved {
			return false, errAdminConsent
		}
	}
	if len(scopes) == len(r.Scopes) {
		return false, nil
	}
	r.Scopes = scopes
	r.APIAccess = maps.Clone(r.APIAccess)
	for id, binding := range r.APIAccess {
		if !slices.ContainsFunc(scopes, func(s string) bool { return strings.HasPrefix(s, id+"/") }) {
			delete(r.APIAccess, id)
			r.Audience = slices.DeleteFunc(slices.Clone(r.Audience), func(uri string) bool { return uri == binding.URI })
		}
	}
	if d := r.Delegation; d != nil && !slices.Contains(scopes, d.Source.ScopeToken(d.SourceScope)) {
		r.Delegation = nil
	}
	return true, nil
}

func (service *Service) prepareAPIConsent(w http.ResponseWriter, r *http.Request, request *authorizationRequest, member identity.Member, policy *loginPolicy) bool {
	changed, err := service.limitAPIRequest(r.Context(), request, member.OrganizationID, member.ID)
	if errors.Is(err, errAdminConsent) {
		service.loginError(w, r, request, "consent_required")
		return false
	}
	if errors.Is(err, oidc.ErrAccessDenied()) {
		service.loginError(w, r, request, "access_denied")
		return false
	}
	if err == nil && changed {
		*policy, err = service.loginPolicy(r.Context(), request)
		if err == nil {
			err = service.saveLoginNavigation(r.Context(), request)
		}
	}
	if err != nil {
		http.Error(w, "API authorization unavailable. Start a new login.", http.StatusBadRequest)
		return false
	}
	return true
}
