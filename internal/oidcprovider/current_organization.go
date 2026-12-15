package oidcprovider

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

const currentOrganizationPath = identity.CurrentOrganizationPath
const organizationReadScope = "organization.read"

type organizationAccessClaims struct {
	oidc.TokenClaims
	OrganizationID string                   `json:"org_id"`
	TokenUse       string                   `json:"tokenUse"`
	Scopes         oidc.SpaceDelimitedArray `json:"scope"`
}

func (service *Service) currentOrganization(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "This endpoint takes no query parameters", http.StatusBadRequest)
		return
	}
	invalidToken := func() {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		http.Error(w, "Invalid access token", http.StatusUnauthorized)
	}
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || len(r.Header.Values("Authorization")) != 1 {
		invalidToken()
		return
	}
	issuer := service.configuration.Issuer
	ctx := op.ContextWithIssuer(r.Context(), issuer)
	claims, err := op.VerifyAccessToken[*organizationAccessClaims](ctx, token, service.protocol.AccessTokenVerifier(ctx))
	audience := issuer + currentOrganizationPath
	if err != nil || claims.TokenUse != "access" || !validTokenID(claims.JWTID) || !slices.Contains(claims.Audience, audience) || claims.NotBefore.AsTime().After(service.now()) {
		invalidToken()
		return
	}
	g, err := service.storage.accessGrant(ctx, claims.JWTID, claims.Subject)
	if err != nil || g.ClientID != claims.ClientID || g.OrganizationID != claims.OrganizationID || !slices.Contains(g.Audience, audience) {
		invalidToken()
		return
	}
	if g.MemberID == "" || !slices.Contains(claims.Scopes, organizationReadScope) || !slices.Contains(g.Scopes, organizationReadScope) {
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope" scope="organization.read"`)
		http.Error(w, "Member organization.read grant required", http.StatusForbidden)
		return
	}
	org, err := service.store.Organization(ctx, identity.ParseKey[identity.Organization](g.OrganizationID))
	if err != nil {
		http.Error(w, "Organization unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		OrganizationID string `json:"organizationId"`
		DisplayName    string `json:"displayName"`
	}{org.ID, org.DisplayName})
}
