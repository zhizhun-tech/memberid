//go:build integration

package oidcprovider

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/managementapi"
)

func TestVersionedRoutesRejectOrdinaryTokensAndRetiredBearer(t *testing.T) {
	f := newFixture(t)
	tokens := f.tokens()
	managementSecret := config.RandomSecret()
	ops := identity.NewManagementService(f.store, nil, nil, 0)
	server := httptest.NewServer(managementapi.BearerHandler(ops, f.service.configuration, ManagementTokenVerifier(f.service.configuration, f.store)))
	defer server.Close()
	for _, credential := range []string{tokens["access_token"].(string), tokens["id_token"].(string), f.secret, managementSecret} {
		response := f.call(f.browser, http.MethodGet, server.URL+"/api/v1/organizations", nil, map[string]string{"Authorization": "Bearer " + credential})
		f.status(response, http.StatusUnauthorized)
	}
	f.status(f.call(f.browser, http.MethodGet, "/api/v1/organizations", nil, map[string]string{"Authorization": "Bearer " + managementSecret}), http.StatusNotFound)
	f.status(f.userinfo(managementSecret), http.StatusUnauthorized)
}
