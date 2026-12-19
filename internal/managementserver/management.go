// Package managementserver wires the management API to the authoritative core store.
package managementserver

import (
	"context"
	"encoding/base64"
	"net/http"
	"os"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/contracts"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/feishu"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/managementapi"
	"github.com/zhizhun-tech/memberid/internal/oidcprovider"
	"github.com/zhizhun-tech/memberid/internal/server"
)

func Open(ctx context.Context, directory string) (http.Handler, func(), error) {
	loaded, hosts, err := config.LoadManagement(directory)
	if err != nil {
		return nil, nil, err
	}
	handler, closeStore, err := open(ctx, loaded, false)
	if err != nil {
		return nil, nil, err
	}
	return server.RestrictHosts(handler, hosts...), closeStore, nil
}

// OpenLegacy keeps the existing serve-management installation contract until cutover.
func OpenLegacy(ctx context.Context, directory string) (http.Handler, func(), error) {
	loaded, err := config.Load(directory)
	if err != nil {
		return nil, nil, err
	}
	return open(ctx, loaded, true)
}

func open(ctx context.Context, loaded *config.Loaded, legacy bool) (http.Handler, func(), error) {
	store, err := identity.Open(ctx, os.Getenv("MEMBERID_DATABASE_URL"))
	if err != nil {
		return nil, nil, err
	}
	if !legacy {
		if err := store.CheckRuntimeRole(ctx, identity.ManagementRuntime); err != nil {
			store.Close()
			return nil, nil, err
		}
	}
	handler, err := handler(loaded, store)
	if err != nil {
		store.Close()
		return nil, nil, err
	}
	return handler, store.Close, nil
}

func handler(loaded *config.Loaded, store *identity.Store) (http.Handler, error) {
	key, err := base64.StdEncoding.DecodeString(loaded.Secrets.ProviderKey)
	if err != nil {
		return nil, err
	}
	applications, err := identity.NewDingTalkApplications(store, key, dingtalk.New())
	if err != nil {
		return nil, err
	}
	feishuApps, err := identity.NewFeishuApplications(store, key, feishu.New())
	if err != nil {
		return nil, err
	}
	operations := identity.NewManagementService(store, applications, feishuApps, loaded.AuthenticationEventRetention())
	operations = operations.WithGrantScopeEvaluator(oidcprovider.GrantScopeEvaluator(loaded))
	api := managementapi.BearerHandler(operations, loaded, oidcprovider.ManagementTokenVerifier(loaded, store))
	return withDocumentation(api, loaded.ManagementDocsHost)
}

func withDocumentation(api http.Handler, host string) (http.Handler, error) {
	if host == "" {
		return api, nil
	}
	mux := http.NewServeMux()
	err := contracts.Management.RegisterDocs(mux, func(next http.Handler) http.Handler {
		return server.RestrictHosts(next, host)
	})
	if err != nil {
		return nil, err
	}
	mux.Handle("/", api)
	return mux, nil
}
