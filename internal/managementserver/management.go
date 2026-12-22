// Package managementserver wires the management API to the authoritative core store.
package managementserver

import (
	"context"
	"encoding/base64"
	"log/slog"
	"net/http"
	"os"
	"time"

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
	handler, closeStore, err := open(ctx, loaded)
	if err != nil {
		return nil, nil, err
	}
	return server.RestrictHosts(handler, hosts...), closeStore, nil
}

func open(ctx context.Context, loaded *config.Loaded) (http.Handler, func(), error) {
	store, err := identity.Open(ctx, os.Getenv("MEMBERID_DATABASE_URL"))
	if err != nil {
		return nil, nil, err
	}
	if err := store.CheckRuntimeRole(ctx, identity.ManagementRuntime); err != nil {
		store.Close()
		return nil, nil, err
	}
	handler, err := handler(loaded, store)
	if err != nil {
		store.Close()
		return nil, nil, err
	}
	cleanup, cancel := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			timeout, finish := context.WithTimeout(cleanup, 30*time.Second)
			err := store.ExpireDeletedAPIResources(timeout)
			finish()
			if err != nil && cleanup.Err() == nil {
				slog.Error("Could not purge expired API resources", "error", err)
			}
			select {
			case <-cleanup.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return handler, func() { cancel(); <-stopped; store.Close() }, nil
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
