// Package portalbff serves the same-origin Admin Portal as a confidential
// client of the issuer and the documented management API.
package portalbff

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"golang.org/x/oauth2"

	"github.com/zhizhun-tech/memberid/internal/contracts"
	"github.com/zhizhun-tech/memberid/internal/managementsdk"
	"github.com/zhizhun-tech/memberid/internal/portalstore"
	"github.com/zhizhun-tech/memberid/internal/server"
)

type settings struct {
	LoginTimeoutMinutes int    `json:"loginTimeoutMinutes"`
	Origin              string `json:"origin"`
	Issuer              string `json:"issuer"`
	ClientID            string `json:"clientId"`
	Management          string `json:"managementOrigin"`
	Documentation       bool   `json:"documentation"`
	BackchannelLogout   bool   `json:"backchannelLogout"`
}

type Service struct {
	settings
	party rp.RelyingParty
	sdk   *managementsdk.Client
	store *portalstore.Store
}

func readSettings(directory string) (settings, string, *x509.CertPool, error) {
	cfg := settings{BackchannelLogout: true}
	raw, err := os.ReadFile(filepath.Join(directory, "portal.json"))
	if err != nil {
		return cfg, "", nil, errors.New("missing portal.json")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&cfg) != nil || d.Decode(new(any)) != io.EOF {
		return cfg, "", nil, errors.New("invalid portal.json")
	}
	if cfg.LoginTimeoutMinutes == 0 {
		cfg.LoginTimeoutMinutes = 30
	}
	if cfg.LoginTimeoutMinutes < 1 || cfg.LoginTimeoutMinutes > int(portalstore.MaxLoginLifetime/time.Minute) {
		return cfg, "", nil, errors.New("portal.json loginTimeoutMinutes must be between 1 and 60 or zero for the default")
	}
	path := filepath.Join(directory, "client-secret")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return cfg, "", nil, errors.New("provide an owner-only client-secret file")
	}
	secret, err := os.ReadFile(path)
	if err != nil {
		return cfg, "", nil, errors.New("cannot read BFF client secret")
	}
	var roots *x509.CertPool
	pem, err := os.ReadFile(filepath.Join(directory, "ca.pem"))
	if err == nil {
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return cfg, "", nil, errors.New("invalid BFF CA bundle")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return cfg, "", nil, errors.New("cannot read BFF CA bundle")
	}
	return cfg, strings.TrimSpace(string(secret)), roots, nil
}

func Open(ctx context.Context, directory string) (http.Handler, func(), error) {
	cfg, secret, roots, err := readSettings(directory)
	if err != nil {
		return nil, nil, err
	}
	store, err := portalstore.Open(ctx, os.Getenv("MEMBERID_BFF_DATABASE_URL"), directory)
	if err != nil {
		return nil, nil, errors.New("check BFF database, version, privileges and storage key")
	}
	service, err := newService(ctx, cfg, secret, roots, store)
	if err != nil {
		store.Close()
		return nil, nil, err
	}
	handler, err := service.handler()
	if err != nil {
		store.Close()
		return nil, nil, err
	}
	jobs, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); service.maintain(jobs) }()
	return handler, func() { cancel(); <-done; store.Close() }, nil
}

type accessKey struct{}
type nonceKey struct{}

// The same TLS policy applies to discovery, the key set, token exchange
// and revocation. Discovery cannot redirect credentials to a second host.
type issuerTransport struct {
	host             string
	transport        *http.Transport
	lastLogoutLookup atomic.Int64
}

func (t *issuerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || req.URL.Host != t.host || req.URL.User != nil {
		return nil, errors.New("unexpected issuer endpoint")
	}
	if req.Context().Value(logoutKeyLookup{}) != nil {
		// The RP coalesces concurrent key requests. Also bound sequential
		// misses from unsolicited logout messages without delaying sign-in.
		now := time.Now().Unix()
		if t.lastLogoutLookup.Swap(now) == now {
			return nil, errUnavailable
		}
		resp, err := t.transport.RoundTrip(req)
		if err != nil {
			return nil, errUnavailable
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, errUnavailable
		}
		return resp, nil
	}
	return t.transport.RoundTrip(req)
}

func (cfg settings) validateOrigins() error {
	for _, origin := range []string{cfg.Origin, cfg.Management, cfg.Issuer} {
		u, err := url.Parse(origin)
		if err != nil || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") || origin != "https://"+u.Host {
			return errors.New("configure exact HTTPS origins for portal, issuer and management")
		}
	}
	if strings.EqualFold(cfg.Origin, cfg.Management) || strings.EqualFold(cfg.Origin, cfg.Issuer) || strings.EqualFold(cfg.Issuer, cfg.Management) {
		return errors.New("use separate portal, issuer and management origins")
	}
	return nil
}

func newService(ctx context.Context, cfg settings, secret string, roots *x509.CertPool, store *portalstore.Store) (*Service, error) {
	if err := cfg.validateOrigins(); err != nil {
		return nil, err
	}
	if cfg.ClientID == "" || secret == "" {
		return nil, errors.New("a registered confidential client is required")
	}
	sdk, err := managementsdk.New(managementsdk.Config{Origin: cfg.Management, RootCAs: roots, AccessToken: func(ctx context.Context) (string, error) {
		token, _ := ctx.Value(accessKey{}).(string)
		return token, nil
	}})
	if err != nil {
		return nil, err
	}
	provider, _ := url.Parse(cfg.Issuer)
	upstream := &http.Client{Timeout: 12 * time.Second, Transport: &issuerTransport{host: provider.Host, transport: &http.Transport{
		DialContext:     managementsdk.DialContext,
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, IdleConnTimeout: 90 * time.Second,
	}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	party, err := rp.NewRelyingPartyOIDC(ctx, cfg.Issuer, cfg.ClientID, secret, cfg.Origin+callbackPath,
		[]string{"openid", "memberid.management"}, rp.WithHTTPClient(upstream), rp.WithAuthStyle(oauth2.AuthStyleInHeader),
		rp.WithVerifierOpts(rp.WithSupportedSigningAlgorithms("RS256"), rp.WithNonce(func(ctx context.Context) string {
			value, _ := ctx.Value(nonceKey{}).(string)
			return value
		})))
	if err != nil {
		return nil, errors.New("BFF issuer discovery failed")
	}
	for _, endpoint := range []string{party.OAuthConfig().Endpoint.AuthURL, party.OAuthConfig().Endpoint.TokenURL, party.GetRevokeEndpoint()} {
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != "https" || u.Host != provider.Host || u.User != nil || u.Fragment != "" {
			return nil, errors.New("invalid issuer metadata")
		}
	}
	return &Service{settings: cfg, party: party, sdk: sdk, store: store}, nil
}

type routeMux interface {
	HandleFunc(string, func(http.ResponseWriter, *http.Request))
}

func (s *Service) Register(routes routeMux) {
	routes.HandleFunc("GET /auth/login", s.login)
	routes.HandleFunc("GET "+callbackPath, s.callback)
	routes.HandleFunc("POST /auth/backchannel-logout", s.backchannel)
	routes.HandleFunc("GET /bff/v1/session", s.session)
	routes.HandleFunc("POST /bff/v1/session/activity", s.session)
	routes.HandleFunc("POST /bff/v1/logout", s.logout)
	routes.HandleFunc("GET /bff/v1/accounts", s.accounts)
	routes.HandleFunc("POST /bff/v1/accounts/switch", s.activate)
	routes.HandleFunc("GET /bff/v1/identities", s.identities)
	routes.HandleFunc("POST /bff/v1/identity-switch", s.switchIdentity)
	routes.HandleFunc("POST /bff/v1/account-link", s.accountLink)
	routes.HandleFunc("POST /bff/v1/complete", s.complete)
	routes.HandleFunc("POST /bff/v1/cancel-confirmation", s.cancelConfirmation)
	const assignment = "/bff/v1/organizations/{organizationId}/members/{memberId}/administrator"
	routes.HandleFunc("GET "+assignment, s.administrator)
	routes.HandleFunc("PUT "+assignment, s.administrator)
	s.registerPeople(routes)
	s.registerApplications(routes)
}

func (s *Service) handler() (http.Handler, error) {
	routes := http.NewServeMux()
	s.Register(routes)
	if s.Documentation {
		if err := contracts.BFF.RegisterDocs(routes, s.protectDocs); err != nil {
			return nil, err
		}
	}
	origin, _ := url.Parse(s.Origin)
	allowed := server.RestrictHosts(routes, origin.Host)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Request-ID", uuid.NewString())
		if len(r.Header.Values("Authorization")) != 0 || r.URL.IsAbs() || r.URL.RawPath != "" {
			problem(w, 400, "invalid_request")
			return
		}
		if r.Method == http.MethodHead {
			problem(w, 405, "method_not_allowed")
			return
		}
		allowed.ServeHTTP(w, r)
	}), nil
}
