package console

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/consolestate"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/management"
	"github.com/zhizhun-tech/memberid/internal/managementapi"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"golang.org/x/oauth2"
)

// New wires protected management operations and bounded session persistence.
func New(ctx context.Context, store *identity.Store, installation *config.Loaded, settings Settings, secret string, dingTalk identity.DingTalkAuthorizationChecker, feishu identity.FeishuProvider, grantScopes identity.GrantScopeEvaluator) (*Service, error) {
	if err := installation.Footer.Validate(); err != nil {
		return nil, err
	}
	u, err := url.Parse(settings.Origin)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return nil, errors.New("console origin must be an exact HTTPS origin")
	}
	if u.Scheme != "https" && !(installation.IssuerValidation.AllowLoopbackHTTP && u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback()) {
		return nil, errors.New("console HTTP requires explicit loopback development configuration")
	}
	registered, err := store.OIDCClient(ctx, settings.ClientID)
	client := registered.Client
	if err != nil || !registered.Enabled || !registered.System || client.SubjectKind != "member" ||
		client.OrganizationID != "" || client.SecretSHA256 != config.SecretHash(secret) ||
		!slices.Contains(client.RedirectURIs, settings.Origin+"/auth/callback") {
		return nil, errors.New("console requires its own protected all-organization Member client and exact callback")
	}
	httpClient := &http.Client{Timeout: 15 * time.Second}
	roots, err := settings.LoadIssuerCA()
	if err != nil {
		return nil, err
	}
	if roots != nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
		// Browsers resolve .localhost locally. Do the same for the configured
		// development issuer on hosts whose system resolver lacks this rule.
		issuer, err := url.Parse(installation.Issuer)
		if err != nil {
			return nil, err
		}
		if strings.HasSuffix(issuer.Hostname(), ".memberid.localhost") {
			dial := transport.DialContext
			transport.Proxy = nil
			transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				if host, port, err := net.SplitHostPort(address); err == nil && host == issuer.Hostname() {
					address = net.JoinHostPort("127.0.0.1", port)
				}
				return dial(ctx, network, address)
			}
		}
		httpClient.Transport = transport
	}
	party, err := rp.NewRelyingPartyOIDC(ctx, installation.Issuer, settings.ClientID, secret, settings.Origin+"/auth/callback", []string{"openid", "profile"}, rp.WithHTTPClient(httpClient), rp.WithAuthStyle(oauth2.AuthStyleInHeader), rp.WithVerifierOpts(rp.WithNonce(func(ctx context.Context) string { value, _ := ctx.Value(nonceKey{}).(string); return value }), rp.WithSupportedSigningAlgorithms("RS256")))
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(installation.Secrets.ProviderKey)
	if err != nil {
		return nil, err
	}
	dingTalkApps, err := identity.NewDingTalkApplications(store, key, dingTalk)
	if err != nil {
		return nil, err
	}
	feishuApps, err := identity.NewFeishuApplications(store, key, feishu)
	if err != nil {
		return nil, err
	}
	s := &Service{management: identity.NewManagementService(store, dingTalkApps, feishuApps, installation.AuthenticationEventRetention()), sessions: consolestate.New(store.Database()), origin: settings.Origin, clientID: settings.ClientID, party: party, routes: http.NewServeMux()}
	s.management = s.management.WithGrantScopeEvaluator(grantScopes)
	s.issuer = installation.Issuer
	s.footer = installation.Footer.Items
	s.registerRoutes(s.routes, installation)
	return s, nil
}

func (s *Service) registerRoutes(routes management.RouteMux, installation *config.Loaded) {
	routes.HandleFunc("GET /auth/login", s.login)
	routes.HandleFunc("GET /auth/callback", s.callback)
	routes.HandleFunc("POST /api/logout", s.logout)
	routes.HandleFunc("GET /api/identities", s.identities)
	routes.HandleFunc("POST /api/identity-switch", s.switchIdentity)
	routes.HandleFunc("POST /api/account-link", s.beginAccountLink)
	routes.HandleFunc("POST /api/cancel-confirmation", s.cancelConfirmation)
	routes.HandleFunc("GET /api/session", s.sessionView)
	routes.HandleFunc("POST /api/session/activity", s.sessionView)
	managementapi.Register(routes, s.management, installation, func(r *http.Request) identity.Principal {
		return r.Context().Value(sessionKey{}).(session).principal().WithImpactConfirmation(r.Header.Get(management.ImpactHeader))
	})
	static, _ := fs.Sub(assets, "static")
	registerPages(routes, static, s.footer)
}
