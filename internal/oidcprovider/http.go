package oidcprovider

import (
	"context"
	"encoding/base64"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/rs/cors"
	"github.com/zhizhun-tech/memberid/internal/authevent"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/samlprovider"
	httphelper "github.com/zitadel/oidc/v3/pkg/http"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

type Service struct {
	saml          *samlprovider.Provider
	events        *authevent.Recorder
	configuration *config.Loaded
	loginMinutes  config.LoginTimeoutMinutes
	store         *identity.Store
	phone         *identity.PhoneVerifier
	dingtalk      *identity.DingTalkVerifier
	feishu        *identity.FeishuApplications
	directory     *identity.DingTalkDirectory
	protocol      *op.Provider
	storage       *storage
	now           func() time.Time
	passwordWork  chan struct{}
	directStarts  directLoginQuota
	scim          *http.ServeMux
	scimLimits    scimLimits

	browserSSOLifetime time.Duration
}

type browserKey struct{}

func New(configuration *config.Loaded, store *identity.Store, phone *identity.PhoneVerifier, dingtalk *identity.DingTalkVerifier, directory *identity.DingTalkDirectory, feishu *identity.FeishuApplications) (*Service, error) {
	if configuration == nil || store == nil || dingtalk != nil && directory == nil || configuration.SigningKey == nil || len(configuration.PublicKeys) == 0 {
		return nil, errors.New("OIDC requires a configured store and signing keys")
	}
	if err := configuration.Installation.Validate(); err != nil {
		return nil, err
	}
	if err := configuration.Secrets.Validate(); err != nil {
		return nil, err
	}
	service := &Service{
		loginMinutes:  configuration.LoginTimeoutMinutes.WithDefaults(),
		configuration: configuration, store: store, phone: phone, dingtalk: dingtalk, feishu: feishu, directory: directory,
		now: time.Now, passwordWork: make(chan struct{}, 4),
		browserSSOLifetime: 90 * 24 * time.Hour,
	}
	service.storage = &storage{service: service}
	if configuration.SAML != nil && configuration.SAML.Enabled {
		var err error
		service.saml, err = samlprovider.New(configuration.Issuer, configuration.SAMLSigning)
		if err != nil {
			return nil, err
		}
	}
	var key [32]byte
	decoded, _ := base64.StdEncoding.DecodeString(configuration.Secrets.ProtocolKey)
	copy(key[:], decoded)
	options := []op.Option{
		op.WithHttpInterceptors(service.apiTokenProfile),
		op.WithIDTokenHintKeySet(idTokenHintKeys{&op.OpenIDKeySet{Storage: service.storage}}),
		// MemberID has no legacy opaque ciphertext requiring unauthenticated fallback.
		op.WithCrypto(op.NewAES256GCMCrypto(key, "")),
		op.WithCORSOptions(&cors.Options{AllowedOrigins: []string{configuration.Issuer}, AllowedMethods: []string{"GET", "POST"}, AllowedHeaders: []string{"Authorization", "Content-Type"}}),
		op.WithCustomAuthEndpoint(op.NewEndpoint("/oauth/authorize")), op.WithCustomUserinfoEndpoint(op.NewEndpoint("/oauth/userinfo")),
		op.WithCustomRevocationEndpoint(op.NewEndpoint("/oauth/revoke")), op.WithCustomEndSessionEndpoint(op.NewEndpoint("/oauth/logout")),
		op.WithCustomKeysEndpoint(op.NewEndpoint("/.well-known/jwks.json")),
	}
	if configuration.IssuerValidation.AllowLoopbackHTTP {
		options = append(options, op.WithAllowInsecure())
	}
	provider, err := op.NewProvider(&op.Config{CryptoKey: key, CodeMethodS256: true, BackChannelLogoutSupported: true, BackChannelLogoutSessionSupported: true, GrantTypeRefreshToken: true, SupportedScopes: []string{"openid", "profile", "email", "phone", "groups", "offline_access"}, SupportedClaims: []string{"iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "amr", "at_hash", "c_hash", "client_id", "azp", "sid", "name", "preferred_username", "phone_number", "phone_number_verified", "email", "email_verified", "org_id", "groups"}, DefaultLogoutRedirectURI: configuration.Issuer + "/signed-out"}, service.storage, op.StaticIssuer(configuration.Issuer), options...)
	if err != nil {
		return nil, err
	}
	service.protocol = provider
	if err := service.initSCIM(); err != nil {
		return nil, err
	}
	return service, nil
}

func (service *Service) cookieName(kind string) string {
	if strings.HasPrefix(service.configuration.Issuer, "https://") {
		return "__Host-memberid_" + kind
	}
	return "memberid_" + kind
}
func (service *Service) cookie(w http.ResponseWriter, kind, value string, lifetime time.Duration) {
	http.SetCookie(w, &http.Cookie{Name: service.cookieName(kind), Value: value, Path: "/", Secure: strings.HasPrefix(service.configuration.Issuer, "https://"), HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: int(lifetime.Seconds())})
}
func (service *Service) cookieValue(r *http.Request, kind string) string {
	cookies := r.CookiesNamed(service.cookieName(kind))
	if len(cookies) != 1 {
		return ""
	}
	return cookies[0].Value
}

// launchOrganizationKey carries the optional OIDC extension into validated request creation.
type launchOrganizationKey struct{}

// The protocol library maps all storage errors to 403. Preserve a
// temporary lookup failure separately from an invalid bearer token.
type userinfoStatusKey struct{}
type userinfoWriter struct {
	http.ResponseWriter
	unavailable bool
}

func (w *userinfoWriter) WriteHeader(status int) {
	if status == http.StatusForbidden {
		status = http.StatusUnauthorized
		if w.unavailable {
			status = http.StatusServiceUnavailable
		}
	}
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	}
	w.ResponseWriter.WriteHeader(status)
}

type clientAuthWriter struct{ http.ResponseWriter }

func (w clientAuthWriter) WriteHeader(status int) {
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="MemberID"`)
	}
	w.ResponseWriter.WriteHeader(status)
}

// Only an ordinary registered application may continue to the OIDC provider.
// Actor and verifier credentials are exclusive to their respective operations.
func (service *Service) routeBasicClient(w http.ResponseWriter, r *http.Request) bool {
	id, secret, _ := r.BasicAuth()
	id, idErr := url.QueryUnescape(id)
	secret, secretErr := url.QueryUnescape(secret)
	if idErr != nil || secretErr != nil || len(r.Header.Values("Authorization")) != 1 ||
		r.PostForm.Has("client_id") && r.PostForm.Get("client_id") != id {
		op.RequestError(w, r, oidc.ErrInvalidClient(), nil)
		return true
	}
	client, err := service.store.ResolveOAuthClient(r.Context(), id)
	if err != nil && !errors.Is(err, identity.ErrNotFound) {
		op.RequestError(w, r, oidc.ErrServerError(), nil)
		return true
	}
	exchange := r.URL.Path == "/oauth/token" && r.PostForm.Get("grant_type") == string(oidc.GrantTypeTokenExchange)
	switch {
	case client.Kind == identity.ApplicationClient && r.URL.Path == "/oauth/token" && serviceSelection(r.PostForm):
		service.basicServiceRequest(w, r, id, secret)
	case client.Kind == identity.ApplicationClient && r.URL.Path != "/oauth/token" && service.routeServiceControl(w, r, id, secret):
		return true
	case client.Kind == identity.ApplicationClient && r.URL.Path == "/oauth/introspect":
		service.introspectClient(w, r)
	case client.Kind == identity.ApplicationClient && !exchange:
		return false
	case client.Kind == identity.DelegationClient && exchange:
		service.exchangeDelegation(w, r, client.DelegationID(), secret)
	case client.Kind == identity.VerifierClient && r.URL.Path == "/oauth/introspect" && !r.PostForm.Has("client_id"):
		service.introspectAPI(w, r, client, secret)
	default:
		op.RequestError(w, r, oidc.ErrInvalidClient(), nil)
	}
	return true
}

func (service *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// Preserve Origin on same-origin form POSTs without sending cross-origin referrers.
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	if r.URL.Path == identity.SCIMResourcePath || strings.HasPrefix(r.URL.Path, identity.SCIMResourcePath+"/") {
		service.serveSCIM(w, r)
		return
	}
	r = r.WithContext(authevent.RequestContext(r.Context()))
	clientEndpoint := r.URL.Path == "/oauth/token" || r.URL.Path == "/oauth/introspect" || r.URL.Path == "/oauth/revoke"
	invalidRequest := func(description string) {
		if method, purpose := callbackRoute(r.URL.Path); method != "" && r.Method == http.MethodGet {
			service.recordVerification(r, authevent.Event{Purpose: purpose, CallbackStage: "request", CallbackReason: "malformed"}, method, errCallbackRejected)
			service.callbackRecovery(w, r, http.StatusBadRequest, "", nil)
			return
		}
		if clientEndpoint {
			op.RequestError(w, r, oidc.ErrInvalidRequest().WithDescription("%s", description), nil)
			return
		}
		http.Error(w, description, http.StatusBadRequest)
	}
	const formLimit = 32 << 10
	limit := formLimit
	if r.URL.Path == "/login" || strings.HasPrefix(r.URL.Path, "/login/") || r.URL.Path == "/logout/confirm" {
		// A signed-in browser can return to a sealed login after reviewing logout.
		limit = 512 << 10
	}
	if len(r.URL.RawQuery) > limit {
		invalidRequest("Request is too large")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, int64(limit))
	if err := r.ParseForm(); err != nil {
		invalidRequest("Invalid request")
		return
	}
	formSize := 0
	resourceEndpoint := r.URL.Path == "/oauth/authorize" || r.URL.Path == "/oauth/token"
	for key, values := range r.Form {
		if len(values) != 1 && !(resourceEndpoint && key == "resource") {
			invalidRequest("Repeated parameter")
			return
		}
		if limit > formLimit && !(key == "request" && (strings.HasPrefix(values[0], oidcLoginPrefix) || r.URL.Path == "/logout/confirm")) {
			formSize += len(key) + len(values[0])
		}
	}
	if formSize > formLimit {
		invalidRequest("Request is too large")
		return
	}
	var publicClientID string
	if clientEndpoint {
		w = clientAuthWriter{w}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" {
			op.RequestError(w, r, oidc.ErrInvalidRequest().WithDescription("Use a form-encoded POST body"), nil)
			return
		}
		if r.URL.Path == "/oauth/token" && r.PostForm.Get("grant_type") == continuingGrantType {
			service.continuingToken(w, r)
			return
		}
		if r.PostForm.Has("client_assertion") || r.PostForm.Has("client_assertion_type") {
			service.assertionToken(w, r)
			return
		}
		if _, _, ok := r.BasicAuth(); !ok {
			id := r.PostForm.Get("client_id")
			if r.URL.Path != "/oauth/token" || r.PostForm.Get("grant_type") != "authorization_code" || id == "" || len(r.Header.Values("Authorization")) != 0 {
				op.RequestError(w, r, oidc.ErrInvalidClient(), nil)
				return
			}
			registered, err := service.storage.client(r.Context(), id)
			if err != nil || !registered.registration.ManagementCLI {
				op.RequestError(w, r, oidc.ErrInvalidClient(), nil)
				return
			}
			publicClientID = id
		}
		if r.Form.Has("client_secret") {
			op.RequestError(w, r, oidc.ErrInvalidRequest().WithDescription("Use one registered client authentication method"), nil)
			return
		}
		if publicClientID == "" && service.routeBasicClient(w, r) {
			return
		}
	}
	if r.URL.Path == "/oauth/revoke" {
		if r.Form.Get("token") == "" {
			op.RequestError(w, r, oidc.ErrInvalidRequest().WithDescription("token is required"), nil)
			return
		}
		// A hint must not prevent lookup of another supported token type (RFC 7009).
		r.Form.Del("token_type_hint")
		r.PostForm.Del("token_type_hint")
	}
	browser := service.cookieValue(r, "browser")
	var loginID, loginSlug string
	if value, ok := strings.CutPrefix(r.URL.Path, "/login/"); ok {
		loginID, loginSlug = parseLoginOrganization(value)
	}
	interactive := r.URL.Path == "/account" || (r.URL.Path == accountPath || r.URL.Path == feishuAccountPath) || r.URL.Path == "/login" || loginID != "" || r.URL.Path == "/oauth/logout" || strings.HasPrefix(r.URL.Path, "/oauth/authorize")
	if interactive && len(browser) != 43 {
		browser = config.RandomSecret()
		service.cookie(w, "browser", browser, service.browserSSOLifetime)
	}
	ctx := context.WithValue(r.Context(), browserKey{}, browser)
	if resourceEndpoint && r.Form.Has("resource") {
		ctx = context.WithValue(ctx, resourceIndicatorsKey{}, r.Form["resource"])
	}
	if resourceEndpoint && r.Form.Has("scope") {
		ctx = context.WithValue(ctx, originalScopesKey{}, strings.Fields(r.Form.Get("scope")))
	}
	if r.URL.Path == "/oauth/token" {
		if r.PostForm.Get("grant_type") == "client_credentials" {
			ctx = context.WithValue(ctx, applicationOrganizationKey{}, r.PostForm.Get("memberid_organization"))
		}
		ctx = context.WithValue(ctx, authenticatedClientKey{}, &authenticatedClient{id: publicClientID})
	}
	if r.URL.Path == "/oauth/authorize" && r.Form.Has("memberid_organization") {
		ctx = context.WithValue(ctx, launchOrganizationKey{}, r.Form.Get("memberid_organization"))
	}
	if r.URL.Path == "/oauth/authorize" && r.Form.Has("memberid_delegation") {
		ctx = context.WithValue(ctx, delegationKey{}, r.Form.Get("memberid_delegation"))
	}
	r = r.WithContext(ctx)
	if scoped, ok := strings.CutPrefix(r.URL.Path, "/saml/organizations/"); ok {
		id, endpoint, found := strings.Cut(scoped, "/")
		if service.saml == nil || r.URL.RawPath != "" || !found || !identity.ValidID(id, identity.OrganizationKind) {
			http.NotFound(w, r)
			return
		}
		provider := service.saml.ForOrganization(id)
		switch endpoint {
		case "metadata":
			provider.Metadata(w, r)
		case "sso":
			service.samlSSO(w, r, provider, id)
		default:
			http.NotFound(w, r)
		}
		return
	}
	switch r.URL.Path {
	case currentOrganizationPath:
		service.currentOrganization(w, r)
		return
	case samlprovider.MetadataPath:
		if service.saml == nil {
			http.NotFound(w, r)
		} else {
			service.saml.Metadata(w, r)
		}
		return
	case samlprovider.SSOPath:
		service.samlSSO(w, r, service.saml, "")
		return
	case "/.well-known/openid-configuration":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		metadata := op.CreateDiscoveryConfig(op.ContextWithIssuer(r.Context(), service.configuration.Issuer), service.protocol, service.storage)
		// The library defaults include flows that this deployment profile does not enable.
		metadata.ResponseTypesSupported = []string{"code"}
		metadata.ResponseModesSupported = []string{"query", "fragment"}
		metadata.GrantTypesSupported = []oidc.GrantType{oidc.GrantTypeCode}
		capabilities, err := service.store.OIDCClientCapabilities(r.Context())
		if err != nil {
			http.Error(w, "OIDC client registry unavailable", http.StatusServiceUnavailable)
			return
		}
		metadata.ScopesSupported = append([]string{"openid", "profile", "email", "phone", "groups", organizationReadScope}, capabilities.EvidenceScopes...)
		if capabilities.ClientCredentials || capabilities.ServiceKeys {
			metadata.GrantTypesSupported = append(metadata.GrantTypesSupported, oidc.GrantTypeClientCredentials)
		}
		if capabilities.ClientCredentials {
			for _, scope := range identity.SCIMScopes() {
				if !slices.Contains(metadata.ScopesSupported, scope) {
					metadata.ScopesSupported = append(metadata.ScopesSupported, scope)
				}
			}
		}
		if (capabilities.ManagementAccess || capabilities.ClientCredentials) && !slices.Contains(metadata.ScopesSupported, identity.ManagementScope) {
			metadata.ScopesSupported = append(metadata.ScopesSupported, identity.ManagementScope)
		}
		if capabilities.Refresh {
			metadata.ScopesSupported = append(metadata.ScopesSupported, "offline_access")
			metadata.GrantTypesSupported = append(metadata.GrantTypesSupported, oidc.GrantTypeRefreshToken)
		}
		if capabilities.Delegation {
			metadata.GrantTypesSupported = append(metadata.GrantTypesSupported, oidc.GrantTypeTokenExchange)
		}
		if enabled, err := service.store.ContinuingEnabled(r.Context()); err != nil {
			http.Error(w, "OIDC policy registry unavailable", http.StatusServiceUnavailable)
			return
		} else if enabled {
			metadata.GrantTypesSupported = append(metadata.GrantTypesSupported, continuingGrantType)
		}
		metadata.TokenEndpointAuthMethodsSupported = []oidc.AuthMethod{oidc.AuthMethodBasic}
		metadata.IntrospectionEndpointAuthMethodsSupported = []oidc.AuthMethod{oidc.AuthMethodBasic}
		metadata.RevocationEndpointAuthMethodsSupported = []oidc.AuthMethod{oidc.AuthMethodBasic}
		if capabilities.ServiceKeys {
			metadata.TokenEndpointAuthMethodsSupported = append(metadata.TokenEndpointAuthMethodsSupported, oidc.AuthMethodPrivateKeyJWT)
			metadata.TokenEndpointAuthSigningAlgValuesSupported = []string{"ES256"}
			metadata.IntrospectionEndpointAuthMethodsSupported = append(metadata.IntrospectionEndpointAuthMethodsSupported, oidc.AuthMethodPrivateKeyJWT)
			metadata.IntrospectionEndpointAuthSigningAlgValuesSupported = []string{"ES256"}
			metadata.RevocationEndpointAuthMethodsSupported = append(metadata.RevocationEndpointAuthMethodsSupported, oidc.AuthMethodPrivateKeyJWT)
			metadata.RevocationEndpointAuthSigningAlgValuesSupported = []string{"ES256"}
		}
		if capabilities.ManagementCLI {
			metadata.TokenEndpointAuthMethodsSupported = append(metadata.TokenEndpointAuthMethodsSupported, oidc.AuthMethodNone)
		}
		metadata.DeviceAuthorizationEndpoint = ""
		metadata.ServiceDocumentation = service.configuration.ServiceDocumentation
		httphelper.MarshalJSON(w, struct {
			*oidc.DiscoveryConfiguration
			CLILoginMinutes int `json:"memberid_cli_login_timeout_minutes"`
		}{metadata, service.loginMinutes.CLI})
		return
	case "/account", "/account/password":
		service.accountHome(w, r)
		return
	case signInsPath, permissionsPath:
		service.accountSignIns(w, r)
		return
	case "/account/link/phone":
		service.accountPhone(w, r)
		return
	case "/account/link/dingtalk":
		service.accountExternal(w, r, "dingtalk")
		return
	case "/account/dingtalk/callback":
		service.accountExternalCallback(w, r, "dingtalk")
		return
	case feishuAccountPath:
		service.accountExternal(w, r, "feishu")
		return
	case feishuAccountCallbackPath:
		service.accountExternalCallback(w, r, "feishu")
		return
	case feishuCallbackPath:
		service.externalLoginCallback(w, r, "feishu")
		return
	case "/auth/dingtalk/callback":
		service.externalLoginCallback(w, r, "dingtalk")
		return
	case "/login":
		service.login(w, r, "")
		return
	case "/oauth/logout":
		service.logout(w, r)
		return
	case "/logout/confirm":
		service.confirmLogout(w, r)
		return
	case "/signed-out":
		service.logoutFeedback(w, http.StatusOK, "Sign-out complete")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/login/") {
		switch {
		case loginID != "":
			service.login(w, r, loginID)
		case loginSlug != "":
			service.organizationSlugLogin(w, r, loginSlug)
		default:
			http.NotFound(w, r)
		}
		return
	}
	if r.URL.Path == "/oauth/authorize" && r.Form.Has("audience") {
		http.Error(w, "Use resource to select a target API", http.StatusBadRequest)
		return
	}
	if r.URL.Path == "/oauth/authorize" && r.Form.Get("request_uri") != "" {
		service.rejectAuthorization(w, r, &oidc.Error{ErrorType: "request_uri_not_supported"})
		return
	}
	if r.URL.Path == "/oauth/userinfo" {
		writer := &userinfoWriter{ResponseWriter: w}
		r = r.WithContext(context.WithValue(r.Context(), userinfoStatusKey{}, writer))
		w = writer
	}
	if r.URL.Path == "/oauth/authorize/callback" {
		r = r.WithContext(context.WithValue(r.Context(), browserUseKey{}, &browserUse{w: w, r: r}))
	}
	service.protocol.ServeHTTP(w, r)
}

func (service *Service) rejectAuthorization(w http.ResponseWriter, r *http.Request, protocolError error) {
	request, err := op.ParseAuthorizeRequest(r, service.protocol.Decoder())
	if err != nil {
		op.AuthRequestError(w, r, nil, err, service.protocol)
		return
	}
	registered, err := service.storage.client(r.Context(), request.ClientID)
	if err != nil {
		op.AuthRequestError(w, r, nil, oidc.ErrInvalidRequest(), service.protocol)
		return
	}
	if err := op.ValidateAuthReqRedirectURI(registered, request.RedirectURI, request.ResponseType); err != nil {
		protocolError = err
	}
	op.AuthRequestError(w, r, request, protocolError, service.protocol)
}

func (service *Service) Cleanup(ctx context.Context) error {
	for _, table := range []string{"browser_sign_ins", "account_link_requests", "oidc_refresh_tokens", "oidc_access_tokens", "oidc_grants", "management_application_tokens", "password_attempt_windows"} {
		if _, err := service.store.Database().Exec(ctx, "DELETE FROM "+table+" WHERE expires_at<=$1", service.now()); err != nil {
			return err
		}
	}
	// Code issuance shortens expires_at. Keep the unique request ID until
	// every browser-held copy of the original interaction has expired.
	now := service.now()
	if _, err := service.store.Database().Exec(ctx, "DELETE FROM authentication_requests WHERE expires_at<$1 AND (code_hash IS NULL OR expires_at<$2)", now, now.Add(-config.MaxLoginLifetime)); err != nil {
		return err
	}
	// Expired browser SSO does not end an actively renewed client grant.
	if _, err := service.store.Database().Exec(ctx, `DELETE FROM authentication_sessions s
		WHERE least(s.absolute_expires_at,s.expires_at)<=$1 AND NOT EXISTS(SELECT 1 FROM oidc_grants g WHERE g.session_id=s.id)
		AND NOT EXISTS (SELECT 1 FROM oidc_logout_sessions l WHERE l.session_id=s.id AND l.logged_out_at>$2)`, service.now(), service.now().Add(-logoutLifetime)); err != nil {
		return err
	}
	if _, err := service.store.Database().Exec(ctx, "DELETE FROM dingtalk_provisioning_guards WHERE expires_at<statement_timestamp()"); err != nil {
		return err
	}
	return service.store.CleanupPhoneChallenges(ctx)
}

// SetEventRecorder must be called before serving requests.
func (service *Service) SetEventRecorder(recorder *authevent.Recorder) {
	service.events = recorder
	if service.phone != nil {
		service.phone.SetEventRecorder(recorder)
	}
}
