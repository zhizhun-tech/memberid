package oidcprovider

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/browserauth"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/samlprovider"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

const accessLifetime = 10 * time.Minute
const refreshLifetime = 90 * 24 * time.Hour
const idTokenLifetime = time.Hour
const memberAccessLifetime = time.Hour

type client struct {
	registration      config.Client
	localPolicy       bool
	displayName       string
	revision          int64
	redirectRevisions map[string]int64
}

func (c client) GetID() string                    { return c.registration.ID }
func (c client) RedirectURIs() []string           { return c.registration.RedirectURIs }
func (c client) PostLogoutRedirectURIs() []string { return c.registration.PostLogoutRedirectURIs }
func (c client) ApplicationType() op.ApplicationType {
	if c.registration.ManagementCLI {
		return op.ApplicationTypeNative
	}
	return op.ApplicationTypeWeb
}
func (c client) AuthMethod() oidc.AuthMethod {
	if c.registration.ManagementCLI {
		return oidc.AuthMethodNone
	}
	return oidc.AuthMethodBasic
}
func (c client) ResponseTypes() []oidc.ResponseType {
	return []oidc.ResponseType{oidc.ResponseTypeCode}
}
func (c client) GrantTypes() []oidc.GrantType {
	var grants []oidc.GrantType
	if len(c.registration.RedirectURIs) > 0 {
		grants = append(grants, oidc.GrantTypeCode)
	}
	if c.registration.ClientCredentials {
		grants = append(grants, oidc.GrantTypeClientCredentials)
	}
	if c.registration.Refresh {
		grants = append(grants, oidc.GrantTypeRefreshToken)
	}
	return grants
}
func organizationLoginPath(organizationID string) string {
	path := "/login"
	if organizationID != "" {
		path += "/" + organizationID
	}
	return path
}

func organizationLoginURL(organizationID, requestID string) string {
	return organizationLoginPath(organizationID) + "?request=" + url.QueryEscape(requestID)
}

func requestLoginURL(request *authorizationRequest) string {
	return organizationLoginURL(request.ProviderOrganizationID, request.GetID())
}

func (c client) LoginURL(id string) string {
	return organizationLoginURL(c.registration.OrganizationID, id)
}
func (c client) AccessTokenType() op.AccessTokenType { return op.AccessTokenTypeJWT }
func (c client) IDTokenLifetime() time.Duration      { return idTokenLifetime }

func (c client) DevMode() bool { return false }
func (c client) RestrictAdditionalIdTokenScopes() func([]string) []string {
	return func(scopes []string) []string {
		// A refreshed ID Token retains core session claims even when access scopes narrow.
		if slices.Contains(scopes, "openid") {
			return scopes
		}
		return append(slices.Clone(scopes), "openid")
	}
}
func (c client) RestrictAdditionalAccessTokenScopes() func([]string) []string {
	return func(scopes []string) []string { return scopes }
}
func (c client) IsScopeAllowed(scope string) bool {
	// Preserve qualified names through library filtering. The authorization
	// request must still match an explicit recipient and live approvals.
	if _, ok := apiScope(scope); ok || qualifiedName(scope) {
		return c.localPolicy
	}
	if scope == identity.ManagementScope && c.registration.ManagementAccess {
		return true
	}
	if scope == "groups" {
		return c.localPolicy && len(c.registration.RedirectURIs) > 0
	}
	if scope == organizationReadScope {
		return c.registration.SubjectKind == "member"
	}
	return c.registration.EvidenceScope != "" && scope == c.registration.EvidenceScope
}

func (c client) accessAudiences(issuer string, scopes []string) ([]string, error) {
	if c.registration.ManagementAccess && slices.Contains(scopes, identity.ManagementScope) {
		return nil, oidc.ErrInvalidTarget().WithDescription("Request the management API resource explicitly")
	}
	userinfo := issuer + identity.UserInfoPath
	withEvidence := c.registration.EvidenceScope != "" && slices.Contains(scopes, c.registration.EvidenceScope)
	if withEvidence && slices.Contains(scopes, "groups") {
		return nil, oidc.ErrInvalidScope().WithDescription("Request groups for UserInfo separately from authentication evidence")
	}
	if slices.Contains(scopes, organizationReadScope) {
		if withEvidence {
			return nil, oidc.ErrInvalidScope().WithDescription("Specify both resources to authorize organization.read and authentication evidence together")
		}
		return []string{userinfo, issuer + currentOrganizationPath}, nil
	}
	if withEvidence {
		return []string{c.registration.EvidenceAudience}, nil
	}
	return []string{userinfo}, nil
}
func (c client) IDTokenUserinfoClaimsAssertion() bool { return false }
func (c client) ClockSkew() time.Duration             { return 0 }

// Stored grants, tokens and pending logins can predate the retirement of the
// organization scope. Drop only that scope before consent or eligibility checks.
type grantScopes []string

func (scopes *grantScopes) UnmarshalJSON(data []byte) error {
	var stored []string
	if err := json.Unmarshal(data, &stored); err != nil {
		return err
	}
	*scopes = slices.DeleteFunc(stored, func(scope string) bool { return scope == "memberid.organization" })
	return nil
}

type grant struct {
	// Capture the issuance clock and hard cap for this response only.
	issuedAt, tokenDeadline time.Time

	Consent        *consentLimit `json:"consent,omitempty"`
	InteractionID  string        `json:"interactionId,omitempty"`
	ID             string        `json:"id"`
	ClientID       string        `json:"clientId"`
	ClientName     string        `json:"clientName,omitempty"`
	SessionID      string        `json:"sessionId"`
	RPSessionID    string        `json:"rpSessionId,omitempty"`
	FactorID       string        `json:"factorId"`
	FactorType     string        `json:"factorType"`
	MemberID       string        `json:"memberId,omitempty"`
	OrganizationID string        `json:"organizationId,omitempty"`
	EnablementID   string        `json:"enablementId,omitempty"`
	BindingID      string        `json:"bindingId,omitempty"`
	Method         string        `json:"method"`
	AuthTime       time.Time     `json:"authTime"`
	AbsoluteExpiry time.Time     `json:"absoluteExpiry,omitzero"`
	Scopes         grantScopes   `json:"scopes"`
	Audience       []string      `json:"audience"`

	// Earlier versions allowed "groups" as a custom evidence scope. Only
	// a new UserInfo authorization can give the scope its directory meaning.
	UserInfoGroups bool `json:"userInfoGroups,omitempty"`

	// Preserve the client revision captured at the start of authorization.
	AdmissionRevision int64 `json:"admissionRevision,omitempty"`
	ScopeLossRevision int64 `json:"scopeLossRevision,omitempty"`

	// Older grants derive their audiences from scopes and narrow permanently on refresh.
	ExplicitResources bool                    `json:"explicitResources,omitempty"`
	APIPrefixes       map[string]string       `json:"apiPrefixes,omitempty"`
	APIAccess         map[string]apiBinding   `json:"apiAccess,omitempty"`
	Delegation        *identity.APIDelegation `json:"delegation,omitempty"`
	Delegated         bool                    `json:"delegated,omitempty"`
}

func (g *grant) GetAMR() []string       { return []string{g.Method} }
func (g *grant) GetAudience() []string  { return g.Audience }
func (g *grant) GetAuthTime() time.Time { return g.AuthTime }
func (g *grant) GetClientID() string    { return g.ClientID }
func (g *grant) GetScopes() []string    { return g.Scopes }
func (g *grant) GetSubject() string {
	if g.MemberID != "" {
		return g.MemberID
	}
	return g.FactorID
}
func (g *grant) SetCurrentScopes(scopes []string) {
	// A MemberID resource grant keeps UserInfo as its first audience on downscope.
	if slices.Contains(g.Scopes, organizationReadScope) && !slices.Contains(scopes, organizationReadScope) && len(g.Audience) == 2 {
		g.Audience = g.Audience[:1]
	}
	g.Scopes = scopes
}

type authorizationRequest struct {
	browserauth.Interaction
	grant
	// The outer ID owns "id" in request documents. Only the issued grant
	// has a grant.ID, serialized separately in grant and token documents.
	ID              string `json:"id"`
	entry           *oidcLoginEntry
	entryToken      string
	chooserURL      string
	smsRetrySeconds int
	ClientRevision  int64                     `json:"clientRevision,omitempty"`
	Denied          bool                      `json:"denied,omitempty"`
	Approved        bool                      `json:"approved,omitempty"`
	RequestOrder    int64                     `json:"apiRequestOrder,omitempty"`
	Input           oidc.AuthRequest          `json:"input,omitempty"`
	HintSubject     string                    `json:"hintSubject,omitempty"`
	SAML            *samlprovider.Transaction `json:"saml,omitempty"`
}

func (r *authorizationRequest) externalPending() bool { return r.DingTalk != nil || r.Feishu != nil }

func (r *authorizationRequest) GetID() string {
	if r.entryToken != "" {
		return r.entryToken
	}
	return r.ID
}
func (r *authorizationRequest) GetACR() string { return "" }
func (r *authorizationRequest) GetCodeChallenge() *oidc.CodeChallenge {
	return &oidc.CodeChallenge{Challenge: r.Input.CodeChallenge, Method: r.Input.CodeChallengeMethod}
}
func (r *authorizationRequest) GetNonce() string                   { return r.Input.Nonce }
func (r *authorizationRequest) GetRedirectURI() string             { return r.Input.RedirectURI }
func (r *authorizationRequest) GetResponseType() oidc.ResponseType { return r.Input.ResponseType }
func (r *authorizationRequest) GetResponseMode() oidc.ResponseMode { return r.Input.ResponseMode }
func (r *authorizationRequest) GetState() string                   { return r.Input.State }
func (r *authorizationRequest) Done() bool                         { return r.Complete }

func newID() string {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		panic(err)
	}
	value[6] = value[6]&15 | 64
	value[8] = value[8]&63 | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", value[:4], value[4:6], value[6:8], value[8:10], value[10:])
}
func sameSecret(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// JWT timestamps have whole-second precision. Never round a deadline up.
func canIssue(now, deadline time.Time) bool {
	return deadline.Unix() > now.Unix()
}

func (g *grant) cap(deadline time.Time) time.Time {
	if g.AbsoluteExpiry.IsZero() {
		return deadline
	}
	return minimum(deadline, g.AbsoluteExpiry)
}

func (g *grant) prepareTokens(now, deadline time.Time, registered client) time.Time {
	g.issuedAt = now.Truncate(time.Second)
	g.tokenDeadline = deadline.Truncate(time.Second)
	lifetime := memberAccessLifetime
	c := registered.registration
	if g.MemberID == "" || c.ManagementCLI || g.Delegated ||
		slices.Contains(g.Scopes, identity.ManagementScope) ||
		c.EvidenceScope != "" && slices.Contains(g.Scopes, c.EvidenceScope) {
		lifetime = accessLifetime
	}
	return minimum(g.issuedAt.Add(lifetime), g.tokenDeadline)
}

func minimum(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
func requestGrant(request op.TokenRequest) (*grant, error) {
	switch value := request.(type) {
	case *authorizationRequest:
		return &value.grant, nil
	case *refreshRequest:
		return &value.grant, nil
	case *grant:
		return value, nil
	}
	return nil, oidc.ErrUnsupportedGrantType()
}

type signingKey struct {
	id  string
	key *rsa.PrivateKey
}

func (k signingKey) ID() string                                  { return k.id }
func (k signingKey) Key() any                                    { return k.key }
func (k signingKey) SignatureAlgorithm() jose.SignatureAlgorithm { return jose.RS256 }

type publicKey struct {
	id  string
	key *rsa.PublicKey
}

func (k publicKey) ID() string                         { return k.id }
func (k publicKey) Key() any                           { return k.key }
func (k publicKey) Algorithm() jose.SignatureAlgorithm { return jose.RS256 }
func (k publicKey) Use() string                        { return "sig" }

type storage struct{ service *Service }

type authenticatedClientKey struct{}

type authenticatedClient struct {
	id, verifier string
	keyID        string
}

func (c authenticatedClient) proof() identity.ClientProof {
	return identity.ClientProof{SecretHash: c.verifier, KeyID: c.keyID}
}

func (s *storage) client(ctx context.Context, id string) (client, error) {
	return s.clientAt(ctx, s.service.store.Database(), id)
}

func (s *storage) clientAt(ctx context.Context, db databaseReader, id string) (client, error) {
	return s.registeredClient(identity.ReadOIDCClient(ctx, db, id))
}

func (s *storage) registeredClient(registration identity.OIDCClientRegistration, err error) (client, error) {
	if errors.Is(err, identity.ErrNotFound) || err == nil && !registration.Enabled {
		return client{}, oidc.ErrInvalidClient()
	}
	if err != nil {
		return client{}, oidc.ErrServerError()
	}
	registration.Client.ManagementAccess = registration.System && registration.Client.SubjectKind == "member" && registration.Client.ManagementAccess
	if registration.Client.ManagementCLI && !registration.Client.ManagementAccess {
		return client{}, oidc.ErrInvalidClient()
	}
	// A stale renewal flag must not change a public client's capabilities.
	if !registration.Client.CanRenew() {
		registration.Client.Refresh = false
	}
	localPolicy := !registration.System && registration.Client.SubjectKind == "member"
	if registration.Published {
		registration.Client.OrganizationID = ""
	}
	return client{
		localPolicy: localPolicy, registration: registration.Client, displayName: registration.DisplayName,
		revision: registration.LoginRevision, redirectRevisions: registration.RedirectRevisions,
	}, nil
}

// An activation identifies one uninterrupted period of allowed sign-in for one organization.
func (c client) organizationActivation(ctx context.Context, db databaseReader, organizationID string) (string, error) {
	if c.registration.OrganizationID != "" && c.registration.OrganizationID != organizationID {
		return "", identity.ErrIneligible
	}
	if !c.localPolicy {
		return "", nil
	}
	var activation string
	err := db.QueryRow(ctx, "SELECT coalesce(activation_id::text,'') FROM oidc_organization_application_policies WHERE client_id=$1 AND organization_id=$2 AND allowed", identity.ParseKey[identity.OIDCApplication](c.GetID()), identity.ParseKey[identity.Organization](organizationID)).Scan(&activation)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", identity.ErrIneligible
	}
	return activation, err
}

func (c client) checkActivation(ctx context.Context, db databaseReader, organizationID, expected string) error {
	current, err := c.organizationActivation(ctx, db, organizationID)
	if err == nil && current != expected {
		return identity.ErrIneligible
	}
	return err
}

func (s *storage) issuanceClient(ctx context.Context, tx pgx.Tx, id string) (client, error) {
	registered, err := s.registeredClient(identity.LockOIDCClient(ctx, tx, id))
	if err != nil {
		return client{}, err
	}
	if authenticated, ok := ctx.Value(authenticatedClientKey{}).(*authenticatedClient); ok &&
		(authenticated.id != id || !sameSecret(authenticated.verifier, registered.registration.SecretSHA256)) {
		return client{}, oidc.ErrInvalidClient()
	}
	return registered, nil
}

// issuanceClient has already locked this registration and checked the
// presented verifier against its current credential.
func (c client) authenticatedRenewal(ctx context.Context, g *grant) bool {
	auth, _ := ctx.Value(authenticatedClientKey{}).(*authenticatedClient)
	return auth != nil && auth.verifier != "" && g.MemberID != "" && c.registration.CanRenew() &&
		c.registration.Refresh
}

func (c client) permitsRedirect(raw string) bool {
	if c.registration.ManagementCLI {
		redirect, err := identity.ParseExactURL(raw, true)
		if err != nil || redirect.Port() == "" || redirect.Hostname() != "127.0.0.1" {
			return false
		}
		redirect.Host = "127.0.0.1"
		return redirect.String() == identity.ManagementCLIRedirect
	}
	return slices.Contains(c.registration.RedirectURIs, raw)
}

func (c client) loginRevision(uri string) int64 {
	return max(c.revision, c.redirectRevisions[uri])
}

func (request *authorizationRequest) permitsClient(registered client) bool {
	if !request.UserInfoGroups && slices.Contains(request.Scopes, "groups") {
		return false
	}
	revision := request.ClientRevision
	if revision == 0 {
		revision = 1 // Pre-upgrade pending requests were created from the imported policy.
	}
	return registered.loginRevision(request.Input.RedirectURI) == revision && registered.permitsRedirect(request.Input.RedirectURI)
}

func (s *storage) GetClientByClientID(ctx context.Context, id string) (op.Client, error) {
	return s.client(ctx, id)
}

func (s *storage) AuthorizeClientIDSecret(ctx context.Context, id, secret string) error {
	entry, err := s.client(ctx, id)
	if err != nil {
		return err
	}
	if entry.registration.ManagementCLI {
		return oidc.ErrInvalidClient()
	}
	expected, err := hex.DecodeString(entry.registration.SecretSHA256)
	actual, _ := hex.DecodeString(config.SecretHash(secret))
	if err != nil || subtle.ConstantTimeCompare(expected, actual) != 1 {
		return oidc.ErrInvalidClient()
	}
	if authenticated, ok := ctx.Value(authenticatedClientKey{}).(*authenticatedClient); ok {
		*authenticated = authenticatedClient{id: id, verifier: entry.registration.SecretSHA256}
	}
	return nil
}

func (s *storage) Health(ctx context.Context) error { return s.service.store.Database().Ping(ctx) }
func (s *storage) SigningKey(context.Context) (op.SigningKey, error) {
	return signingKey{s.service.configuration.KeyID, s.service.configuration.SigningKey}, nil
}
func (s *storage) SignatureAlgorithms(context.Context) ([]jose.SignatureAlgorithm, error) {
	return []jose.SignatureAlgorithm{jose.RS256}, nil
}
func (s *storage) KeySet(context.Context) ([]op.Key, error) {
	keys := []op.Key{}
	for id, key := range s.service.configuration.PublicKeys {
		keys = append(keys, publicKey{id, key})
	}
	return keys, nil
}
func (s *storage) GetKeyByIDAndClientID(context.Context, string, string) (*jose.JSONWebKey, error) {
	return nil, errors.New("client JWT authentication is not enabled")
}
func (s *storage) ValidateJWTProfileScopes(context.Context, string, []string) ([]string, error) {
	return nil, oidc.ErrUnsupportedGrantType()
}

func validTokenID(value string) bool { return identity.ParseRuntimeUUID(value).Valid }
