// Package console serves the personal, organization-scoped management console.
package console

import (
	"context"
	"crypto/subtle"
	"embed"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/consolestate"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/managementapi"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/oauth2"
)

//go:embed all:static
var assets embed.FS

const (
	loginMaxAge   = 4 * time.Hour
	sessionMaxAge = 24 * time.Hour
)

// AssetsReady lets the executable reject an incomplete source-only console build.
func AssetsReady() bool {
	_, err := assets.ReadFile("static/index.html")
	return err == nil
}

type Settings = config.ConsoleSettings

type Service struct {
	footer     []config.FooterItem
	management *identity.ManagementService
	sessions   *consolestate.Store
	origin     string
	issuer     string
	clientID   string
	party      rp.RelyingParty
	routes     *http.ServeMux
}

type nonceKey struct{}
type sessionKey struct{}
type session struct {
	memberID, grantID string
	csrf, secret      string
	deadlines         consolestate.Deadlines
	confirmationHash  string
}

func (v session) principal() identity.Principal {
	return identity.ConsolePrincipal(v.memberID, v.grantID, config.SecretHash(v.secret), v.confirmationHash)
}

func (s *Service) cookieName(kind string) string {
	if strings.HasPrefix(s.origin, "https:") {
		return "__Host-memberid_console_" + kind
	}
	return "memberid_console_" + kind
}
func (s *Service) cookie(w http.ResponseWriter, kind, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(kind), Value: value, Path: "/", Secure: strings.HasPrefix(s.origin, "https:"), HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
}
func (s *Service) cookieValue(r *http.Request, kind string) string {
	v := r.CookiesNamed(s.cookieName(kind))
	if len(v) != 1 {
		return ""
	}
	return v[0].Value
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if strings.HasPrefix(r.URL.Path, "/api/") {
		v, err := s.session(r)
		if err != nil {
			sessionProblem(w, err)
			return
		}
		// The UI also pins its reads to the session that opened the page.
		token := r.Header.Get("X-CSRF-Token")
		write := r.Method != http.MethodGet
		wrongOrigin := write && r.Header.Get("Origin") != s.origin
		wrongSession := (write || token != "") && subtle.ConstantTimeCompare([]byte(token), []byte(v.csrf)) != 1
		if wrongOrigin || wrongSession {
			managementapi.Problem(w, 403, "invalid_csrf")
			return
		}
		// Resolve supported API routes. Resource authorization is enforced by
		// the operation services using the authenticated principal.
		_, pattern := s.routes.Handler(r)
		if pattern == "" {
			http.NotFound(w, r)
			return
		}
		if write && r.Method != http.MethodHead {
			s.serveMutation(w, r, v)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), sessionKey{}, v))
	}
	s.routes.ServeHTTP(w, r)
}

func (s *Service) session(r *http.Request) (session, error) {
	v := session{secret: s.cookieValue(r, "session")}
	if len(v.secret) != 43 {
		return v, identity.ErrManagementSession
	}
	stored, err := s.sessions.Session(r.Context(), v.secret)
	v.memberID, v.grantID, v.csrf = stored.MemberID, stored.GrantID, stored.CSRF
	v.deadlines = stored.Deadlines
	// The cookie identifies the caller. Resource services resolve current
	// administrator authority once, at the operation's authorization boundary.
	return v, err
}

func sessionProblem(w http.ResponseWriter, err error) {
	if errors.Is(err, identity.ErrManagementSession) {
		managementapi.Problem(w, 401, "sign_in_required")
		return
	}
	managementapi.Problem(w, 503, "session_unavailable")
}

func (s *Service) sessionView(w http.ResponseWriter, r *http.Request) {
	v := r.Context().Value(sessionKey{}).(session)
	actor, err := s.management.ConsoleActor(r.Context(), v.principal())
	if err == nil && r.Method == http.MethodPost {
		v.deadlines, err = s.sessions.RecordActivity(r.Context(), v.secret)
	}
	if err != nil {
		sessionProblem(w, err)
		return
	}
	managementapi.Respond(w, struct {
		Actor identity.ManagementActor `json:"actor"`
		CSRF  string                   `json:"csrf"`
		consolestate.Deadlines
	}{actor, v.csrf, v.deadlines}, nil)
}

func (s *Service) login(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	returnTo := query.Get("returnTo")
	if !query.Has("returnTo") {
		returnTo = "/"
	}
	if err != nil || len(query["returnTo"]) > 1 || !validReturnTo(returnTo) {
		managementapi.Problem(w, 400, "invalid_request")
		return
	}
	address, err := s.beginLogin(w, r, consolestate.Login{ReturnTo: returnTo})
	if err != nil {
		managementapi.Problem(w, 503, "login_unavailable")
		return
	}
	http.Redirect(w, r, address, http.StatusSeeOther)
}

func (s *Service) beginLogin(w http.ResponseWriter, r *http.Request, login consolestate.Login, options ...oauth2.AuthCodeOption) (string, error) {
	state, browser := config.RandomSecret(), config.RandomSecret()
	address, err := s.authorizationURL(r, login, state, browser, loginMaxAge, options...)
	if err != nil {
		return "", err
	}
	s.cookie(w, "login", browser, int(consolestate.LoginLifetime/time.Second))
	return address, nil
}

func (s *Service) authorizationURL(r *http.Request, login consolestate.Login, state, browser string, maxAge time.Duration, options ...oauth2.AuthCodeOption) (string, error) {
	login.Nonce, login.Verifier = config.RandomSecret(), oauth2.GenerateVerifier()
	if err := s.sessions.BeginLogin(r.Context(), state, browser, login); err != nil {
		return "", err
	}
	options = append(options, oauth2.S256ChallengeOption(login.Verifier), oauth2.SetAuthURLParam("nonce", login.Nonce), oauth2.SetAuthURLParam("max_age", strconv.Itoa(int(maxAge/time.Second))))
	return s.party.OAuthConfig().AuthCodeURL(state, options...), nil
}

func (s *Service) callback(w http.ResponseWriter, r *http.Request) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	state, browser := q.Get("state"), s.cookieValue(r, "login")
	confirmation := strings.HasPrefix(state, confirmationPrefix)
	if confirmation {
		browser = s.cookieValue(r, "session")
	}
	if err != nil || len(strings.TrimPrefix(state, confirmationPrefix)) != 43 || len(browser) != 43 {
		s.loginRecovery(w, consolestate.ErrInvalidLogin, "")
		return
	}
	for _, v := range q {
		if len(v) != 1 {
			s.loginRecovery(w, consolestate.ErrInvalidLogin, "")
			return
		}
	}
	login, err := s.sessions.ConsumeLogin(r.Context(), state, browser)
	if err != nil {
		s.loginRecovery(w, err, login.ReturnTo)
		return
	}
	if confirmation {
		s.finishConfirmation(w, r, login, q)
		return
	}
	returnTo := login.ReturnTo
	s.cookie(w, "login", "", -1)
	failure := "login_failed"
	var source session
	if login.SwitchMemberID != "" {
		failure = "identity_switch_failed"
		if config.SecretHash(s.cookieValue(r, "session")) != login.SourceSessionHash {
			loginFailure(w, r, returnTo, failure)
			return
		}
		source, err = s.session(r)
		if err != nil {
			loginFailure(w, r, returnTo, failure)
			return
		}
	}
	if q.Get("error") != "" || q.Get("code") == "" {
		loginFailure(w, r, returnTo, failure)
		return
	}
	claims, grantID, err := s.exchange(r.Context(), login, q.Get("code"))
	if err != nil {
		loginFailure(w, r, returnTo, failure)
		return
	}
	linkMember := accountLinkMember(returnTo)
	if linkMember != "" && (claims.Subject != linkMember || claims.AuthTime.AsTime().After(time.Now()) || !claims.AuthTime.AsTime().Add(identity.ManagementFreshness).After(time.Now())) {
		loginFailure(w, r, returnTo, "login_failed")
		return
	}
	if login.SwitchMemberID != "" && claims.Subject != login.SwitchMemberID {
		loginFailure(w, r, returnTo, failure)
		return
	}
	if login.SwitchMemberID != "" {
		if err := s.management.CheckConsoleIdentity(r.Context(), source.principal(), claims.Subject, grantID); err != nil {
			loginFailure(w, r, returnTo, failure)
			return
		}
	} else if _, err = s.management.Actor(r.Context(), claims.Subject, grantID); err != nil {
		loginFailure(w, r, returnTo, "not_administrator")
		return
	}
	absolute := claims.AuthTime.AsTime().Add(sessionMaxAge)
	if !absolute.After(time.Now()) {
		loginFailure(w, r, returnTo, failure)
		return
	}
	secret, csrf := config.RandomSecret(), config.RandomSecret()
	next := consolestate.Session{MemberID: claims.Subject, GrantID: grantID, CSRF: csrf}
	if login.SwitchMemberID != "" {
		err = s.sessions.SwitchSession(r.Context(), source.secret, secret, next, absolute)
	} else {
		err = s.sessions.CreateSession(r.Context(), secret, next, absolute)
	}
	if err != nil {
		if login.SwitchMemberID != "" {
			loginFailure(w, r, returnTo, failure)
		} else {
			s.loginRecovery(w, err, returnTo)
		}
		return
	}
	// Rotate the browser's console session without retaining bearer tokens.
	if old := s.cookieValue(r, "session"); old != "" && login.SwitchMemberID == "" {
		_ = s.sessions.DeleteSession(r.Context(), old)
	}
	s.cookie(w, "session", secret, int(time.Until(absolute).Seconds()))
	if login.SwitchMemberID != "" {
		returnTo = "/"
	}
	if linkMember != "" {
		returnTo = s.issuer + "/account?" + url.Values{"memberId": {linkMember}}.Encode()
	}
	http.Redirect(w, r, returnTo, 303)
}

func (s *Service) exchange(ctx context.Context, login consolestate.Login, code string) (*oidc.IDTokenClaims, string, error) {
	tokens, err := rp.CodeExchange[*oidc.IDTokenClaims](context.WithValue(ctx, nonceKey{}, login.Nonce), code, s.party, rp.WithCodeVerifier(login.Verifier))
	if err != nil {
		return nil, "", err
	}
	// CodeExchange verifies the signed ID Token and its at_hash. Require that
	// binding before using the access token's identifier to select the exact grant.
	claims := tokens.IDTokenClaims
	var access oidc.AccessTokenClaims
	if claims.Issuer != s.issuer || claims.AccessTokenHash == "" {
		return nil, "", consolestate.ErrInvalidLogin
	}
	if _, err = oidc.ParseToken(tokens.AccessToken, &access); err != nil ||
		access.Issuer != claims.Issuer || access.ClientID != s.clientID || access.Subject != claims.Subject ||
		!identity.ParseKey[identity.Member](claims.Subject).Valid() {
		return nil, "", consolestate.ErrInvalidLogin
	}
	grantID, err := s.sessions.Grant(ctx, claims.SessionID, s.clientID, claims.Subject, access.JWTID)
	return claims, grantID, err
}

func (s *Service) logout(w http.ResponseWriter, r *http.Request) {
	v := r.Context().Value(sessionKey{}).(session)
	if err := s.sessions.DeleteSession(r.Context(), v.secret); err != nil {
		managementapi.Respond(w, nil, err)
		return
	}
	s.cookie(w, "session", "", -1)
	managementapi.Respond(w, map[string]bool{"signedOut": true}, nil)
}
