package portalbff

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/oauth2"

	"github.com/zhizhun-tech/memberid/internal/portalstore"
)

const (
	callbackPath  = "/auth/callback"
	loginCookie   = "__Host-memberid-login"
	sessionCookie = "__Host-memberid-admin"
)

func (s *Service) loginLifetime() time.Duration {
	return time.Duration(s.LoginTimeoutMinutes) * time.Minute
}

func (s *Service) cookie(w http.ResponseWriter, name, secret string) {
	c := &http.Cookie{Name: name, Value: secret, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if name == loginCookie || strings.HasPrefix(name, actionCookie) {
		c.SameSite = http.SameSiteLaxMode
		c.MaxAge = int(s.loginLifetime().Seconds())
	}
	if secret == "" {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}

func readCookie(r *http.Request, name string) string {
	cookies := r.CookiesNamed(name)
	if len(cookies) != 1 {
		return ""
	}
	return cookies[0].Value
}

func validReturn(path string) bool {
	u, err := url.ParseRequestURI(path)
	return err == nil && strings.HasPrefix(path, "/") && !strings.HasPrefix(u.Path, "//") &&
		!strings.ContainsAny(u.Path, "\\\r\n\t") && !strings.ContainsAny(path, "#\r\n") &&
		!strings.HasPrefix(u.Path, "/auth/") && !strings.HasPrefix(u.Path, "/bff/")
}

func query(r *http.Request, names ...string) (url.Values, bool) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, false
	}
	for k, values := range q {
		if !slices.Contains(names, k) || len(values) != 1 || values[0] == "" {
			return nil, false
		}
	}
	return q, true
}

func (s *Service) login(w http.ResponseWriter, r *http.Request) {
	q, ok := query(r, "returnTo", "add")
	path := q.Get("returnTo")
	if path == "" {
		path = "/"
	}
	if !ok || !validReturn(path) || q.Has("add") && q.Get("add") != "1" {
		problem(w, 400, "invalid_return")
		return
	}
	login, err := s.store.BindLogin(r.Context(), path, readCookie(r, sessionCookie))
	if err != nil {
		failure(w, err)
		return
	}
	target, err := s.begin(w, r, login)
	if err != nil {
		problem(w, 503, "unavailable")
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (s *Service) begin(w http.ResponseWriter, r *http.Request, login portalstore.Login) (string, error) {
	state, browser, name := rand.Text(), rand.Text(), loginCookie
	key := state
	login.Issuer, login.ClientID, login.Callback = s.Issuer, s.ClientID, s.Origin+callbackPath
	login.Verifier, login.Nonce = oauth2.GenerateVerifier(), rand.Text()
	opts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(login.Verifier),
		oauth2.SetAuthURLParam("resource", s.Issuer+"/management"), oauth2.SetAuthURLParam("nonce", login.Nonce)}
	if login.Action == "" || login.Action == switchMember {
		opts = append(opts, oauth2.SetAuthURLParam("scope", "openid memberid.management offline_access"))
	}
	age := "14400"
	if login.Action == "" && r.URL.Query().Get("add") == "1" {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "select_account"))
	}
	if login.Action != "" {
		login.StartedAt = time.Now().Unix()
		state = "action." + state
		key = actionReference(state)
		name, browser = actionCookie+state, actionBinding(r, key)
		opts = append(opts, oauth2.SetAuthURLParam("login_hint", login.TargetMemberID))
		if login.Action == switchMember {
			// A different Member may still need to approve offline access. The
			// management API verifies the shared sign-in before the switch commits.
			opts = append(opts, oauth2.SetAuthURLParam("memberid_organization", login.TargetOrganizationID))
		} else {
			age = "300"
			opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"))
		}
	}
	if err := s.store.BeginLogin(r.Context(), key, browser, login, s.loginLifetime()); err != nil {
		return "", err
	}
	s.cookie(w, name, browser)
	return s.party.OAuthConfig().AuthCodeURL(state, append(opts, oauth2.SetAuthURLParam("max_age", age))...), nil
}

// Do not render a page at a URL containing an authorization response.
func (s *Service) callback(w http.ResponseWriter, r *http.Request) {
	fail := func(code string) { http.Redirect(w, r, "/?loginError="+code, http.StatusSeeOther) }
	q, ok := query(r, "state", "code", "iss", "error", "error_description", "error_uri")
	if ok && validAction(q.Get("state")) {
		s.actionCallback(w, r, q)
		return
	}
	browser := readCookie(r, loginCookie)
	if !ok || browser == "" || q.Get("state") == "" {
		fail("invalid_login")
		return
	}
	login, err := s.store.ConsumeLogin(r.Context(), q.Get("state"), browser)
	if err != nil {
		if errors.Is(err, portalstore.ErrLogin) {
			fail("invalid_login")
		} else {
			fail("unavailable")
		}
		return
	}
	s.cookie(w, loginCookie, "")
	if login.Action != "" || login.Issuer != s.Issuer || login.ClientID != s.ClientID || login.Callback != s.Origin+callbackPath ||
		!validReturn(login.ReturnTo) || q.Has("error") || !q.Has("code") || q.Has("iss") && q.Get("iss") != s.Issuer {
		fail("invalid_login")
		return
	}
	s.exchange(w, r, login, q.Get("code"), nil, fail)
}

func (s *Service) exchange(w http.ResponseWriter, r *http.Request, login portalstore.Login, code string, source *portalstore.Session, fail func(string)) {
	// A callback cannot outlive a logout receipt written during exchange.
	ctx, cancel := context.WithTimeout(r.Context(), s.loginLifetime())
	defer cancel()
	ctx = context.WithValue(ctx, nonceKey{}, login.Nonce)
	response, err := rp.CodeExchange[*oidc.IDTokenClaims](ctx, code, s.party, rp.WithCodeVerifier(login.Verifier))
	if err != nil {
		fail("authorization_failed")
		return
	}
	tokens, ok := s.credentials(response, login.Action == "" || login.Action == switchMember)
	c := response.IDTokenClaims
	if !ok {
		if response.RefreshToken != "" {
			s.revokeUnused(ctx, response.RefreshToken)
		}
		fail("invalid_login")
		return
	}
	// If management denies access or storage fails, this valid new grant
	// has no browser session. Do not retain it or affect an earlier login.
	established := false
	defer func() {
		if !established {
			s.revokeUnused(r.Context(), tokens.RevocationToken())
		}
	}()
	if c.Nonce != login.Nonce || c.IssuedAt.AsTime().Sub(c.GetAuthTime()) > 4*time.Hour {
		fail("invalid_login")
		return
	}
	me, err := s.me(ctx, tokens.Access, w.Header().Get("X-Request-ID"))
	if err != nil {
		_, code := classify(err)
		fail(code)
		return
	}
	if c.Subject != me.MemberID || c.Claims["org_id"] != me.OrganizationID {
		fail("invalid_login")
		return
	}
	secret := rand.Text()
	actor := portalstore.Identity{DisplayName: me.DisplayName, Issuer: s.Issuer, ClientID: s.ClientID, Subject: c.Subject, OrganizationID: me.OrganizationID,
		SID: c.SessionID, CSRF: rand.Text(), GrantID: me.SourceGrantID}
	if source != nil {
		established = s.finishAction(w, r.WithContext(ctx), login, *source, actor, tokens, c.GetAuthTime(), me)
		return
	}
	if err := s.store.CreateSession(ctx, login, secret, actor, tokens, c.GetAuthTime(), sessionLimit(c.GetAuthTime(), me.GrantAbsoluteExpiresAt)); err != nil {
		fail("unavailable")
		return
	}
	established = true
	s.cookie(w, sessionCookie, secret)
	http.Redirect(w, r, login.ReturnTo, http.StatusSeeOther)
}

// CodeExchange and RefreshTokens verify the signature, nonce, issuer,
// audience and at_hash. Restrict additional ID Token audiences to the
// requested resource and require exactly the requested renewal profile.
func (s *Service) credentials(response *oidc.Tokens[*oidc.IDTokenClaims], renewable bool) (portalstore.Tokens, bool) {
	c := response.IDTokenClaims
	if c == nil || c.AuthorizedParty != s.ClientID || c.AccessTokenHash == "" || c.SessionID == "" ||
		c.GetAuthTime().Unix() <= 0 || c.GetAuthTime().After(c.IssuedAt.AsTime()) || c.GetAuthTime().After(time.Now()) ||
		response.AccessToken == "" || (response.RefreshToken != "") != renewable || !strings.EqualFold(response.TokenType, "Bearer") {
		return portalstore.Tokens{}, false
	}
	for _, aud := range c.Audience {
		if aud != s.ClientID && aud != s.Issuer+"/management" {
			return portalstore.Tokens{}, false
		}
	}
	var access oidc.AccessTokenClaims
	if _, err := oidc.ParseToken(response.AccessToken, &access); err != nil || access.Issuer != s.Issuer ||
		access.Subject != c.Subject || access.ClientID != s.ClientID || !slices.Equal(access.Audience, oidc.Audience{s.Issuer + "/management"}) ||
		!access.Expiration.AsTime().After(time.Now()) {
		return portalstore.Tokens{}, false
	}
	expires := access.Expiration.AsTime()
	return portalstore.Tokens{
		Access: response.AccessToken, Refresh: response.RefreshToken,
		AccessExpiresAt: expires, RefreshAtExpiry: time.Until(expires) <= earlyRefresh,
	}, true
}

func validID(s string) bool {
	id, err := uuid.Parse(s)
	return err == nil && id.Version() == 4 && id.String() == s
}
