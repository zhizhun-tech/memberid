package oidcprovider

import (
	"encoding/json"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

type logoutPageData struct {
	Impact                 *logoutImpact
	Request, Nonce, Result string
	Footer                 []config.FooterItem
}

type logoutConfirmation struct {
	Scope       *logoutScope `json:"scope,omitempty"`
	FromChooser bool         `json:"fromChooser,omitempty"`
	SessionID   string       `json:"sessionId"`
	SessionHash string       `json:"sessionHash"`
	BrowserHash string       `json:"browserHash"`
	RedirectURI string       `json:"redirectUri"`
	ExpiresAt   time.Time    `json:"expiresAt"`
}

func (service *Service) logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r = r.WithContext(op.ContextWithIssuer(r.Context(), service.configuration.Issuer))
	request, err := op.ParseEndSessionRequest(r, service.protocol.Decoder())
	if err != nil {
		op.RequestError(w, r, err, nil)
		return
	}
	validated, err := op.ValidateEndSessionRequest(r.Context(), request, service.protocol)
	if err == nil && request.PostLogoutRedirectURI != "" && validated.ClientID == "" {
		err = oidc.ErrInvalidRequest().WithDescription("A registered client is required for post-logout redirection")
	}
	if err != nil {
		op.RequestError(w, r, err, nil)
		return
	}
	hint := validated.IDTokenHintClaims
	var member *identity.MemberID
	var factor *identity.FactorID
	if hint != nil {
		registered, err := service.storage.client(r.Context(), validated.ClientID)
		if err != nil || !validHint(hint, validated.ClientID) {
			op.RequestError(w, r, oidc.ErrInvalidRequest(), nil)
			return
		}
		member, factor, err = subjectKeys(registered.registration.SubjectKind, hint.Subject)
		if err != nil {
			op.RequestError(w, r, oidc.ErrInvalidRequest(), nil)
			return
		}
	}
	if r.Method == http.MethodPost {
		// A top-level GET lets SameSite=Lax cookies identify the current browser
		// session after a cross-site RP form POST.
		http.Redirect(w, r, "/oauth/logout?"+r.Form.Encode(), http.StatusSeeOther)
		return
	}
	sessions, err := service.browserSignIns(r)
	if err != nil {
		op.RequestError(w, r, oidc.ErrServerError(), nil)
		return
	}
	var current browserSignIn
	selected := service.selection(r)
	for _, s := range sessions {
		if s.hash == selected.hash {
			current = s
		}
		if hint != nil {
			// A browser session can back several clients and Members. An RP
			// association survives grant cleanup. A plain sid needs a matching grant.
			var matches bool
			err := service.store.Database().QueryRow(r.Context(), `SELECT EXISTS (
     SELECT 1 FROM oidc_logout_sessions WHERE session_id=$1 AND client_id=$2 AND subject=$3 AND sid=$4)
     OR EXISTS (SELECT 1 FROM oidc_grants WHERE session_id=$1 AND session_id=$4 AND client_id=$2
       AND COALESCE(data->>'rpSessionId','')=''
       AND (member_id=$5 OR (member_id IS NULL AND authentication_factor_id=$6)))`,
				identity.ParseRuntimeUUID(s.id), identity.ParseKey[identity.OIDCApplication](validated.ClientID),
				hint.Subject, identity.ParseRuntimeUUID(hint.SessionID), member, factor).Scan(&matches)
			if err != nil {
				op.RequestError(w, r, oidc.ErrServerError(), nil)
				return
			}
			if matches {
				service.completeLogout(w, r, s.id, s.hash, validated.RedirectURI)
				return
			}
		}
	}
	service.reviewLogout(w, r, current, validated.RedirectURI, false, "")
}

func (service *Service) reviewLogout(w http.ResponseWriter, r *http.Request, session browserSignIn, redirectURI string, fromChooser bool, org string) {
	var targets []browserSignIn
	if session.id != "" {
		targets = []browserSignIn{session}
	}
	service.renderLogoutReview(w, r, logoutConfirmation{FromChooser: fromChooser, SessionID: session.id, SessionHash: session.hash, RedirectURI: redirectURI}, targets, org)
}

func (service *Service) renderLogoutReview(w http.ResponseWriter, r *http.Request, confirmation logoutConfirmation, targets []browserSignIn, org string) {
	var impact *logoutImpact
	var err error
	if len(targets) > 0 {
		impact, err = service.logoutImpact(r, targets, org, confirmation.Scope)
		if err != nil {
			http.Error(w, "Sign-out temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
	}
	confirmation.BrowserHash = config.SecretHash(accountBrowser(r))
	confirmation.ExpiresAt = service.now().Add(10 * time.Minute)
	data, err := json.Marshal(confirmation)
	if err != nil {
		op.RequestError(w, r, oidc.ErrServerError(), nil)
		return
	}
	sealed, err := service.protocol.Crypto().Encrypt("logout:" + string(data))
	if err != nil {
		op.RequestError(w, r, oidc.ErrServerError(), nil)
		return
	}
	nonce := config.RandomSecret()
	formTargets := "'self'"
	if target, err := url.Parse(confirmation.RedirectURI); err == nil && target.Host != "" {
		formTargets += " " + target.Scheme + "://" + target.Host
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'nonce-"+nonce+"'; form-action "+formTargets+"; base-uri 'none'; frame-ancestors 'none'")
	writeHTMLPage(w, logoutPage, logoutPageData{Impact: impact, Request: sealed, Nonce: nonce, Footer: service.configuration.Footer.Items})
}

func (service *Service) logoutResult(w http.ResponseWriter, message string) {
	if len(service.configuration.Footer.Items) == 0 {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(message + " You may close this page.\n"))
		return
	}
	nonce := config.RandomSecret()
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'nonce-"+nonce+"'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'")
	writeHTMLPage(w, logoutPage, logoutPageData{Nonce: nonce, Result: message, Footer: service.configuration.Footer.Items})
}

func (service *Service) confirmLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" || r.Header.Get("Origin") != service.configuration.Issuer {
		http.Error(w, "Invalid logout confirmation", http.StatusForbidden)
		return
	}
	data, err := service.protocol.Crypto().Decrypt(r.PostForm.Get("request"))
	var confirmation logoutConfirmation
	if err != nil || !strings.HasPrefix(data, "logout:") || json.Unmarshal([]byte(strings.TrimPrefix(data, "logout:")), &confirmation) != nil || !confirmation.ExpiresAt.After(service.now()) || !sameSecret(confirmation.BrowserHash, config.SecretHash(accountBrowser(r))) {
		http.Error(w, "Invalid or expired logout confirmation. Start a new logout request.", http.StatusForbidden)
		return
	}
	var sessionHash string
	if confirmation.SessionID != "" {
		sessions, err := service.browserSignIns(r)
		if err != nil {
			http.Error(w, "Sign-out temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
		for _, s := range sessions {
			if s.id == confirmation.SessionID {
				sessionHash = s.hash
				break
			}
		}
	}
	if confirmation.SessionID != "" && (sessionHash == "" || !sameSecret(confirmation.SessionHash, sessionHash)) {
		http.Error(w, "This sign-in is no longer available.", http.StatusForbidden)
		return
	}
	switch r.PostForm.Get("action") {
	case "confirm":
		if confirmation.Scope != nil {
			service.confirmBrowserLogout(w, r, *confirmation.Scope)
			return
		}
		service.completeLogout(w, r, confirmation.SessionID, sessionHash, confirmation.RedirectURI)
	case "cancel":
		if confirmation.FromChooser {
			http.Redirect(w, r, confirmation.RedirectURI, http.StatusSeeOther)
			return
		}
		service.logoutResult(w, "Sign-out cancelled.")
	default:
		http.Error(w, "Invalid logout action", http.StatusBadRequest)
	}
}

func (service *Service) completeLogout(w http.ResponseWriter, r *http.Request, sessionID, sessionHash, redirectURI string) {
	if sessionID != "" {
		if err := service.storage.endSession(r.Context(), sessionID, sessionHash); err != nil {
			op.RequestError(w, r, err, nil)
			return
		}
	}
	if secret := service.browserProof(r).direct[sessionHash]; secret != "" {
		service.forgetSignIn(w, r, secret)
	} else if sessionHash != "" && sessionHash == service.selection(r).hash {
		service.cookie(w, "session", "", -time.Second)
	}
	http.Redirect(w, r, redirectURI, http.StatusFound)
}
