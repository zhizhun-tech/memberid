package oidcprovider

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

// The current account cookie remains the default for self-service. Each
// verification also has its own cookie so parallel callbacks cannot overwrite
// one another. Only successful authorization renews the selected slot.
const maxBrowserSignIns = 12

type browserUseKey struct{}

// Keep the selected secret and response writer in this request only. An
// issuance rollback must not update a cookie or the server's idle deadline.
type browserUse struct {
	w       http.ResponseWriter
	r       *http.Request
	secret  string
	expires time.Time
}

func (service *Service) renewBrowserSignIn(ctx context.Context, tx pgx.Tx, request *authorizationRequest, use *browserUse) error {
	var hash string
	var expires time.Time
	var absolute *time.Time
	id := identity.ParseRuntimeUUID(request.SessionID)
	err := tx.QueryRow(ctx, `SELECT secret_hash,expires_at,nullif(absolute_expires_at,'infinity')
 FROM authentication_sessions WHERE id=$1 AND revoked_at IS NULL FOR UPDATE`, id).Scan(&hash, &expires, &absolute)
	if err != nil {
		return err
	}
	now := service.now()
	if !expires.After(now) || absolute != nil && !absolute.After(now) {
		return identity.ErrIneligible
	}
	// All pre-upgrade rows have a real upper bound. Keep both of their
	// previously issued deadlines, including a shorter browser expiry.
	if absolute != nil {
		if request.SAML == nil {
			request.AbsoluteExpiry = minimum(request.AbsoluteExpiry, *absolute)
		}
		return nil
	}
	if use == nil || request.Fresh {
		return nil
	}
	secret := service.signInSecrets(use.r)[hash]
	if secret == "" {
		return nil
	}
	next := now.Add(service.browserSSOLifetime)
	if !next.After(expires) {
		return nil
	}
	if _, err := tx.Exec(ctx, "UPDATE authentication_sessions SET expires_at=$2 WHERE id=$1", id, next); err != nil {
		return err
	}
	use.secret, use.expires = secret, next
	return nil
}

func (use *browserUse) commit(service *Service) {
	if use == nil || use.secret == "" {
		return
	}
	lifetime := use.expires.Sub(service.now())
	if lifetime < time.Second {
		return
	}
	service.cookie(use.w, signInSlot(use.secret), use.secret, lifetime)
	if service.cookieValue(use.r, "session") == use.secret {
		service.cookie(use.w, "session", use.secret, lifetime)
	}
}

func signInSlot(secret string) string {
	return "signin_" + config.SecretHash("slot:" + secret)[:24]
}

func (service *Service) rememberSignIn(w http.ResponseWriter, r *http.Request, secret string, expires time.Time) {
	// Preserve a pre-chooser session on the first subsequent authentication.
	if old := service.cookieValue(r, "session"); len(old) == 43 && service.cookieValue(r, signInSlot(old)) == "" {
		if sessions, err := service.browserSignIns(r); err == nil {
			for _, s := range sessions {
				if s.secret == old {
					service.cookie(w, signInSlot(old), old, s.expires.Sub(service.now()))
				}
			}
		}
	}
	lifetime := expires.Sub(service.now())
	service.cookie(w, signInSlot(secret), secret, lifetime)
	service.cookie(w, "session", secret, lifetime)
}

func (service *Service) signInSecrets(r *http.Request) map[string]string {
	secrets := map[string]string{}
	if secret := service.cookieValue(r, "session"); len(secret) == 43 {
		secrets[config.SecretHash(secret)] = secret
	}
	for _, c := range r.Cookies() {
		if strings.HasPrefix(c.Name, service.cookieName("signin_")) && len(c.Value) == 43 && c.Name == service.cookieName(signInSlot(c.Value)) && len(r.CookiesNamed(c.Name)) == 1 {
			secrets[config.SecretHash(c.Value)] = c.Value
		}
	}
	return secrets
}

type browserSignIn struct {
	id, secret string
	expires    time.Time
	verified   identity.Verification
}

func (service *Service) browserSignIns(r *http.Request) ([]browserSignIn, error) {
	secrets := service.signInSecrets(r)
	if len(secrets) == 0 {
		return nil, nil
	}
	hashes := make([]string, 0, len(secrets))
	for hash := range secrets {
		hashes = append(hashes, hash)
	}
	rows, err := service.store.Database().Query(r.Context(), `SELECT id,secret_hash,verification,least(expires_at,absolute_expires_at)
 FROM authentication_sessions WHERE secret_hash=ANY($1) AND revoked_at IS NULL AND expires_at>$2 AND absolute_expires_at>$2
 ORDER BY (verification->>'authenticatedAt')::timestamptz DESC,id`, hashes, service.now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sessions []browserSignIn
	for rows.Next() {
		var s browserSignIn
		var hash string
		var data []byte
		if err := rows.Scan(&s.id, &hash, &data, &s.expires); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(data, &s.verified); err != nil {
			return nil, err
		}
		s.secret = secrets[hash]
		sessions = append(sessions, s)
	}
	return sessions, rows.Err()
}

func (service *Service) canAddSignIn(w http.ResponseWriter, r *http.Request) bool {
	if len(service.signInSecrets(r)) < maxBrowserSignIns {
		return true
	}
	sessions, err := service.browserSignIns(r)
	if err != nil {
		http.Error(w, "Login temporarily unavailable", http.StatusServiceUnavailable)
		return false
	}
	if len(sessions) >= maxBrowserSignIns {
		http.Error(w, "Sign out of one account in this browser before adding another.", http.StatusConflict)
		return false
	}
	return true
}

type signInOption struct {
	session browserSignIn
	member  identity.Member
	key     string
}

func (s browserSignIn) choiceKey(csrf, memberID string) string {
	return config.SecretHash(csrf + ":" + s.id + ":" + memberID)
}

func (service *Service) signInOptions(r *http.Request, request *authorizationRequest, client loginPolicy) ([]signInOption, error) {
	if request.Fresh || request.externalPending() || request.phonePending() || slices.Contains(request.prompts(), "login") {
		return nil, nil
	}
	sessions, err := service.browserSignIns(r)
	if err != nil {
		return nil, err
	}
	var options []signInOption
	for _, s := range sessions {
		candidate := *request
		if !service.reuseSignIn(r, &candidate, client, s) {
			continue
		}
		s.verified = *candidate.Verification
		members, err := service.members(r, &candidate, client)
		if err != nil {
			return nil, err
		}
		if client.registration.SubjectKind == "factor" {
			members = []identity.Member{{}}
		}
		for _, m := range members {
			candidate.MemberID = m.ID
			if candidate.HintSubject != "" && candidate.GetSubject() != candidate.HintSubject {
				continue
			}
			// This selector has no authority outside this browser and transaction.
			key := s.choiceKey(request.CSRF, m.ID)
			options = append(options, signInOption{s, m, key})
		}
	}
	return options, nil
}

func (service *Service) chooseSignIn(w http.ResponseWriter, r *http.Request, request *authorizationRequest, client loginPolicy) {
	review := r.PostForm.Has("signOut")
	if request.SessionID != "" || request.Verification != nil || review == r.PostForm.Has("choice") {
		http.Error(w, "Invalid sign-in selection", http.StatusBadRequest)
		return
	}
	options, err := service.signInOptions(r, request, client)
	if err != nil {
		http.Error(w, "Login temporarily unavailable", http.StatusServiceUnavailable)
		return
	}
	for _, option := range options {
		if review {
			if sameSecret(option.key, r.PostForm.Get("signOut")) {
				service.reviewLogout(w, r, option.session, requestLoginURL(request), true, loginOrganizationID(request, client))
				return
			}
			continue
		}
		if !sameSecret(option.key, r.PostForm.Get("choice")) {
			continue
		}
		if option.member.ID != "" && loginOrganizationID(request, client) == "" {
			if err := service.selectLoginOrganization(r.Context(), request, client, option.member.OrganizationID); err != nil {
				break
			}
		}
		request.SessionID, request.SelectedMemberID = option.session.id, option.member.ID
		setVerification(request, option.session.verified)
		if err := service.saveLoginNavigation(r.Context(), request); err != nil {
			http.Error(w, "Login transaction expired", http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, requestLoginURL(request), http.StatusSeeOther)
		return
	}
	http.Error(w, "This sign-in is no longer available. Reopen the login page.", http.StatusForbidden)
}
