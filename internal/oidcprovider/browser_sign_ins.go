package oidcprovider

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

type browserUseKey struct{}

// Keep the selected secret and response writer in this request only. An
// issuance rollback must not update a cookie or the server's idle deadline.
type browserUse struct {
	w       http.ResponseWriter
	r       *http.Request
	cookies map[string]string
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
			request.AbsoluteExpiry = request.cap(*absolute)
		}
		return nil
	}
	if use == nil || request.Fresh {
		return nil
	}
	p := service.browserProof(use.r)
	next := now.Add(service.browserSSOLifetime)
	if !next.After(expires) {
		return nil
	}
	rows, err := tx.Query(ctx, `UPDATE browser_sign_ins SET expires_at=$1
 WHERE session_id=$2 AND inventory_hash=ANY($3) AND expires_at>$4 RETURNING inventory_hash`, next, id, slices.Collect(maps.Keys(p.inventories)), now)
	if err != nil {
		return err
	}
	held, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	secret := p.direct[hash]
	if secret == "" && len(held) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, "UPDATE authentication_sessions SET expires_at=$2 WHERE id=$1", id, next); err != nil {
		return err
	}
	use.cookies = make(map[string]string)
	for _, h := range held {
		value := p.inventories[h]
		use.cookies[inventorySlot(value)] = value
	}
	if secret != "" {
		if service.cookieValue(use.r, "session") == secret {
			use.cookies["session"] = secret
		}
		if service.cookieValue(use.r, signInSlot(secret)) == secret {
			use.cookies[signInSlot(secret)] = secret
		}
	}
	use.expires = next
	return nil
}

func (use *browserUse) commit(service *Service) {
	if use == nil {
		return
	}
	lifetime := use.expires.Sub(service.now())
	if lifetime < time.Second {
		return
	}
	for slot, secret := range use.cookies {
		service.cookie(use.w, slot, secret, lifetime)
	}
}

type browserProof struct {
	direct, inventories map[string]string
	slots               []string
}

func signInSlot(secret string) string {
	return "signin_" + config.SecretHash("slot:" + secret)[:24]
}

// Distinct names allow callbacks started with the same cookies to finish
// in either order. The next login page consolidates the presented snapshots.
func inventorySlot(secret string) string {
	return "signin_set_" + config.SecretHash("inventory:" + secret)[:24]
}

func (service *Service) browserProof(r *http.Request) browserProof {
	p := browserProof{direct: map[string]string{}, inventories: map[string]string{}}
	if secret := service.cookieValue(r, "session"); len(secret) == 43 {
		p.direct[config.SecretHash(secret)] = secret
	}
	for _, c := range r.Cookies() {
		if !strings.HasPrefix(c.Name, service.cookieName("signin_")) || len(c.Value) != 43 || len(r.CookiesNamed(c.Name)) != 1 {
			continue
		}
		switch c.Name {
		case service.cookieName(signInSlot(c.Value)):
			p.direct[config.SecretHash(c.Value)] = c.Value
			p.slots = append(p.slots, signInSlot(c.Value))
		case service.cookieName(inventorySlot(c.Value)):
			p.inventories[config.SecretHash(c.Value)] = c.Value
			p.slots = append(p.slots, inventorySlot(c.Value))
		}
	}
	return p
}

const liveBrowserSessions = `WITH held AS (
 SELECT id,expires_at AS deadline FROM authentication_sessions WHERE secret_hash=ANY($1)
 UNION ALL
 SELECT session_id,expires_at FROM browser_sign_ins WHERE inventory_hash=ANY($2) AND expires_at>$3
), live AS (
 SELECT s.id,s.secret_hash,s.verification,least(s.expires_at,s.absolute_expires_at,h.deadline) AS expiry
 FROM authentication_sessions s JOIN (SELECT id,max(deadline) AS deadline FROM held GROUP BY id) h USING(id)
 WHERE s.revoked_at IS NULL AND s.expires_at>$3 AND s.absolute_expires_at>$3
) `

type browserInventory struct {
	secret   string
	expires  *time.Time
	replaces []string
}

// Never append a newly verified session to an older credential. The previous
// snapshot remains usable if the response does not reach the browser.
func (service *Service) issueInventory(r *http.Request, db accountQueryer, p browserProof, added string) (browserInventory, error) {
	hashes := slices.Collect(maps.Keys(p.direct))
	if added != "" {
		hashes = append(hashes, config.SecretHash(added))
	}
	next := browserInventory{secret: config.RandomSecret(), replaces: p.slots}
	err := db.QueryRow(r.Context(), liveBrowserSessions+`, saved AS (
 INSERT INTO browser_sign_ins(inventory_hash,session_id,expires_at)
 SELECT $4,id,expiry FROM live RETURNING expires_at
) SELECT max(expires_at) FROM saved`, hashes, slices.Collect(maps.Keys(p.inventories)), service.now(), config.SecretHash(next.secret)).Scan(&next.expires)
	return next, err
}

func (service *Service) publishInventory(w http.ResponseWriter, next browserInventory) {
	if next.expires != nil {
		service.cookie(w, inventorySlot(next.secret), next.secret, next.expires.Sub(service.now()))
	}
	for _, slot := range next.replaces {
		service.cookie(w, slot, "", -time.Second)
	}
}

func (service *Service) rememberSignIn(w http.ResponseWriter, secret string, expires time.Time, next browserInventory) {
	service.publishInventory(w, next)
	service.cookie(w, "session", secret, expires.Sub(service.now()))
}

type browserSignIn struct {
	id, hash string
	expires  time.Time
	verified identity.Verification
}

func (service *Service) browserSignIns(r *http.Request) ([]browserSignIn, error) {
	p := service.browserProof(r)
	if len(p.direct)+len(p.inventories) == 0 {
		return nil, nil
	}
	rows, err := service.store.Database().Query(r.Context(), liveBrowserSessions+`
 SELECT id,secret_hash,verification,expiry FROM live
 ORDER BY (verification->>'authenticatedAt')::timestamptz DESC,id`, slices.Collect(maps.Keys(p.direct)), slices.Collect(maps.Keys(p.inventories)), service.now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sessions []browserSignIn
	for rows.Next() {
		var s browserSignIn
		var data []byte
		if err := rows.Scan(&s.id, &s.hash, &data, &s.expires); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(data, &s.verified); err != nil {
			return nil, err
		}
		sessions = append(sessions, s)
	}
	return sessions, rows.Err()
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
			service.loginRecovery(w, http.StatusBadRequest, "/login")
			return
		}
		http.Redirect(w, r, requestLoginURL(request), http.StatusSeeOther)
		return
	}
	http.Error(w, "This sign-in is no longer available. Reopen the login page.", http.StatusForbidden)
}
