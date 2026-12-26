package oidcprovider

import (
	"context"
	"encoding/json"
	"errors"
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

// Keep the renewal cookies and response writer in this request only. An
// issuance rollback must not update a cookie or the server's idle deadline.
type browserUse struct {
	w       http.ResponseWriter
	r       *http.Request
	cookies map[string]string
	expires time.Time
}

func (service *Service) renewBrowserSignIn(ctx context.Context, tx pgx.Tx, request *authorizationRequest, use *browserUse) error {
	var hash, memberID string
	var expires time.Time
	var absolute *time.Time
	id := identity.ParseRuntimeUUID(request.SessionID)
	err := tx.QueryRow(ctx, `SELECT secret_hash,account_member_id,expires_at,nullif(absolute_expires_at,'infinity')
 FROM authentication_sessions WHERE id=$1 AND revoked_at IS NULL
 AND ($2::uuid IS NULL OR NOT $2=ANY(browser_signed_out_members)) FOR UPDATE`, id, identity.OptionalKey[identity.Member](request.MemberID)).Scan(&hash, identity.ScanOptionalKey[identity.Member](&memberID), &expires, &absolute)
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
	if p.legacyHash == hash {
		// Silent authorization can renew a legacy sign-in before the browser
		// visits the login page that normally imports it.
		if len(held) == 0 {
			value := config.RandomSecret()
			if _, err := tx.Exec(ctx, "INSERT INTO browser_sign_ins(inventory_hash,session_id,expires_at) VALUES($1,$2,$3)", config.SecretHash(value), id, next); err != nil {
				return err
			}
			use.cookies[inventorySlot(value)] = value
		}
		use.cookies["session"], err = service.sealSelection(hash, memberID)
		if err != nil {
			return err
		}
	} else if service.selection(use.r).hash == hash {
		use.cookies["session"] = service.cookieValue(use.r, "session")
	}
	if secret != "" && service.cookieValue(use.r, signInSlot(secret)) == secret {
		use.cookies[signInSlot(secret)] = secret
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
	legacyHash          string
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
		p.legacyHash = config.SecretHash(secret)
		p.direct[p.legacyHash] = secret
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
 SELECT s.id,s.secret_hash,s.verification,s.account_member_id,s.browser_signed_out_members,s.sign_in_order,least(s.expires_at,s.absolute_expires_at,h.deadline) AS expiry
 FROM authentication_sessions s JOIN (SELECT id,max(deadline) AS deadline FROM held GROUP BY id) h USING(id)
 WHERE s.revoked_at IS NULL AND s.expires_at>$3 AND s.absolute_expires_at>$3
) `

type browserInventory struct {
	selection      string
	selectedExpiry *time.Time
	secret         string
	expires        *time.Time
	replaces       []string
}

// Never append a newly verified session to an older credential. The previous
// snapshot remains usable if the response does not reach the browser.
func (service *Service) issueInventory(r *http.Request, db accountQueryer, p browserProof, added string, personal bool) (browserInventory, error) {
	hashes := slices.Collect(maps.Keys(p.direct))
	var addedHash string
	if added != "" {
		addedHash = config.SecretHash(added)
		hashes = append(hashes, addedHash)
	}
	next := browserInventory{secret: config.RandomSecret(), replaces: p.slots}
	current := service.selection(r)
	// Select a new verification only for the first sign-in or a recheck of
	// the same Member. Otherwise migrate only a live raw default, preserving
	// its own deadline even if another sign-in lasts longer.
	var selected browserSelection
	err := db.QueryRow(r.Context(), liveBrowserSessions+`, saved AS (
 INSERT INTO browser_sign_ins(inventory_hash,session_id,expires_at)
 SELECT $4,id,expiry FROM live RETURNING expires_at
), snapshot AS (
 SELECT max(expires_at) AS deadline, count(*)=1 OR EXISTS(
 SELECT FROM live previous JOIN live fresh ON fresh.account_member_id=coalesce($7,previous.account_member_id)
 JOIN members m ON m.id=fresh.account_member_id
 WHERE previous.secret_hash=$5 AND fresh.secret_hash=$6 AND fresh.sign_in_order>=m.sign_in_floor
 AND ($8 OR previous.sign_in_order<m.sign_in_floor)
 ) AS activate FROM saved
) SELECT snapshot.deadline,coalesce(s.secret_hash,''),s.account_member_id,s.expiry
 FROM snapshot LEFT JOIN live s ON s.secret_hash=CASE WHEN activate AND $6<>'' THEN $6 ELSE $9 END`,
		hashes, slices.Collect(maps.Keys(p.inventories)), service.now(), config.SecretHash(next.secret),
		current.hash, addedHash, identity.OptionalKey[identity.Member](current.memberID), personal, p.legacyHash).Scan(
		&next.expires, &selected.hash, identity.ScanOptionalKey[identity.Member](&selected.memberID), &next.selectedExpiry)
	if err == nil && next.selectedExpiry != nil {
		next.selection, err = service.sealSelection(selected.hash, selected.memberID)
	}
	return next, err
}

var errAccountChanged = errors.New("The account changed. Return to Accounts and verify the same Member.")

// Check the actual binding inside the transaction that issued the new
// credential. A different Member must not be added by a reauthentication.
func (service *Service) verifiedInventory(r *http.Request, tx pgx.Tx, request *authorizationRequest, secret string) (browserInventory, error) {
	if target := request.SelectedMemberID; request.ClientID == "" && target != "" {
		current, err := service.accountSession(r, tx, false)
		if err != nil || current.memberID != target {
			return browserInventory{}, errAccountChanged
		}
		var matches bool
		err = tx.QueryRow(r.Context(), "SELECT account_member_id IS NOT DISTINCT FROM $2 FROM authentication_sessions WHERE secret_hash=$1",
			config.SecretHash(secret), identity.ParseKey[identity.Member](target)).Scan(&matches)
		if err != nil {
			return browserInventory{}, err
		}
		if !matches {
			return browserInventory{}, errAccountChanged
		}
	}
	return service.issueInventory(r, tx, service.browserProof(r), secret, request.ClientID == "")
}

func (service *Service) publishInventory(w http.ResponseWriter, next browserInventory) {
	if next.expires != nil {
		service.cookie(w, inventorySlot(next.secret), next.secret, next.expires.Sub(service.now()))
	}
	for _, slot := range next.replaces {
		service.cookie(w, slot, "", -time.Second)
	}
	if next.selectedExpiry != nil {
		service.cookie(w, "session", next.selection, next.selectedExpiry.Sub(service.now()))
	}
}

type browserSignIn struct {
	scoped   bool
	memberID string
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
 SELECT id,secret_hash,verification,expiry,account_member_id,cardinality(browser_signed_out_members)>0 FROM live
 ORDER BY (verification->>'authenticatedAt')::timestamptz DESC,id`, slices.Collect(maps.Keys(p.direct)), slices.Collect(maps.Keys(p.inventories)), service.now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sessions []browserSignIn
	for rows.Next() {
		var s browserSignIn
		var data []byte
		if err := rows.Scan(&s.id, &s.hash, &data, &s.expires, identity.ScanOptionalKey[identity.Member](&s.memberID), &s.scoped); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(data, &s.verified); err != nil {
			return nil, err
		}
		sessions = append(sessions, s)
	}
	return sessions, rows.Err()
}

// A selection only points into the presented browser inventory. A copied
// selection cannot authenticate without its matching sign-in.
type browserSelection struct {
	hash, memberID string
}

func (service *Service) selection(r *http.Request) browserSelection {
	value := service.cookieValue(r, "session")
	if len(value) == 43 {
		return browserSelection{hash: config.SecretHash(value)}
	}
	sealed, ok := strings.CutPrefix(value, "selected.")
	if !ok {
		return browserSelection{}
	}
	plain, err := service.protocol.Crypto().Decrypt(sealed)
	data, ok := strings.CutPrefix(plain, "account:")
	if err != nil || !ok {
		return browserSelection{}
	}
	hash, member, ok := strings.Cut(data, ":")
	if !ok {
		return browserSelection{}
	}
	return browserSelection{hash, member}
}

func (service *Service) sealSelection(hash, memberID string) (string, error) {
	sealed, err := service.protocol.Crypto().Encrypt("account:" + hash + ":" + memberID)
	if err != nil {
		return "", err
	}
	return "selected." + sealed, nil
}

func (service *Service) selectAccount(w http.ResponseWriter, r *http.Request, option signInOption) {
	s := option.session
	actor := accountSession{id: s.id, verified: s.verified, memberID: option.member.ID}
	if _, _, err := service.accountMember(r, actor, option.member.ID); err != nil {
		service.loginFailure(w, http.StatusForbidden, "This account is no longer available.")
		return
	}
	selection, err := service.sealSelection(s.hash, option.member.ID)
	if err != nil {
		service.loginFailure(w, http.StatusServiceUnavailable, "Account switching temporarily unavailable")
		return
	}
	service.cookie(w, "session", selection, s.expires.Sub(service.now()))
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (service *Service) personalOptions(r *http.Request, csrf string) ([]signInOption, error) {
	sessions, err := service.browserSignIns(r)
	if err != nil {
		return nil, err
	}
	var options []signInOption
	for _, s := range sessions {
		members, err := service.store.SessionMembers(r.Context(), s.verified.Factor.ID, s.id)
		if err != nil {
			return nil, err
		}
		// A factor-only sign-in can still be ended without a Member binding.
		if len(members) == 0 && (!s.scoped || s.verified.Factor.Type == "phone") {
			members = []identity.Member{{}}
		}
		for _, member := range members {
			options = append(options, signInOption{s, member, s.choiceKey(csrf, member.ID)})
		}
	}
	return options, nil
}

// Sessions are ordered newest first. Keep each verified factor once per
// Member at this issuer, after checking policy and freshness. Previously
// issued grants and in-flight requests keep their original session IDs.
func distinctMethods(options []signInOption) []signInOption {
	type pair struct{ member, factor string }
	seen := map[pair]bool{}
	return slices.DeleteFunc(options, func(o signInOption) bool {
		key := pair{o.member.ID, o.session.verified.Factor.ID}
		if seen[key] {
			return true
		}
		seen[key] = true
		return false
	})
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
	return distinctMethods(options), nil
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
	service.loginRecovery(w, http.StatusForbidden, requestLoginURL(request))
}
