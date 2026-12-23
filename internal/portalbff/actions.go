package portalbff

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"time"

	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
	"github.com/zhizhun-tech/memberid/internal/portalstore"
)

const (
	actionCookie = "__Host-memberid-action-"
	switchMember = "switch"
	linkAccount  = "account"
	verifyWrite  = "verify"
)

var actionState = regexp.MustCompile(`^action\.[A-Z2-7]{26,64}$`)

func validAction(state string) bool { return actionState.MatchString(state) }

// Keep even the OIDC state out of the clean handoff URL.
func actionReference(state string) string {
	digest := sha256.Sum256([]byte(state))
	return "action." + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(digest[:])
}

// The Strict session cookie stays home on a cross-site redirect. Each tab
// gets a short-lived Lax correlation value which authenticates no API call.
// Only the initiating session can reproduce that value for completion.
func actionBinding(r *http.Request, state string) string {
	mac := hmac.New(sha256.New, []byte(readCookie(r, sessionCookie)))
	mac.Write([]byte(state))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func respond(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(data)
}

// Require one exact key, including case, and reject duplicates and null.
func field(w http.ResponseWriter, r *http.Request, name string, value any) bool {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 || r.URL.RawQuery != "" {
		return false
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	match := func(expected any) bool { got, err := d.Token(); return err == nil && got == expected }
	if !match(json.Delim('{')) || !match(name) || d.Decode(&value) != nil || value == nil || !match(json.Delim('}')) {
		return false
	}
	_, err = d.Token()
	return err == io.EOF
}

func (s *Service) identities(w http.ResponseWriter, r *http.Request) {
	q, ok := query(r, "after")
	if !ok || q.Has("after") && !validID(q.Get("after")) || r.ContentLength != 0 {
		problem(w, 400, "invalid_request")
		return
	}
	id := w.Header().Get("X-Request-ID")
	session, _, err := s.live(r, id, false, false)
	if err != nil {
		failure(w, err)
		return
	}
	params := &api.ListEligibleIdentitiesParams{XRequestID: &id}
	if q.Has("after") {
		after := q.Get("after")
		params.After = &after
	}
	page, err := s.sdk.ListEligibleIdentitiesWithResponse(context.WithValue(r.Context(), accessKey{}, session.Access), params)
	if err != nil {
		failure(w, err)
		return
	}
	if page.JSON200 == nil || page.JSON200.Items == nil {
		problem(w, 503, "unavailable")
		return
	}
	respond(w, page.JSON200)
}

func (s *Service) switchIdentity(w http.ResponseWriter, r *http.Request) {
	var target string
	if !field(w, r, "memberId", &target) || !validID(target) {
		problem(w, 400, "invalid_request")
		return
	}
	session, _, err := s.live(r, w.Header().Get("X-Request-ID"), true, false)
	if err != nil {
		failure(w, err)
		return
	}
	if target != session.Subject {
		for candidate, err := range s.sdk.EligibleIdentities(context.WithValue(r.Context(), accessKey{}, session.Access), 50) {
			if err != nil {
				failure(w, err)
				return
			}
			if candidate.MemberID == target {
				s.startAction(w, r, portalstore.Login{Action: switchMember, TargetMemberID: target, TargetOrganizationID: candidate.OrganizationID})
				return
			}
		}
	}
	problem(w, 403, "ineligible_identity")
}

func (s *Service) accountLink(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || r.ContentLength != 0 {
		problem(w, 400, "invalid_request")
		return
	}
	session, _, err := s.live(r, w.Header().Get("X-Request-ID"), true, false)
	if err != nil {
		failure(w, err)
		return
	}
	s.startAction(w, r, portalstore.Login{Action: linkAccount, TargetMemberID: session.Subject, TargetOrganizationID: session.OrganizationID})
}

func (s *Service) startAction(w http.ResponseWriter, r *http.Request, login portalstore.Login) {
	target, err := s.begin(w, r, login)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, map[string]string{"authorizationUrl": target})
}

func (s *Service) actionCallback(w http.ResponseWriter, r *http.Request, q url.Values) {
	state := q.Get("state")
	name := actionCookie + state
	browser := readCookie(r, name)
	code := q.Get("code")
	if q.Has("error") || q.Has("iss") && q.Get("iss") != s.Issuer {
		code = ""
	}
	ref := actionReference(state)
	if browser == "" || s.store.StageAction(r.Context(), ref, browser, code) != nil {
		http.Redirect(w, r, "/?loginError=invalid_login", http.StatusSeeOther)
		return
	}
	s.cookie(w, name, "")
	if code == "" {
		http.Redirect(w, r, "/?loginError=action_failed", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/#finish="+ref, http.StatusSeeOther)
}

func (s *Service) complete(w http.ResponseWriter, r *http.Request) {
	var state string
	if !field(w, r, "state", &state) || !validAction(state) {
		problem(w, 400, "invalid_request")
		return
	}
	source, _, err := s.live(r, w.Header().Get("X-Request-ID"), true, false)
	if err != nil {
		failure(w, err)
		return
	}
	login, err := s.store.TakeAction(r.Context(), state, actionBinding(r, state))
	if err != nil && !errors.Is(err, portalstore.ErrLogin) {
		failure(w, err)
		return
	}
	if err != nil || login.Code == "" || login.Action == "" || login.Issuer != s.Issuer || login.ClientID != s.ClientID || login.Callback != s.Origin+callbackPath {
		problem(w, 409, "invalid_action")
		return
	}
	s.exchange(w, r, login, login.Code, &source, func(code string) {
		if code == "unavailable" {
			problem(w, 503, code)
			return
		}
		problem(w, 403, "action_failed")
	})
}

func fresh(started int64, auth, now time.Time) bool {
	return auth.Unix() >= started && !now.Before(auth) && now.Before(auth.Add(5*time.Minute))
}

// Return true only if the new grant has a local owner.
func (s *Service) finishAction(w http.ResponseWriter, r *http.Request, login portalstore.Login, source portalstore.Session, actor portalstore.Identity, tokens portalstore.Tokens, authenticated time.Time, me *api.Administrator) bool {
	if actor.Subject != login.TargetMemberID || actor.OrganizationID != login.TargetOrganizationID {
		problem(w, 403, "action_failed")
		return false
	}
	ctx := r.Context()
	old := readCookie(r, sessionCookie)
	if login.Action == switchMember {
		id := w.Header().Get("X-Request-ID")
		result, err := s.sdk.CheckIdentitySwitchWithResponse(context.WithValue(ctx, accessKey{}, tokens.Access),
			&api.CheckIdentitySwitchParams{XRequestID: &id}, api.SwitchCheck{SourceGrantID: source.GrantID, TargetMemberID: actor.Subject})
		if err != nil {
			failure(w, err)
			return false
		}
		if result.StatusCode() != 204 {
			problem(w, 503, "unavailable")
			return false
		}
		next := rand.Text()
		if err := s.store.SwitchSession(ctx, old, next, actor, tokens, authenticated, sessionLimit(authenticated, me.GrantAbsoluteExpiresAt)); err != nil {
			failure(w, err)
			return false
		}
		s.cookie(w, sessionCookie, next)
		respond(w, map[string]string{"destination": "/"})
		return true
	}
	if actor.Subject != source.Subject || actor.OrganizationID != source.OrganizationID || !me.RecentlyAuthenticated || !fresh(login.StartedAt, authenticated, time.Now()) {
		problem(w, 403, "action_failed")
		return false
	}
	if _, err := s.store.Session(ctx, old); err != nil {
		failure(w, err)
		return false
	}
	if login.Action == verifyWrite {
		review := portalstore.Review{Tokens: tokens, AuthenticatedAt: authenticated}
		if err := s.store.SaveReview(ctx, login.Reference, actionBinding(r, login.Reference), review); err != nil {
			failure(w, err)
			return false
		}
		respond(w, map[string]bool{"verified": true})
		return true
	}
	if login.Action != linkAccount {
		problem(w, 409, "invalid_action")
		return false
	}
	// Personal factor ownership is established by the issuer's account flow.
	respond(w, map[string]string{"destination": s.Issuer + "/account?memberId=" + actor.Subject})
	return false
}
