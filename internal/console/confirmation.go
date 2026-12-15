package console

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/consolestate"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/management"
	"github.com/zhizhun-tech/memberid/internal/managementapi"
	"golang.org/x/oauth2"
)

const confirmationPrefix = "confirm."

type mutationResponse struct {
	http.ResponseWriter
	service    *Service
	request    *http.Request
	session    session
	actionHash []byte
}

func (s *Service) serveMutation(w http.ResponseWriter, r *http.Request, v session) {
	// ServeHTTP has already bounded the body and verified Origin and CSRF.
	// Use a keyed digest so a stored challenge cannot test guesses of a secret.
	body, err := io.ReadAll(r.Body)
	if err != nil {
		managementapi.Problem(w, 400, "invalid_request")
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	mac := hmac.New(sha256.New, []byte(v.secret))
	mac.Write([]byte(r.Method + "\x00" + r.URL.RequestURI() + "\x00"))
	mac.Write([]byte(r.Header.Get(management.ImpactHeader) + "\x00"))
	mac.Write(body)
	digest := mac.Sum(nil)

	if values := r.Header.Values("X-Console-Confirmation"); len(values) != 0 {
		if len(values) != 1 || !validConfirmationState(values[0]) {
			managementapi.Problem(w, 400, "invalid_request")
			return
		}
		v.confirmationHash = config.SecretHash(values[0])
		err = s.sessions.ConsumeConfirmation(r.Context(), v.confirmationHash, config.SecretHash(v.secret), digest)
		if errors.Is(err, consolestate.ErrInvalidLogin) {
			managementapi.Problem(w, 409, "confirmation_invalid")
			return
		}
		if err != nil {
			managementapi.Problem(w, 503, "login_unavailable")
			return
		}
	}
	r = r.WithContext(context.WithValue(r.Context(), sessionKey{}, v))
	s.routes.ServeHTTP(&mutationResponse{w, s, r, v, digest}, r)
}

// RequestAuthentication is invoked only after management authorization has
// denied a protected operation for lack of recent authentication.
func (m *mutationResponse) RequestAuthentication() {
	v, s, r := m.session, m.service, m.request
	if v.confirmationHash != "" {
		managementapi.Problem(m, 409, "confirmation_invalid")
		return
	}
	actor, err := s.management.ConsoleActor(r.Context(), v.principal())
	if err != nil {
		managementapi.Respond(m, nil, err)
		return
	}
	// The existing opaque session binds this login to its browser. Unlike a
	// normal sign-in, two tabs can each authenticate without sharing a login cookie.
	state := confirmationPrefix + config.RandomSecret()
	login := consolestate.Login{ReturnTo: "/", SourceSessionHash: config.SecretHash(v.secret)}
	address, err := s.authorizationURL(r, login, state, v.secret, identity.ManagementFreshness,
		oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("login_hint", v.memberID))
	if err == nil {
		err = s.sessions.BeginConfirmation(r.Context(), state, login.SourceSessionHash, actor.OrganizationID, m.actionHash)
	}
	if err != nil {
		managementapi.Problem(m, 503, "login_unavailable")
		return
	}
	m.Header().Set("Content-Type", "application/json")
	m.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(m).Encode(map[string]string{"error": "recent_authentication_required", "authorizationUrl": address, "state": state})
}

func validConfirmationState(state string) bool {
	return strings.HasPrefix(state, confirmationPrefix) && len(state) == len(confirmationPrefix)+43
}

func (s *Service) finishConfirmation(w http.ResponseWriter, r *http.Request, login consolestate.Login, q url.Values) {
	state := q.Get("state")
	result := "failed"
	if !q.Has("error") && q.Get("code") != "" && s.verifyConfirmation(r, login, state, q.Get("code")) == nil {
		result = "verified"
	}
	// Signal only the initiating tab. The callback never executes a mutation.
	http.Redirect(w, r, "/auth/confirmation#"+result+"."+state, http.StatusSeeOther)
}

func (s *Service) verifyConfirmation(r *http.Request, login consolestate.Login, state, code string) error {
	v, err := s.session(r)
	if err != nil || config.SecretHash(v.secret) != login.SourceSessionHash {
		return consolestate.ErrInvalidLogin
	}
	actor, err := s.management.ConsoleActor(r.Context(), v.principal())
	if err != nil {
		return err
	}
	claims, grantID, err := s.exchange(r.Context(), login, code)
	if err != nil || claims.Subject != actor.MemberID || claims.Claims["org_id"] != actor.OrganizationID {
		return consolestate.ErrInvalidLogin
	}
	if _, err := s.management.Actor(r.Context(), claims.Subject, grantID); err != nil {
		return err
	}
	return s.sessions.VerifyConfirmation(r.Context(), state, login.SourceSessionHash, actor.OrganizationID, grantID, claims.AuthTime.AsTime())
}

func (s *Service) cancelConfirmation(w http.ResponseWriter, r *http.Request) {
	var input struct {
		State string `json:"state"`
	}
	if !management.DecodeRequest(w, r, &input) {
		return
	}
	if !validConfirmationState(input.State) {
		managementapi.Problem(w, 400, "invalid_request")
		return
	}
	v := r.Context().Value(sessionKey{}).(session)
	err := s.sessions.CancelConfirmation(r.Context(), input.State, config.SecretHash(v.secret))
	managementapi.Respond(w, map[string]bool{"cancelled": true}, err)
}
