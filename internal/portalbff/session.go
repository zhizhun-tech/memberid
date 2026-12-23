package portalbff

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/zitadel/oidc/v3/pkg/client"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	oidchttp "github.com/zitadel/oidc/v3/pkg/http"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/zhizhun-tech/memberid/internal/contracts/generated/bff"
	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
	"github.com/zhizhun-tech/memberid/internal/managementsdk"
	"github.com/zhizhun-tech/memberid/internal/portalstore"
)

var (
	errCSRF        = errors.New("session binding mismatch")
	errInput       = errors.New("invalid request")
	errUnavailable = errors.New("upstream unavailable")
)

func problem(w http.ResponseWriter, status int, code string) {
	writeProblem(w, status, code, bff.Problem{})
}

func writeProblem(w http.ResponseWriter, status int, code string, details bff.Problem) {
	id, _ := uuid.Parse(w.Header().Get("X-Request-ID"))
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	details.Status, details.Title, details.Code, details.RequestID = status, http.StatusText(status), code, id
	_ = json.NewEncoder(w).Encode(details)
}

func classify(err error) (int, string) {
	switch {
	case errors.Is(err, errInput):
		return 400, "invalid_request"
	case errors.Is(err, errCSRF):
		return 403, "invalid_csrf"
	case errors.Is(err, portalstore.ErrSession):
		return 401, "sign_in_required"
	case errors.Is(err, portalstore.ErrLogin):
		return 409, "invalid_action"
	}
	if upstream, ok := errors.AsType[*managementsdk.HTTPError](err); ok {
		switch upstream.StatusCode {
		case 400, 422:
			return upstream.StatusCode, "invalid_request"
		case 429:
			return 429, "rate_limited"
		case 401:
			return 401, "sign_in_required"
		case 403:
			return 403, "forbidden"
		case 404:
			return 404, "not_found"
		}
	}
	return 503, "unavailable"
}

func failure(w http.ResponseWriter, err error) {
	status, code := classify(err)
	problem(w, status, code)
}

func (s *Service) me(ctx context.Context, token, requestID string) (*api.Administrator, error) {
	result, err := s.sdk.GetCurrentAdministratorWithResponse(context.WithValue(ctx, accessKey{}, token),
		&api.GetCurrentAdministratorParams{XRequestID: &requestID})
	if err != nil {
		return nil, err
	}
	actor := result.JSON200
	if actor == nil || !validID(actor.MemberID) || !validID(actor.OrganizationID) || !validID(actor.SourceGrantID) ||
		actor.GrantExpiresAt.IsZero() || actor.GrantAbsoluteExpiresAt != nil && actor.GrantExpiresAt.After(*actor.GrantAbsoluteExpiresAt) {
		return nil, errUnavailable
	}
	return actor, nil
}

func sessionLimit(authenticated time.Time, hard *time.Time) time.Time {
	limit := authenticated.Add(portalstore.MaxSessionAge)
	if hard != nil && hard.Before(limit) {
		return *hard
	}
	return limit
}

func (s *Service) local(r *http.Request, bootstrap bool) (string, portalstore.Session, error) {
	secret := readCookie(r, sessionCookie)
	if secret == "" {
		return "", portalstore.Session{}, portalstore.ErrSession
	}
	session, err := s.store.Session(r.Context(), secret)
	if err != nil {
		return "", portalstore.Session{}, err
	}
	if session.Issuer != s.Issuer || session.ClientID != s.ClientID {
		return "", portalstore.Session{}, portalstore.ErrSession
	}
	origin := r.Header.Values("Origin")
	csrf := r.Header.Values("X-CSRF-Token")
	if (r.Method != http.MethodGet || len(origin) != 0) && (len(origin) != 1 || origin[0] != s.Origin) ||
		(!bootstrap || len(csrf) != 0) && (len(csrf) != 1 || subtle.ConstantTimeCompare([]byte(csrf[0]), []byte(session.CSRF)) != 1) {
		return "", portalstore.Session{}, errCSRF
	}
	return secret, session, nil
}

func (s *Service) live(r *http.Request, requestID string, activity, bootstrap bool) (portalstore.Session, *api.Administrator, error) {
	secret, session, err := s.local(r, bootstrap)
	if err != nil {
		return session, nil, err
	}
	ctx := r.Context()
	// local validated the view's CSRF binding when present. A bound read
	// may renew credentials, but only activity advances the idle deadline.
	session, err = s.access(ctx, secret, session, r.Header.Get("X-CSRF-Token") != "")
	if err != nil {
		return session, nil, err
	}
	me, err := s.me(ctx, session.Access, requestID)
	if err != nil {
		return session, nil, err
	}
	if me.MemberID != session.Subject || me.OrganizationID != session.OrganizationID || me.SourceGrantID != session.GrantID {
		return session, nil, portalstore.ErrSession
	}
	if activity {
		if err := s.store.RecordActivity(ctx, secret); err != nil {
			return session, nil, err
		}
	}
	// A successful network call cannot restore a session ended in another tab.
	current, err := s.store.Session(ctx, secret)
	if err != nil {
		return session, nil, err
	}
	if current.Identity != session.Identity || !current.ServerTime.Before(me.GrantExpiresAt) {
		return session, nil, portalstore.ErrSession
	}
	// A concurrent early exchange does not invalidate the bearer we just
	// checked. Never forward a newer, unchecked credential for this request.
	current.Access = session.Access
	if me.GrantExpiresAt.Before(current.ExpiresAt) {
		current.ExpiresAt = me.GrantExpiresAt
	}
	if me.GrantAbsoluteExpiresAt != nil && me.GrantAbsoluteExpiresAt.Before(current.AbsoluteExpiresAt) {
		current.AbsoluteExpiresAt = *me.GrantAbsoluteExpiresAt
	}
	return current, me, nil
}

func (s *Service) session(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || r.ContentLength != 0 {
		problem(w, 400, "invalid_request")
		return
	}
	activity := r.Method == http.MethodPost
	session, actor, err := s.live(r, w.Header().Get("X-Request-ID"), activity, !activity)
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(bff.Session{
		Actor: bff.Actor{MemberID: uuid.MustParse(actor.MemberID), OrganizationID: uuid.MustParse(actor.OrganizationID), DisplayName: actor.DisplayName, Platform: actor.Platform},
		Csrf:  session.CSRF, ServerTime: session.ServerTime, ExpiresAt: session.ExpiresAt, AbsoluteExpiresAt: session.AbsoluteExpiresAt,
	})
}

func (s *Service) protectDocs(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, _, err := s.live(r, w.Header().Get("X-Request-ID"), false, true); err != nil {
			failure(w, err)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Service) logout(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || r.ContentLength != 0 {
		problem(w, 400, "invalid_request")
		return
	}
	secret, _, err := s.local(r, false)
	if err != nil {
		failure(w, err)
		return
	}
	if err = s.store.Logout(r.Context(), secret); err != nil {
		failure(w, err)
		return
	}
	s.cookie(w, sessionCookie, "")
	w.WriteHeader(http.StatusNoContent)
}

const earlyRefresh = 5 * time.Minute

// A capped token can already cover the entire remaining session. Signed
// token expiry is rounded down to whole seconds.
func needsRefresh(session portalstore.Session, bound bool) bool {
	remaining := session.AccessExpiresAt.Sub(session.ServerTime)
	return bound && session.CanRefresh && (remaining <= 0 || remaining <= earlyRefresh && !session.RefreshAtExpiry &&
		session.AccessExpiresAt.Truncate(time.Second).Before(session.AbsoluteExpiresAt.Truncate(time.Second)))
}

func (s *Service) access(ctx context.Context, secret string, session portalstore.Session, bound bool) (portalstore.Session, error) {
	deadline := time.Now().Add(portalstore.RotationTimeout)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	generation := session.Generation
	for {
		switch {
		case session.RotatingSince != nil && session.ServerTime.Sub(*session.RotatingSince) < portalstore.RotationTimeout:
			select {
			case <-ctx.Done():
				return session, ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
		case session.RotatingSince == nil && !needsRefresh(session, bound):
			if !session.AccessExpiresAt.After(session.ServerTime) {
				return session, portalstore.ErrSession
			}
			return session, nil
		case !bound:
			return session, portalstore.ErrSession
		case generation != session.Generation:
			// A concurrent attempt already completed without a usable AT.
			// Leave recovery to a subsequent foreground request.
			return session, errUnavailable
		default:
			// Hiding a tab may cancel its GET. Finish the exchange and save
			// under the same deadline even when the browser disconnects.
			exchange, finish := context.WithDeadline(context.WithoutCancel(ctx), deadline)
			claim, err := s.store.BeginRefresh(exchange, secret, generation)
			if err == nil {
				defer finish()
				return s.rotate(exchange, secret, session, claim)
			}
			finish()
			if !errors.Is(err, portalstore.ErrRotation) {
				return session, err
			}
		}
		current, err := s.store.Session(ctx, secret)
		if err != nil {
			return session, err
		}
		if current.Identity != session.Identity {
			return session, portalstore.ErrSession
		}
		session = current
	}
}

func (s *Service) rotate(ctx context.Context, secret string, old portalstore.Session, claim portalstore.Rotation) (portalstore.Session, error) {
	response, err := rp.RefreshTokens[*oidc.IDTokenClaims](ctx, s.party, claim.Token, "", "")
	denied := false
	if err == nil {
		next, ok := s.credentials(response, true)
		c := response.IDTokenClaims
		if ok && c.Subject == old.Subject && c.SessionID == old.SID && c.Claims["org_id"] == old.OrganizationID && c.GetAuthTime().Equal(old.AuthenticatedAt) {
			if err = s.store.FinishRefresh(ctx, claim, next, old.AbsoluteExpiresAt); err == nil {
				return s.store.Session(ctx, secret)
			}
		} else {
			denied = true
		}
	} else if protocol, ok := errors.AsType[*oidc.Error](err); ok {
		denied = protocol.ErrorType == oidc.InvalidGrant || protocol.ErrorType == oidc.UnauthorizedClient
	}

	// A response or commit acknowledgement may have been lost. Only the
	// owner may release or retire this claim. Prefer a newer committed result.
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if denied {
		err = s.store.RejectRefresh(cleanup, claim)
	} else {
		err = s.store.ReleaseRefresh(cleanup, claim)
	}
	if err != nil && !errors.Is(err, portalstore.ErrRotation) {
		return old, err
	}
	current, err := s.store.Session(cleanup, secret)
	if err != nil {
		return old, err
	}
	if current.Identity != old.Identity {
		return old, portalstore.ErrSession
	}
	if current.RotatingSince != nil || !current.AccessExpiresAt.After(current.ServerTime) {
		return old, errUnavailable
	}
	// The caller always verifies the selected bearer against live authority.
	return current, nil
}

func (s *Service) maintain(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		if err := s.store.Cleanup(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("BFF session cleanup unavailable")
		}
		pending, err := s.store.Revocations(ctx)
		if err != nil && ctx.Err() == nil {
			slog.Warn("BFF revocation queue unavailable")
		} else {
			for _, work := range pending {
				if err := s.revoke(ctx, work.Token); err != nil {
					if ctx.Err() != nil {
						return
					}
					slog.Warn("BFF grant revocation pending")
					continue
				}
				if err := s.store.ConfirmRevocation(ctx, work.ID); err != nil {
					slog.Warn("BFF revocation acknowledgement unavailable")
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Service) revokeUnused(ctx context.Context, token string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := s.store.QueueRevocation(ctx, token); err != nil {
		if err := s.revoke(ctx, token); err != nil {
			slog.Warn("BFF could not revoke an unused grant")
		}
	}
}

func (s *Service) revoke(ctx context.Context, token string) error {
	// rp.RevokeToken also sends an empty client_id in the form. Use the
	// same library's RFC 7009 caller with only client_secret_basic.
	form := struct {
		Token string `schema:"token"`
	}{token}
	auth := oidchttp.AuthorizeBasic(s.ClientID, s.party.OAuthConfig().ClientSecret)
	return client.CallRevokeEndpoint(ctx, form, auth, s.party)
}
