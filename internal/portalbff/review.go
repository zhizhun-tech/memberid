package portalbff

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/zhizhun-tech/memberid/internal/contracts/generated/bff"
	"github.com/zhizhun-tech/memberid/internal/managementsdk"
	"github.com/zhizhun-tech/memberid/internal/portalstore"
)

const confirmationHeader = "X-Portal-Confirmation"
const impactHeader = "MemberID-Confirm-Impact"

var impactValue = regexp.MustCompile("^[a-f0-9]{64}$")

func (s *Service) cancelConfirmation(w http.ResponseWriter, r *http.Request) {
	var ref string
	if !field(w, r, "state", &ref) || !validAction(ref) {
		problem(w, 400, "invalid_request")
		return
	}
	if _, _, err := s.local(r, false); err != nil {
		failure(w, err)
		return
	}
	login, err := s.store.ConsumeReview(r.Context(), ref, actionBinding(r, ref))
	if err != nil && !errors.Is(err, portalstore.ErrLogin) {
		failure(w, err)
		return
	}
	if err == nil && login.Review != nil {
		s.revokeUnused(r.Context(), login.Review.RevocationToken())
	}
	w.WriteHeader(http.StatusNoContent)
}

// Bind the exact operation, including the reviewed impact. Never persist the
// request body or put it in a redirect. The session secret stays server-side
// and in the browser's HttpOnly cookie.
func operationDigest(r *http.Request, body []byte) string {
	mac := hmac.New(sha256.New, []byte(readCookie(r, sessionCookie)))
	for _, part := range []string{"write", r.Method, r.URL.RequestURI(), r.Header.Get(impactHeader)} {
		mac.Write([]byte(part))
		mac.Write([]byte{0})
	}
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// submit makes one typed SDK call. The callback has no access to the
// operation or its body. A second submission always requires a user action.
func (s *Service) submit(w http.ResponseWriter, r *http.Request, body []byte, invoke func(ctx context.Context, id, impact string) (any, error)) {
	ref, impact := r.Header.Get(confirmationHeader), r.Header.Get(impactHeader)
	if values := r.Header.Values(confirmationHeader); len(values) > 1 || len(values) == 1 && !validAction(ref) {
		problem(w, 400, "invalid_request")
		return
	}
	if values := r.Header.Values(impactHeader); len(values) > 1 || len(values) == 1 && !impactValue.MatchString(impact) {
		problem(w, 400, "invalid_request")
		return
	}
	id := w.Header().Get("X-Request-ID")
	session, _, err := s.live(r, id, true, false)
	if err != nil {
		failure(w, err)
		return
	}
	ctx := r.Context()
	digest := operationDigest(r, body)
	token := session.Access
	if ref != "" {
		login, err := s.store.ConsumeReview(ctx, ref, actionBinding(r, ref))
		if err != nil {
			failure(w, err)
			return
		}
		review := login.Review
		if review == nil {
			problem(w, 409, "invalid_action")
			return
		}
		defer s.revokeUnused(ctx, review.RevocationToken())
		now := time.Now()
		if login.Action != verifyWrite || login.Issuer != s.Issuer || login.ClientID != s.ClientID || login.Callback != s.Origin+callbackPath ||
			login.TargetMemberID != session.Subject || login.TargetOrganizationID != session.OrganizationID ||
			!hmac.Equal([]byte(login.Digest), []byte(digest)) || !fresh(login.StartedAt, review.AuthenticatedAt, now) || !now.Before(review.AccessExpiresAt) {
			problem(w, 409, "invalid_action")
			return
		}
		token = review.Access
		actor, err := s.me(ctx, token, id)
		if err != nil {
			failure(w, err)
			return
		}
		if actor.MemberID != session.Subject || actor.OrganizationID != session.OrganizationID || !actor.RecentlyAuthenticated {
			problem(w, 409, "invalid_action")
			return
		}
		if _, err := s.store.Session(ctx, readCookie(r, sessionCookie)); err != nil {
			failure(w, err)
			return
		}
	}
	result, err := invoke(context.WithValue(ctx, accessKey{}, token), id, impact)
	switch {
	case err == nil:
		respond(w, result)
	case directoryProblem(w, err):
		return
	case errors.Is(err, managementsdk.ErrFreshAuthentication):
		if ref != "" {
			problem(w, 409, "invalid_action")
			return
		}
		target, err := s.begin(w, r, portalstore.Login{Action: verifyWrite, TargetMemberID: session.Subject, TargetOrganizationID: session.OrganizationID, Digest: digest})
		if err != nil {
			failure(w, err)
			return
		}
		location, err := url.Parse(target)
		if err != nil {
			failure(w, err)
			return
		}
		verification := bff.Verification{AuthorizationURL: target, State: actionReference(location.Query().Get("state"))}
		writeProblem(w, 401, "insufficient_user_authentication", bff.Problem{Verification: &verification})
	case errors.Is(err, managementsdk.ErrConflict):
		upstream, _ := errors.AsType[*managementsdk.HTTPError](err)
		if upstream != nil && upstream.Problem != nil && upstream.Problem.Code == "verified_domain_required" {
			problem(w, 409, "verified_domain_required")
			return
		}
		if upstream != nil && upstream.Problem != nil && upstream.Problem.Code == "administrator_impact_required" && upstream.Problem.Impact != nil {
			impact := bff.AdministratorImpact(*upstream.Problem.Impact)
			writeProblem(w, 409, "administrator_impact_required", bff.Problem{Impact: &impact})
			return
		}
		problem(w, 409, "conflict")
	default:
		failure(w, err)
	}
}
