package portalbff

import (
	"context"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/zhizhun-tech/memberid/internal/portalstore"
)

type logoutKeyLookup struct{}

type logoutEvent struct {
	jwt.Claims
	SID    string                    `json:"sid"`
	Events map[string]map[string]any `json:"events"`
	Nonce  json.RawMessage           `json:"nonce"`
}

// This endpoint authenticates the issuer independently of the browser.
// Only a signed session-specific event can identify sessions to remove.
func (s *Service) backchannel(w http.ResponseWriter, r *http.Request) {
	if !s.BackchannelLogout {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.URL.RawQuery != "" || len(r.Header.Values("Content-Type")) != 1 || err != nil ||
		media != "application/x-www-form-urlencoded" || r.ParseForm() != nil ||
		len(r.PostForm) != 1 || len(r.PostForm["logout_token"]) != 1 {
		problem(w, 400, "invalid_request")
		return
	}
	event, err := s.verifyLogout(r.Context(), r.PostForm.Get("logout_token"))
	if err == nil {
		err = s.store.BackchannelLogout(r.Context(), s.Issuer, s.ClientID, event.Subject, event.SID, event.ID, event.Expiry.Time())
	}
	switch {
	case errors.Is(err, portalstore.ErrBinding):
		problem(w, 400, "invalid_logout_token")
	case err != nil:
		problem(w, 503, "unavailable")
	default:
		w.WriteHeader(http.StatusOK)
	}
}

func (s *Service) verifyLogout(ctx context.Context, raw string) (logoutEvent, error) {
	var event logoutEvent
	token, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || len(token.Signatures) != 1 {
		return event, portalstore.ErrBinding
	}
	header := token.Signatures[0].Protected
	if header.ExtraHeaders[jose.HeaderType] != "logout+jwt" || header.KeyID == "" {
		return event, portalstore.ErrBinding
	}
	// Use only the RP's discovered issuer key set, including on key rotation.
	payload, err := s.party.IDTokenVerifier().KeySet.VerifySignature(context.WithValue(ctx, logoutKeyLookup{}, true), token)
	if errors.Is(err, errUnavailable) || ctx.Err() != nil {
		return event, errUnavailable
	}
	now := time.Now()
	expected := jwt.Expected{Issuer: s.Issuer, AnyAudience: jwt.Audience{s.ClientID}, Time: now}
	if err != nil || json.Unmarshal(payload, &event) != nil || event.ValidateWithLeeway(expected, 0) != nil ||
		len(event.Audience) != 1 || event.IssuedAt == nil || event.Expiry == nil ||
		!event.Expiry.Time().After(now) || event.Expiry.Time().Sub(event.IssuedAt.Time()) > 2*time.Minute ||
		event.ID == "" || event.Subject == "" || event.SID == "" || event.Nonce != nil ||
		event.Events["http://schemas.openid.net/event/backchannel-logout"] == nil {
		return logoutEvent{}, portalstore.ErrBinding
	}
	return event, nil
}
