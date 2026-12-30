package managementsdk

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
)

const (
	requestID = "11111111-1111-4111-8111-111111111111"
	first     = "22222222-2222-4222-8222-222222222222"
	last      = "33333333-3333-4333-8333-333333333333"
)

func serve(t *testing.T, handler http.HandlerFunc) Config {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return Config{Origin: server.URL, RootCAs: roots, AccessToken: func(context.Context) (string, error) {
		return "fixture-bearer", nil
	}}
}

func testClient(t *testing.T, config Config) *Client {
	t.Helper()
	c, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAdministratorAndCursor(t *testing.T) {
	var pages atomic.Int32
	config := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer fixture-bearer" || len(r.Header.Values("Authorization")) != 1 {
			t.Error("expected one bearer per read")
		}
		id := r.Header.Get("X-Request-ID")
		w.Header().Set("X-Request-ID", id)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/me":
			if id != requestID {
				t.Error("lost request ID")
			}
			_ = json.NewEncoder(w).Encode(api.Administrator{MemberID: first, OrganizationID: last, SourceGrantID: requestID})
		case "/api/v1/me/identities":
			if parsed, err := uuid.Parse(id); err != nil || parsed.Version() != 4 || r.URL.Query().Get("limit") != "1" {
				t.Error("invalid correlation or page size")
			}
			pages.Add(1)
			page := api.IdentityPage{Items: []api.EligibleIdentity{{MemberID: first}}, NextAfter: new(first)}
			switch r.URL.Query().Get("after") {
			case "":
			case first:
				page.Items[0].MemberID, page.NextAfter = last, nil
			default:
				t.Error("unexpected cursor")
			}
			_ = json.NewEncoder(w).Encode(page)
		default:
			t.Error("unexpected operation")
			http.NotFound(w, r)
		}
	})
	c := testClient(t, config)
	var observed *http.Request
	me, err := c.GetCurrentAdministratorWithResponse(t.Context(), &api.GetCurrentAdministratorParams{XRequestID: new(requestID)},
		func(_ context.Context, r *http.Request) error { observed = r; return nil })
	if err != nil || me.JSON200 == nil || me.JSON200.MemberID != first || me.Headers200 == nil || me.Headers200.XRequestID != requestID {
		t.Fatal("administrator request failed", err)
	}
	if me.HTTPResponse.Request != nil || observed.Header.Get("Authorization") != "" {
		t.Fatal("leaked credential-bearing request")
	}
	var got []string
	for item, err := range c.EligibleIdentities(t.Context(), 1) {
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, item.MemberID)
	}
	if !slices.Equal(got, []string{first, last}) || pages.Load() != 2 {
		t.Fatal("unexpected identities or page count")
	}
	for _, err := range c.EligibleIdentities(t.Context(), 1) {
		if err != nil {
			t.Fatal(err)
		}
		break
	}
	if pages.Load() != 3 {
		t.Fatal("fetched a page after the caller stopped")
	}
}

func TestInvalidCursorStops(t *testing.T) {
	var calls atomic.Int32
	c := testClient(t, serve(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(api.IdentityPage{Items: []api.EligibleIdentity{{MemberID: first}}, NextAfter: new(first)})
	}))
	for _, err := range c.EligibleIdentities(t.Context(), 1) {
		if err != nil && calls.Load() == 2 {
			return
		}
		if calls.Load() >= 2 {
			break
		}
	}
	t.Fatal("expected a repeated cursor to end iteration with an error")
}

func TestManagementFailures(t *testing.T) {
	const fresh = `Bearer error="insufficient_user_authentication", max_age="300"`
	for _, tc := range []struct {
		status          int
		code, challenge string
		want            error
	}{
		{401, "invalid_token", `Bearer error="invalid_token"`, nil},
		{401, "insufficient_user_authentication", fresh, ErrFreshAuthentication},
		{403, "forbidden", "", nil},
		{409, "conflict", "", ErrConflict},
		{503, "temporarily_unavailable", "", ErrUnavailable},
		{503, "", "", ErrUnavailable},
	} {
		t.Run(http.StatusText(tc.status)+"/"+tc.code, func(t *testing.T) {
			var calls atomic.Int32
			c := testClient(t, serve(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != "POST" || r.URL.Path != "/api/v1/me/identity-switch-checks" {
					t.Error("unexpected request")
				}
				w.Header().Set("X-Request-ID", requestID)
				if tc.challenge != "" {
					w.Header().Set("WWW-Authenticate", tc.challenge)
				}
				if tc.code == "" {
					http.Error(w, "unavailable", tc.status)
					return
				}
				w.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
				w.WriteHeader(tc.status)
				_ = json.NewEncoder(w).Encode(api.Problem{Status: tc.status, Code: tc.code, RequestID: requestID, Title: "private-message"})
			}))
			rsp, err := c.CheckIdentitySwitchWithResponse(t.Context(), nil, api.SwitchCheck{SourceGrantID: first, TargetMemberID: last})
			e, ok := errors.AsType[*HTTPError](err)
			if rsp != nil || !ok || e.StatusCode != tc.status || e.RequestID != requestID || e.WWWAuthenticate != tc.challenge || calls.Load() != 1 {
				t.Fatal("unexpected status, challenge or replay", err)
			}
			if tc.code == "" && e.Problem != nil || tc.code != "" && (e.Problem == nil || e.Problem.Code != tc.code) {
				t.Fatal("incorrect problem details", err)
			}
			for _, target := range []error{ErrFreshAuthentication, ErrConflict, ErrUnavailable} {
				if errors.Is(err, target) != (tc.want == target) {
					t.Fatal("incorrect action", err)
				}
			}
			if strings.Contains(err.Error(), "private-message") {
				t.Fatal("included upstream body in error text")
			}
		})
	}
}

func TestOriginAndTokenIsolation(t *testing.T) {
	var tokens, calls atomic.Int32
	config := serve(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusForbidden)
	})
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previous)
	_, err := testClient(t, config).GetCurrentAdministratorWithResponse(t.Context(), nil)
	if denied, ok := errors.AsType[*HTTPError](err); !ok || denied.StatusCode != 403 || calls.Load() != 1 {
		t.Fatal("expected a denied authenticated request", err)
	}
	if strings.Contains(err.Error()+logs.String(), "fixture-bearer") {
		t.Fatal("logged a bearer on failure")
	}
	config.AccessToken = func(context.Context) (string, error) {
		tokens.Add(1)
		return "", errors.New("fixture-bearer")
	}
	for _, origin := range []string{"http://example.test", "https://example.test/api", "https://u@example.test", "https://example.test?", "https://example.test#x", "https://:443"} {
		if _, err := New(Config{Origin: origin, AccessToken: config.AccessToken}); err == nil {
			t.Errorf("accepted origin %s", origin)
		}
	}
	c := testClient(t, config)
	for _, change := range []func(*http.Request){
		func(r *http.Request) { r.URL.Host = "other.example.test" },
		func(r *http.Request) { r.Host = "other.example.test" },
		func(r *http.Request) { r.URL.Path = "/api/v1/../../" },
		func(r *http.Request) { r.URL.User = url.User("someone") },
		func(r *http.Request) { r.Header.Set("Authorization", "Bearer other") },
		func(r *http.Request) { r.Header.Set("Cookie", "other") },
		func(r *http.Request) { r.Header.Set("Idempotency-Key", "other") },
	} {
		_, err := c.GetCurrentAdministratorWithResponse(t.Context(), nil, func(_ context.Context, req *http.Request) error {
			change(req)
			return nil
		})
		if !errors.Is(err, ErrRequest) || tokens.Load() != 0 {
			t.Fatal("unsafe request reached token source")
		}
	}
	_, err = c.GetCurrentAdministratorWithResponse(t.Context(), nil)
	if !errors.Is(err, ErrAccessToken) || strings.Contains(err.Error()+logs.String(), "fixture-bearer") || calls.Load() != 1 {
		t.Fatal("token source failure leaked or sent a request")
	}
}

// Model a keyed Member update at the transport boundary while its versioned
// operation is being added. Never publish test operations through the client.
func TestMutationReceiptAndConfirmation(t *testing.T) {
	const resource = "/api/v1/organizations/" + first + "/members/" + last + "/updates/" + requestID
	const change = `{"displayName":"Example"}`
	var writes atomic.Int32
	config := serve(t, func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || r.Method != "PUT" || r.URL.Path != resource || string(body) != change ||
			r.Header.Get("Authorization") != "Bearer fixture-bearer" || r.Header.Get("X-Request-ID") == "" {
			t.Error("changed the keyed update")
		}
		if writes.Add(1) == 1 {
			if r.Header.Get("MemberID-Confirm-Impact") != "" {
				t.Error("automatically confirmed impact")
			}
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(409)
			_ = json.NewEncoder(w).Encode(api.Problem{Status: 409, Code: "administrator_impact_required", RequestID: requestID})
			return
		}
		if r.Header.Get("MemberID-Confirm-Impact") != "reviewed" {
			t.Error("missing explicit confirmation")
		}
		w.Header().Set("Location", resource)
		w.WriteHeader(http.StatusCreated)
	})
	doer, err := newTransport(config)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, config.Origin+resource, strings.NewReader(change))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if _, err := doer.Do(req); !errors.Is(err, ErrConflict) || writes.Load() != 1 {
		t.Fatal("expected explicit review", err)
	}
	req.Body, err = req.GetBody()
	if err != nil {
		t.Fatal(err)
	}
	if err := ConfirmImpact("reviewed")(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	response, err := doer.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if writes.Load() != 2 || response.StatusCode != 201 || response.Header.Get("Location") != resource {
		t.Fatal("lost the receipt or repeated a write")
	}
}

func TestNoRedirectOrWriteReplay(t *testing.T) {
	for _, mode := range []string{"same origin", "other origin", "lost response", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			target := serve(t, func(http.ResponseWriter, *http.Request) {
				t.Error("redirect target received a request")
			})
			started := make(chan struct{})
			config := serve(t, func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) != 1 {
					t.Error("replayed write")
					return
				}
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					t.Error(err)
				}
				close(started)
				switch mode {
				case "same origin":
					w.Header().Set("Location", "/api/v1/me")
					w.WriteHeader(303)
				case "other origin":
					w.Header().Set("Location", target.Origin+"/api/v1/me")
					w.WriteHeader(307)
				case "lost response":
					conn, _, err := http.NewResponseController(w).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					_ = conn.Close()
				case "timeout":
					// Keep the handler from sending an implicit 200 while the
					// client processes cancellation. Test cleanup closes the server.
					<-t.Context().Done()
				}
			})
			c := testClient(t, config)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			_, err := c.CheckIdentitySwitchWithResponse(ctx, nil, api.SwitchCheck{SourceGrantID: first, TargetMemberID: last})
			select {
			case <-started:
			default:
				t.Fatal("write did not reach service", err)
			}
			switch mode {
			case "same origin", "other origin":
				failure, ok := errors.AsType[*HTTPError](err)
				if !ok || failure.StatusCode < 300 || failure.StatusCode >= 400 {
					t.Fatal("missing redirect error", err)
				}
			case "lost response":
				if !errors.Is(err, ErrTransport) {
					t.Fatal("expected uncertain outcome", err)
				}
			case "timeout":
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal("expected deadline", err)
				}
			}
			if calls.Load() != 1 {
				t.Fatal("replayed request")
			}
		})
	}
}

func TestCancelledBeforeTokenLookup(t *testing.T) {
	c := testClient(t, Config{Origin: "https://management.example.test", AccessToken: func(context.Context) (string, error) {
		t.Error("looked up token after cancellation")
		return "", nil
	}})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.GetCurrentAdministratorWithResponse(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Fatal("expected cancelled request", err)
	}
}
