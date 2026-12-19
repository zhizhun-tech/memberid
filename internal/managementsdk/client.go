// Package managementsdk calls the versioned MemberID management API.
// The caller owns sign-in, session lifetime and every decision to repeat a call.
package managementsdk

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/google/uuid"

	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
)

// Config belongs to a trusted client profile, never to browser input.
type Config struct {
	Origin string
	// AccessToken supplies the current Member's management bearer for this call.
	// Use a concurrency-safe source if sharing a client across requests.
	AccessToken func(context.Context) (string, error)
	// RootCAs defaults to the system trust store.
	RootCAs *x509.CertPool
}

type Client struct {
	api.ClientWithResponsesInterface
	transport *transport
}

// New pins the generated operations to a single HTTPS origin. It never uses
// the issuer URL, discovery metadata or a receipt as a management endpoint.
func New(config Config) (*Client, error) {
	doer, err := newTransport(config)
	if err != nil {
		return nil, err
	}
	generated, err := api.NewClientWithResponses(config.Origin, api.WithHTTPClient(doer))
	if err != nil {
		return nil, err
	}
	return &Client{generated, doer}, nil
}

// DialContext connects reserved development names to the local TLS proxy
// even on hosts that lack wildcard localhost resolution (RFC 6761 §6.3).
// The HTTP authority, TLS server name and trust checks stay unchanged.
func DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if host, port, err := net.SplitHostPort(address); err == nil && strings.HasSuffix(strings.ToLower(host), ".memberid.localhost") {
		address = net.JoinHostPort("127.0.0.1", port)
	}
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, address)
}

func newTransport(config Config) (*transport, error) {
	u, err := url.Parse(config.Origin)
	if err != nil || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") || config.Origin != "https://"+u.Host {
		return nil, errors.New("management SDK requires an HTTPS origin")
	}
	if config.AccessToken == nil {
		return nil, ErrAccessToken
	}
	return &transport{
		host:  u.Host,
		token: config.AccessToken,
		http: &http.Client{
			Transport: &http.Transport{
				DialContext:       DialContext,
				TLSClientConfig:   &tls.Config{RootCAs: config.RootCAs},
				IdleConnTimeout:   90 * time.Second,
				ForceAttemptHTTP2: true,
			},
			Timeout:       30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

var (
	ErrAccessToken         = errors.New("management access token unavailable")
	ErrRequest             = errors.New("invalid management request")
	ErrTransport           = errors.New("management request failed without a confirmed response")
	ErrFreshAuthentication = errors.New("fresh authentication required")
	ErrConflict            = errors.New("management conflict requires review")
	ErrUnavailable         = errors.New("management service unavailable")
)

// HTTPError preserves the actual status even for a proxy error without a
// Problem Details body. Keep challenges and problem data out of error text.
type HTTPError struct {
	StatusCode      int
	RequestID       string
	WWWAuthenticate string
	Problem         *api.Problem
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("management API returned HTTP %d", e.StatusCode)
}

func (e *HTTPError) Is(target error) bool {
	switch target {
	case ErrFreshAuthentication:
		return e.StatusCode == http.StatusUnauthorized && e.Problem != nil && e.Problem.Code == "insufficient_user_authentication"
	case ErrConflict:
		return e.StatusCode == http.StatusConflict
	case ErrUnavailable:
		return e.StatusCode == http.StatusServiceUnavailable
	}
	return false
}

type transport struct {
	host  string
	token func(context.Context) (string, error)
	http  *http.Client
}

// Do runs after all generated request editors. Never expose the bearer to
// those callbacks, a second origin or the caller's response metadata.
func (t *transport) Do(req *http.Request) (*http.Response, error) {
	u := req.URL
	if u == nil || u.Scheme != "https" || u.Host != t.host || u.User != nil || u.Opaque != "" ||
		(req.Host != "" && req.Host != t.host) || !strings.HasPrefix(u.Path, "/api/v1/") || path.Clean(u.Path) != u.Path {
		return nil, ErrRequest
	}
	for name := range req.Header {
		switch http.CanonicalHeaderKey(name) {
		case "Authorization", "Cookie", "Origin", "Host", "Idempotency-Key", "X-Idempotency-Key":
			// Receipt keys belong in the documented path or body. The last
			// two headers would also opt a mutation into net/http retries.
			return nil, ErrRequest
		}
	}
	ctx := req.Context()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	token, err := t.token(ctx)
	if err != nil || token == "" || strings.ContainsAny(token, " \t\r\n") {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrAccessToken
	}
	out := req.Clone(ctx)
	out.Header.Set("Authorization", "Bearer "+token)
	if out.Header.Get("X-Request-ID") == "" {
		out.Header.Set("X-Request-ID", uuid.NewString())
	}
	if out.Method != http.MethodGet {
		out.GetBody = nil
	}
	rsp, err := t.http.Do(out)
	if err != nil {
		// Network and token source errors can contain credentials or URLs.
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, context.DeadlineExceeded
		}
		return nil, ErrTransport
	}
	rsp.Request = nil
	if rsp.StatusCode >= 200 && rsp.StatusCode < 300 {
		return rsp, nil
	}
	defer rsp.Body.Close()
	failure := &HTTPError{
		StatusCode:      rsp.StatusCode,
		RequestID:       rsp.Header.Get("X-Request-ID"),
		WWWAuthenticate: rsp.Header.Get("WWW-Authenticate"),
	}
	if media, _, _ := mime.ParseMediaType(rsp.Header.Get("Content-Type")); media == "application/problem+json" {
		var problem api.Problem
		if err := json.NewDecoder(io.LimitReader(rsp.Body, 64<<10)).Decode(&problem); err == nil && problem.Status == rsp.StatusCode {
			failure.Problem = &problem
		}
	}
	return nil, failure
}

// ConfirmImpact applies only to the explicitly reviewed operation. Never
// install a confirmation as a client default or infer one from a conflict.
func ConfirmImpact(confirmation string) api.RequestEditorFn {
	return func(_ context.Context, req *http.Request) error {
		if confirmation == "" || req.Method == http.MethodGet {
			return ErrRequest
		}
		req.Header.Set("MemberID-Confirm-Impact", confirmation)
		return nil
	}
}

// EligibleIdentities follows the documented Member ID cursor. Stop iterating
// to skip further requests. Use ListEligibleIdentitiesWithResponse for a single page.
func (c *Client) EligibleIdentities(ctx context.Context, limit int) iter.Seq2[api.EligibleIdentity, error] {
	return func(yield func(api.EligibleIdentity, error) bool) {
		params := api.ListEligibleIdentitiesParams{Limit: &limit}
		for {
			page, err := c.ListEligibleIdentitiesWithResponse(ctx, &params)
			if err != nil {
				yield(api.EligibleIdentity{}, err)
				return
			}
			value := page.JSON200
			if value == nil || value.Items == nil || (value.NextAfter != nil &&
				(*value.NextAfter == "" || params.After != nil && *value.NextAfter <= *params.After)) {
				yield(api.EligibleIdentity{}, errors.New("invalid management identity page"))
				return
			}
			for _, item := range value.Items {
				if !yield(item, nil) {
					return
				}
			}
			if value.NextAfter == nil {
				return
			}
			params.After = value.NextAfter
		}
	}
}
