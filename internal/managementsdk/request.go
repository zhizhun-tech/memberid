package managementsdk

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"

	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
)

// Use the generated method/path patterns solely as an index. No handler is run.
var operations = sync.OnceValue(func() *http.ServeMux {
	m := http.NewServeMux()
	api.HandlerFromMux(nil, m)
	return m
})

// Request supports the workstation's contract-bound JSON command. Callers
// supply neither a destination nor HTTP headers. Close the successful body.
func (c *Client) Request(ctx context.Context, method, route string, input io.Reader, confirmation string) (*http.Response, error) {
	u, err := url.ParseRequestURI(route)
	rawPath, _, _ := strings.Cut(route, "?")
	if err != nil || u.IsAbs() || !strings.HasPrefix(route, "/api/v1/") || strings.Contains(route, "#") ||
		strings.Contains(u.Path, "\\") || path.Clean(u.Path) != u.Path || rawPath != u.Path ||
		method == "" || method == http.MethodHead {
		return nil, ErrRequest
	}
	if _, err := url.ParseQuery(u.RawQuery); err != nil {
		return nil, ErrRequest
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://"+c.transport.host+route, nil)
	if err != nil {
		return nil, ErrRequest
	}
	_, pattern := operations().Handler(req)
	if pattern == "" {
		return nil, ErrRequest
	}
	if input != nil {
		if method == http.MethodGet {
			return nil, ErrRequest
		}
		limit := int64(32 << 10)
		switch pattern {
		case "POST /api/v1/organizations/{organizationId}/api-resources",
			"PATCH /api/v1/organizations/{organizationId}/api-resources/{resourceId}":
			limit = 256 << 10
		}
		body, err := io.ReadAll(io.LimitReader(input, limit+1))
		if err != nil || int64(len(body)) > limit || !json.Valid(body) {
			return nil, ErrRequest
		}
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
		req.Header.Set("Content-Type", "application/json")
	}
	if confirmation != "" {
		if err := ConfirmImpact(confirmation)(ctx, req); err != nil {
			return nil, err
		}
	}
	return c.transport.Do(req)
}
