package portalbff

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"slices"
	"strings"

	"github.com/zhizhun-tech/memberid/internal/contracts/generated/bff"
	api "github.com/zhizhun-tech/memberid/internal/contracts/generated/management"
)

func (s *Service) registerApplications(routes routeMux) {
	s.registerOIDCApplications(routes)
}

// Every route below selects its own generated SDK method. No browser path,
// header map or upstream URL is passed through to management.
type applicationRequest struct {
	ctx  context.Context
	id   *string
	path func(string) string
	body *bytes.Reader
}

type applicationOperation func(applicationRequest) (any, error)

func (s *Service) application(fields string, invoke applicationOperation) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		for _, part := range strings.Split(r.Pattern, "/") {
			if strings.HasPrefix(part, "{") && !validID(r.PathValue(part[1:len(part)-1])) {
				problem(w, 400, "invalid_request")
				return
			}
		}
		if r.URL.RawQuery != "" || len(r.Header.Values(impactHeader)) != 0 {
			problem(w, 400, "invalid_request")
			return
		}
		if r.Method == http.MethodGet {
			if r.ContentLength != 0 || len(r.Header.Values(confirmationHeader)) != 0 {
				problem(w, 400, "invalid_request")
				return
			}
			id := w.Header().Get("X-Request-ID")
			session, _, err := s.live(r, id, false, false)
			if err != nil {
				failure(w, err)
				return
			}
			result, err := invoke(applicationRequest{ctx: context.WithValue(r.Context(), accessKey{}, session.Access), id: &id, path: r.PathValue})
			if err != nil {
				failure(w, err)
				return
			}
			respond(w, result)
			return
		}
		body, ok := applicationBody(w, r, strings.Fields(fields))
		if !ok {
			problem(w, 400, "invalid_request")
			return
		}
		s.submit(w, r, body, func(ctx context.Context, id, _ string) (any, error) {
			return invoke(applicationRequest{ctx: ctx, id: &id, path: r.PathValue, body: bytes.NewReader(body)})
		})
	}
}

// Preserve exact bytes for confirmation and for management's strict decoder.
// Never round-trip a partial update through zero-valued generated Go fields.
func applicationBody(w http.ResponseWriter, r *http.Request, fields []string) ([]byte, bool) {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 {
		return nil, false
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 32<<10))
	if err != nil {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if first, err := d.Token(); err != nil || first != json.Delim('{') {
		return nil, false
	}
	seen := make(map[string]bool)
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || seen[name] || !slices.Contains(fields, name) {
			return nil, false
		}
		seen[name] = true
		var raw json.RawMessage
		if d.Decode(&raw) != nil || bytes.Equal(raw, []byte("null")) {
			return nil, false
		}
	}
	if last, err := d.Token(); err != nil || last != json.Delim('}') {
		return nil, false
	}
	_, err = d.Token()
	return data, err == io.EOF
}

func applicationResult[T any](value *T) (any, error) {
	if value == nil {
		return nil, errUnavailable
	}
	return value, nil
}

// The picker needs a stable identifier and a name, not administrator health
// or the owner's account configuration.
func registrationList(list *api.OIDCApplicationList) (any, error) {
	if list == nil {
		return nil, errUnavailable
	}
	names := make([]bff.ApplicationOrganization, 0, len(list.Organizations))
	for _, org := range list.Organizations {
		names = append(names, bff.ApplicationOrganization{ID: org.ID, DisplayName: org.DisplayName})
	}
	return map[string]any{"items": list.Items, "organizations": names, "issuer": list.Issuer, "allowLoopbackHttpRegistration": list.AllowLoopbackHTTPRegistration, "allowLoopbackHttpForOtherUrls": list.AllowLoopbackHTTPForOtherUrls}, nil
}
