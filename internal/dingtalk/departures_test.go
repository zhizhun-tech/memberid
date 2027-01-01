package dingtalk

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Realistic provider envelopes, including an opaque cursor and unrelated employee.
// Each lookup must use the original application token and an exact stored UserID.
func TestVerifyMissingMapping(t *testing.T) {
	last := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	at := last.Add(time.Minute).Format(time.RFC3339)
	found := fmt.Sprintf(`{"records":[{"userId":"employee","leaveTime":%q,"leaveReason":"unknown"}]}`, at)
	other := fmt.Sprintf(`{"records":[{"userId":"someone-else","leaveTime":%q}]}`, at)
	const missing = `{"errcode":60121,"errmsg":"not found"}`
	const denied = `{"code":"Forbidden.AccessDenied.AccessTokenPermissionDenied"}`
	for _, tc := range []struct {
		name, mapping string
		status        int
		pages         []string
		want          error
	}{
		{"next page", missing, 200, []string{`{"records":[],"nextToken":"page+2"}`, found}, ErrNotMember},
		{"string code", `{"errcode":"60121"}`, 200, []string{found}, ErrNotMember},
		{"other employee", missing, 200, []string{other}, ErrMembershipUnknown},
		{"empty", missing, 200, []string{`{"records":[]}`}, ErrMembershipUnknown},
		{"future record", missing, 200, []string{`{"records":[{"userId":"employee","leaveTime":"9999-01-01T00:00:00Z"}]}`}, ErrMembershipUnknown},
		{"missing permission", missing, 403, []string{denied}, ErrDirectoryPermission},
		{"partial read", missing, 503, []string{`{"records":[],"nextToken":"page+2"}`, `{}`}, ErrUnavailable},
		{"cycle", missing, 200, []string{`{"records":[],"nextToken":"0"}`}, ErrUnavailable},
		{"invalid date", missing, 200, []string{`{"records":[{"userId":"employee","leaveTime":"?"}]}`}, ErrUnavailable},
		{"malformed page", missing, 200, []string{`{}`}, ErrUnavailable},
		{"different error", `{"errcode":50002}`, 200, nil, ErrUnavailable},
		{"http failure", missing, 503, nil, ErrUnavailable},
		{"permission error", denied, 403, nil, ErrDirectoryPermission},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := New()
			pages := 0
			c.http.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				status := 200
				var body string
				switch r.URL.Path {
				case "/v1.0/oauth2/demo/token":
					body = `{"access_token":"synthetic","expires_in":7200}`
				case "/topapi/user/getbyunionid":
					body = tc.mapping
					if tc.pages == nil {
						status = tc.status
					}
				case "/v1.0/contact/empLeaveRecords":
					q := r.URL.Query()
					if r.Method != "GET" || r.URL.Host != "api.dingtalk.com" || r.URL.Scheme != "https" ||
						r.Header.Get("x-acs-dingtalk-access-token") != "synthetic" || len(q) != 4 ||
						q.Get("startTime") != last.Format(time.RFC3339) || q.Get("maxResults") != "50" ||
						pages >= len(tc.pages) || q.Get("nextToken") != []string{"0", "page+2"}[pages] {
						t.Fatal("unexpected history request")
					}
					body = tc.pages[pages]
					pages++
					if pages == len(tc.pages) {
						status = tc.status
					}
				default:
					t.Fatal("unexpected provider request")
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			_, err := c.VerifyMember(t.Context(), "demo", "app", "synthetic-secret", Subject{UnionID: "union", UserID: "employee", ConfirmedAt: last}, nil)
			if !errors.Is(err, tc.want) || pages != len(tc.pages) {
				t.Fatalf("got %v after %d pages, expected %v after %d pages", err, pages, tc.want, len(tc.pages))
			}
		})
	}
}

func TestVerifyCurrentEmploymentSkipsHistory(t *testing.T) {
	responses := loginResponses()
	c, calls := memberTransport(t, responses, 2)
	subject := Subject{UnionID: "example-union", UserID: "example-employee", ConfirmedAt: time.Now().Add(-time.Hour)}
	member, err := c.VerifyMember(t.Context(), "example-corp", "example-client", "synthetic-secret", subject, nil)
	if err != nil || member.UserID != subject.UserID || *calls != 3 {
		t.Fatal("current employment needs no history replay", err)
	}
}
