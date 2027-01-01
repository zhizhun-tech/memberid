package dingtalk

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestCheckDirectory(t *testing.T) {
	const one = `{"list":["one"],"hasMore":false}`
	for _, tc := range []struct {
		name, page                         string
		stage                              DirectoryOperation
		code                               int
		body, token, search, detail, match string
	}{
		{"revoked", "", ApplicationToken, 400, `{"code":"unauthorized.client"}`, "denied", "unchecked", "unchecked", ""},
		{"timeout", "", ApplicationToken, 0, "", "inconclusive", "unchecked", "unchecked", ""},
		{"search permission", "", EmployeeSearch, 403, `{"code":"Forbidden.AccessDenied.AccessTokenPermissionDenied"}`, "verified", "denied", "unchecked", ""},
		{"search outage", "", EmployeeSearch, 503, "", "verified", "inconclusive", "unchecked", ""},
		{"history throttled", one, DepartureRecords, 429, `{}`, "verified", "unchecked", "unchecked", ""},
		{"history denied", one, DepartureRecords, 403, `{"code":"Forbidden.AccessDenied.AccessTokenPermissionDenied"}`, "verified", "verified", "verified", "single"},
		{"empty", `{"list":[],"hasMore":false}`, "", 0, "", "verified", "verified", "unchecked", "none"},
		{"ambiguous", `{"list":["one"],"hasMore":true}`, "", 0, "", "verified", "verified", "unchecked", "multiple"},
		{"oversized", "", EmployeeSearch, 200, `{"list":["one","two"],"hasMore":false}`, "verified", "inconclusive", "unchecked", ""},
		{"detail permission", one, EmployeeDetail, 200, `{"errcode":60011}`, "verified", "verified", "denied", "single"},
		{"detail throttled", one, EmployeeDetail, 429, "", "verified", "verified", "inconclusive", "single"},
		{"success", one, "", 0, "", "verified", "verified", "verified", "single"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := New()
			calls := 0
			client.http.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				var stage DirectoryOperation
				var body string
				switch r.URL.Path {
				case "/v1.0/oauth2/demo/token":
					stage, body = ApplicationToken, `{"access_token":"synthetic","expires_in":3600}`
				case "/v1.0/contact/empLeaveRecords":
					if r.Method != http.MethodGet || r.URL.Query().Get("maxResults") != "1" || r.Header.Get("x-acs-dingtalk-access-token") != "synthetic" {
						t.Fatal("expected a bounded departure permission check")
					}
					stage, body = DepartureRecords, `{"records":[]}`
				case "/v1.0/contact/users/search":
					var params map[string]any
					if json.NewDecoder(r.Body).Decode(&params) != nil || params["queryWord"] != "Example" || params["size"] != float64(1) || params["offset"] != float64(0) {
						t.Fatal("expected one scoped query")
					}
					stage, body = EmployeeSearch, tc.page
				case "/topapi/v2/user/get":
					stage, body = EmployeeDetail, `{"errcode":0,"result":{"userid":"one","unionid":"private","name":"Example"}}`
				default:
					t.Fatal("unexpected request")
				}
				status := 200
				if stage == tc.stage {
					if tc.code == 0 {
						return nil, context.DeadlineExceeded
					}
					status, body = tc.code, tc.body
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			start := time.Now()
			got, err := client.CheckDirectory(t.Context(), "demo", "app", "synthetic-secret", "Example")
			failure, ok := errors.AsType[*DirectoryError](err)
			if tc.stage != "" && (!ok || failure.Operation != tc.stage) || tc.stage == "" && err != nil || got.Match != tc.match {
				t.Fatalf("unexpected result: %+v, %v", got, err)
			}
			history := "verified"
			if tc.token != "verified" {
				history = "unchecked"
			} else if tc.stage == DepartureRecords && tc.code == 429 {
				history = "inconclusive"
			} else if tc.stage == DepartureRecords {
				history = "denied"
			}
			for i, observation := range []Observation{got.ApplicationToken, got.EmployeeSearch, got.EmployeeDetail, got.DepartureRecords} {
				want := []string{tc.token, tc.search, tc.detail, history}[i]
				if observation.Status != want || observation.CheckedAt.IsZero() != (want == "unchecked") {
					t.Fatalf("observation %d: %+v, expected %s", i, observation, want)
				}
				if want != "unchecked" {
					calls--
					if observation.CheckedAt.Before(start) {
						t.Fatal("stale check")
					}
				}
			}
			if calls != 0 {
				t.Fatal("expected one request per observed stage")
			}
		})
	}
}
