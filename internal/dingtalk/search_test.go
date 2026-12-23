package dingtalk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestDirectorySearchStopsAtVerifiedLookahead(t *testing.T) {
	c := New()
	var tokens, searches, details int
	c.http.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var response string
		switch r.URL.Path {
		case "/v1.0/oauth2/demo/token":
			tokens++
			response = `{"access_token":"synthetic","expires_in":3600}`
		case "/v1.0/contact/users/search":
			var body struct{ Offset int }
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.Offset != 90+10*searches {
				t.Fatal("unexpected page", body.Offset)
			}
			searches++
			var ids []string
			for i := range DirectoryPageSize {
				ids = append(ids, fmt.Sprintf("user%d", body.Offset+i))
			}
			raw, _ := json.Marshal(ids)
			response = fmt.Sprintf(`{"list":%s,"hasMore":true}`, raw)
		case "/topapi/v2/user/get":
			id := fmt.Sprintf("user%d", 90+details)
			response = fmt.Sprintf(`{"errcode":0,"result":{"userid":%q,"unionid":%q,"name":"Example"}}`, id, id)
			details++
		default:
			t.Fatal(r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(response)), Header: make(http.Header)}, nil
	})
	err := c.SearchEmployees(t.Context(), "demo", "app", "synthetic-secret", "Example", 90, func(pos int, _ DirectoryEmployee) bool {
		return pos < 100
	})
	if err != nil || tokens != 1 || searches != 2 || details != 11 {
		t.Fatal(err, tokens, searches, details)
	}
}

func TestSearchEmployeeFailures(t *testing.T) {
	const permission = `{"code":"Forbidden.AccessDenied.AccessTokenPermissionDenied","message":"private diagnostic"}`
	for _, tc := range []struct {
		name   string
		stage  DirectoryOperation
		status int
		body   string
		want   error
	}{
		{"search permission", EmployeeSearch, 403, permission, ErrDirectoryPermission},
		{"unrecognized denial", EmployeeSearch, 403, `{"code":"Forbidden"}`, ErrUnavailable},
		{"misleading permission", EmployeeSearch, 503, permission, ErrUnavailable},
		{"misleading revocation", EmployeeSearch, 400, `{"code":"unauthorized.client"}`, ErrUnavailable},
		{"throttled without JSON", EmployeeSearch, 429, "", ErrRateLimited},
		{"timeout", EmployeeSearch, 0, "", ErrUnavailable},
		{"detail permission", EmployeeDetail, 200, `{"errcode":60011}`, ErrDirectoryPermission},
		{"detail throttled", EmployeeDetail, 200, `{"errcode":90014}`, ErrRateLimited},
		{"detail per-app throttle", EmployeeDetail, 200, `{"errcode":"90018"}`, ErrRateLimited},
		{"detail malformed", EmployeeDetail, 200, `{}`, ErrUnavailable},
		{"application revoked", ApplicationToken, 400, `{"code":"unauthorized.client"}`, ErrAuthorizationDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := New()
			client.http.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				var stage DirectoryOperation
				var body string
				switch r.URL.Path {
				case "/v1.0/oauth2/demo/token":
					stage, body = ApplicationToken, `{"access_token":"synthetic","expires_in":3600}`
				case "/v1.0/contact/users/search":
					stage, body = EmployeeSearch, `{"list":["one"],"hasMore":false}`
				case "/topapi/v2/user/get":
					stage = EmployeeDetail
				default:
					t.Fatal("unexpected provider call")
				}
				status := 200
				if stage == tc.stage {
					if tc.status == 0 {
						return nil, context.DeadlineExceeded
					}
					status, body = tc.status, tc.body
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			err := client.SearchEmployees(t.Context(), "demo", "app", "synthetic-secret", "Example", 0, func(int, DirectoryEmployee) bool {
				t.Fatal("unexpected candidate")
				return false
			})
			failure, ok := errors.AsType[*DirectoryError](err)
			if !ok || failure.Operation != tc.stage || !errors.Is(err, tc.want) || strings.Contains(err.Error(), "private") {
				t.Fatalf("unexpected directory response: %v", err)
			}
		})
	}
}

func TestSearchEmployeesUsesScopedDetailsAndKeepsNamesDistinct(t *testing.T) {
	for _, denied := range []bool{false, true} {
		c := New()
		details := 0
		c.http.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var response string
			switch r.URL.Path {
			case "/v1.0/oauth2/demo/token":
				response = `{"access_token":"synthetic","expires_in":3600}`
			case "/v1.0/contact/users/search":
				var body struct {
					Query        string `json:"queryWord"`
					Offset, Size int
				}
				if json.NewDecoder(r.Body).Decode(&body) != nil || body.Query != "Example" || body.Offset != 10 || body.Size != 10 || r.Header.Get("x-acs-dingtalk-access-token") != "synthetic" {
					t.Fatal("incorrect search request")
				}
				response = `{"list":["one","two"],"hasMore":false}`
			case "/topapi/v2/user/get":
				var body map[string]string
				if json.NewDecoder(r.Body).Decode(&body) != nil || r.URL.Query().Get("access_token") != "synthetic" {
					t.Fatal("incorrect detail request")
				}
				id := body["userid"]
				details++
				response = fmt.Sprintf(`{"errcode":0,"result":{"userid":%q,"unionid":%q,"name":"Example","job_number":%q,"title":"Engineer","mobile":"not exposed"}}`, id, "union-"+id, id)
				if denied && details == 2 {
					response = `{"errcode":50004}`
				}
			default:
				t.Fatalf("unexpected provider path %s", r.URL.Path)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(response)), Header: make(http.Header)}, nil
		})
		var items []DirectoryEmployee
		err := c.SearchEmployees(t.Context(), "demo", "app", "synthetic-secret", "Example", 10, func(_ int, item DirectoryEmployee) bool {
			items = append(items, item)
			return true
		})
		if denied {
			if failure, ok := errors.AsType[*DirectoryError](err); !ok || failure.Operation != EmployeeDetail || details != 2 {
				t.Fatal("inaccessible detail did not stop the search", err)
			}
			continue
		}
		if err != nil || len(items) != 2 || items[0].Name != items[1].Name || items[0].UnionID == items[1].UnionID || items[1].JobNumber != "two" {
			t.Fatalf("incorrect candidates: %v %v", items, err)
		}
	}
}
