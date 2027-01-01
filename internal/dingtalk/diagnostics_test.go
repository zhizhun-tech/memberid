package dingtalk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
)

func TestDirectoryDiagnostics(t *testing.T) {
	const requestID = "54ae227c-77ba-42df-9610-9a70153a800a"
	token := strings.Repeat("abcd", 8)
	employee := strings.Repeat("ef01", 8)
	for _, tc := range []struct {
		name                           string
		stage                          DirectoryOperation
		status                         int
		header, body, reason, code, id string
	}{
		{"application denial", ApplicationToken, 400, requestID, `{"code":"unauthorized.client","message":"private"}`, "authorization_denied", "unauthorized.client", requestID},
		{"request timeout", EmployeeSearch, 0, "", "", "timeout", "", ""},
		{"denied", EmployeeSearch, 403, "", `{"code":"Forbidden.AccessDenied.AccessTokenPermissionDenied","message":"private","requestId":"` + requestID + `"}`, "permission_denied", "Forbidden.AccessDenied.AccessTokenPermissionDenied", requestID},
		{"missing ID", EmployeeSearch, 429, "", "", "rate_limited", "", ""},
		{"header without body", EmployeeSearch, 429, requestID, "", "rate_limited", "", requestID},
		{"matching header and body", EmployeeSearch, 503, requestID, `{"requestId":"` + requestID + `"}`, "unavailable", "", requestID},
		{"malformed page", EmployeeSearch, 200, requestID, `{"list":null}`, "unavailable", "", requestID},
		{"legacy ID", EmployeeDetail, 200, "", `{"errcode":"60011","errmsg":"private","request_id":"` + requestID + `"}`, "permission_denied", "60011", requestID},
		{"membership", MembershipLookup, 200, "", `{"errcode":90014,"request_id":"private@example.test"}`, "rate_limited", "90014", ""},
		{"token echoed", EmployeeSearch, 502, token, `{"code":"private","requestId":"` + token + `"}`, "unavailable", "", ""},
		{"token in malformed response", ApplicationToken, 200, token, `{"access_token":"` + token + `","requestId":"` + token + `"}`, "unavailable", "", ""},
		{"employee in malformed page", EmployeeSearch, 200, employee, `{"list":["` + employee + `"]}`, "unavailable", "", ""},
		{"employee echoed", EmployeeDetail, 200, employee, `{"errcode":"13800000000","request_id":"` + employee + `"}`, "unavailable", "", ""},
		{"unsafe values", EmployeeSearch, 400, "private\nheader", `{"code":"private@example.test","requestId":"https://example.test/?name=private"}`, "unavailable", "", ""},
		{"long value", EmployeeSearch, 503, strings.Repeat("a", 256), `{"code":"` + strings.Repeat("a", 512) + `","requestId":1234}`, "unavailable", "", ""},
		{"malformed JSON", EmployeeDetail, 502, "", `{"request_id":"private"`, "unavailable", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := New()
			client.http.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				var stage DirectoryOperation
				var body string
				switch r.URL.Path {
				case "/v1.0/oauth2/demo/token":
					stage, body = ApplicationToken, `{"access_token":"`+token+`","expires_in":3600}`
				case "/v1.0/contact/users/search":
					stage, body = EmployeeSearch, `{"list":["`+employee+`"],"hasMore":false}`
				case "/topapi/v2/user/get":
					stage = EmployeeDetail
				case "/topapi/user/getbyunionid":
					stage = MembershipLookup
				default:
					t.Fatal("unexpected request")
				}
				status := 200
				header := http.Header{}
				if stage == tc.stage {
					if tc.status == 0 {
						return nil, context.DeadlineExceeded
					}
					status, body = tc.status, tc.body
					header.Set("x-acs-request-id", tc.header)
				}
				return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			var err error
			if tc.stage == MembershipLookup {
				_, err = client.VerifyMember(t.Context(), "demo", "app", "private-secret", Subject{UnionID: "private-union"}, nil)
			} else {
				err = client.SearchEmployees(t.Context(), "demo", "app", "private-secret", "private-name", 0, func(int, DirectoryEmployee) bool { return true })
			}
			failure, ok := errors.AsType[*DirectoryError](err)
			if !ok {
				t.Fatal("expected directory failure")
			}
			var output bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&output, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })
			ref := failure.LogFailure()
			var event struct {
				RequestReference, Operation, Reason, ProviderCode, ProviderRequestID string
				HTTPStatus                                                           int
			}
			if json.Unmarshal(output.Bytes(), &event) != nil || ref == "" || event.RequestReference != ref || event.Operation != string(tc.stage) || event.Reason != tc.reason || event.HTTPStatus != tc.status || event.ProviderCode != tc.code || event.ProviderRequestID != tc.id {
				t.Fatalf("unexpected diagnostic: %s", output.String())
			}
			for _, forbidden := range []string{"private", "https://", "access_token", "queryWord", token, employee, "13800000000"} {
				if strings.Contains(output.String(), forbidden) {
					t.Fatal("sensitive data in diagnostic")
				}
			}
		})
	}
}
