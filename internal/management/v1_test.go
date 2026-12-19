package management

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

func TestV1Boundary(t *testing.T) {
	actor := uuid.NewString()
	verify := func(_ context.Context, token string) (identity.Principal, error) {
		switch token {
		case "verified":
			return identity.ManagementBearerPrincipal(actor, uuid.NewString(), uuid.NewString()), nil
		case "unavailable":
			return identity.Principal{}, identity.ErrManagementVerificationUnavailable
		}
		return identity.Principal{}, identity.ErrManagementSession
	}
	routes := http.NewServeMux()
	RegisterV1(routes, &identity.ManagementService{}, "https://issuer.example.test")
	h := NewV1(routes, verify)
	const me = "/api/v1/me"
	const check = me + "/identity-switch-checks"
	const invalid = `Bearer error="invalid_token"`
	const missing = `Bearer realm="MemberID management"`
	const verified = "Bearer verified"
	for _, tc := range []struct {
		method, path, auth, header, body string
		status                           int
		code, challenge                  string
	}{
		{"GET", me, "", "Cookie", "", 401, "unauthorized", missing},
		{"GET", me, "Bearer other", "", "", 401, "invalid_token", invalid},
		{"GET", me, verified, "Authorization", "", 401, "unauthorized", missing},
		{"GET", me, verified, "Origin", "", 403, "browser_access_denied", ""},
		{"GET", me, verified, "Cookie", "", 403, "browser_access_denied", ""},
		{"GET", me, "Bearer unavailable", "", "", 503, "temporarily_unavailable", ""},
		{"GET", me + "?other=true", verified, "", "", 400, "invalid_request", ""},
		{"GET", me + "/identities?limit=1&limit=2", verified, "", "", 400, "invalid_request", ""},
		{"GET", me + "/identities?after=invalid", verified, "", "", 400, "invalid_request", ""},
		{"GET", me + "/unknown", "", "", "", 401, "unauthorized", missing},
		{"GET", me + "/unknown", verified, "", "", 404, "not_found", ""},
		{"PUT", me, verified, "", "", 405, "method_not_allowed", ""},
		{"POST", check, verified, "Content-Type", "{}", 415, "json_required", ""},
		{"POST", check, verified, "", `{"sourceGrantId":null}`, 400, "invalid_request", ""},
		{"POST", check, verified, "", `{"sourceGrantId":"","targetMemberId":""}`, 400, "invalid_request", ""},
		{"POST", check, verified, "", `{"sourceGrantId":"` + uuid.NewString() + `","targetMemberId":"` + uuid.NewString() + `"}`, 403, "forbidden", ""},
	} {
		t.Run(tc.method+" "+tc.path+" "+tc.code, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			r.Header.Set("Content-Type", "application/json")
			if tc.auth != "" {
				r.Header.Set("Authorization", tc.auth)
			}
			if tc.header == "Content-Type" {
				r.Header.Set(tc.header, "text/plain")
			} else if tc.header != "" {
				r.Header.Add(tc.header, "untrusted")
			}
			r.Header.Set(RequestIDHeader, "untrusted")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			checkProblem(t, w, tc.status, tc.code, tc.challenge)
		})
	}
}

func TestV1OperationErrors(t *testing.T) {
	for _, tc := range []struct {
		err             error
		status          int
		code, challenge string
	}{
		{identity.ErrRecentAuthentication, 401, "insufficient_user_authentication", `Bearer error="insufficient_user_authentication", max_age="300"`},
		{identity.ErrConflict, 409, "conflict", ""},
		{&identity.AdministratorImpact{LosesOwnAccess: true}, 409, "administrator_impact_required", ""},
		{identity.ErrManagementSession, 403, "forbidden", ""},
		{identity.ErrProviderUnavailable, 503, "provider_unavailable", ""},
		{errors.New("private database detail"), 500, "internal_error", ""},
	} {
		t.Run(tc.code, func(t *testing.T) {
			r := httptest.NewRequest("PUT", "/api/v1/test", nil)
			id := uuid.NewString()
			r.Header.Set(RequestIDHeader, id)
			w := httptest.NewRecorder()
			withV1Responses(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				respond(w, http.StatusOK, nil, tc.err)
			})).ServeHTTP(w, r)
			checkProblem(t, w, tc.status, tc.code, tc.challenge)
			if w.Header().Get(RequestIDHeader) != id || strings.Contains(w.Body.String(), "private database detail") ||
				(strings.Contains(w.Body.String(), `"impact"`) != (tc.code == "administrator_impact_required")) {
				t.Fatal(w.Header(), w.Body.String())
			}
		})
	}
}

func checkProblem(t *testing.T, w *httptest.ResponseRecorder, status int, code, challenge string) {
	t.Helper()
	var body map[string]any
	id, err := uuid.Parse(w.Header().Get(RequestIDHeader))
	if err != nil || id.Version() != 4 || w.Code != status || w.Header().Get("WWW-Authenticate") != challenge ||
		w.Header().Get("Content-Type") != "application/problem+json" || json.Unmarshal(w.Body.Bytes(), &body) != nil ||
		body["requestId"] != id.String() || body["status"] != float64(status) || body["code"] != code || body["title"] != http.StatusText(status) {
		t.Fatal(w.Code, w.Header(), w.Body.String())
	}
}
