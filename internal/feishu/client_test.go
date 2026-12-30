package feishu

import (
	"encoding/json"
	"errors"
	"golang.org/x/oauth2"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zhizhun-tech/memberid/internal/directory"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (fn transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func response(status int, payload string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(payload))}
}

func TestBackgroundMembershipThrottle(t *testing.T) {
	for _, status := range []int{429, 400} {
		synctest.Test(t, func(t *testing.T) {
			client := New()
			client.http.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.String() == applicationTokenURL {
					return response(200, `{"code":0,"access_token":"example-token","expires_in":3600,"token_type":"Bearer"}`), nil
				}
				res := response(status, `{"code":99991400}`)
				res.Header.Set("Retry-After", "30")
				res.Header.Set("x-ogw-ratelimit-reset", "45")
				return res, nil
			})
			budget := &directory.RequestBudget{Spacing: 80 * time.Millisecond}
			start := time.Now()
			_, err := client.Membership(directory.WithRequestBudget(t.Context(), budget), "cli_example", "example-secret", "ou_example", nil)
			if !errors.Is(err, ErrRateLimited) || time.Since(start) != budget.Spacing || budget.RetryUntil.Sub(time.Now()) != 45*time.Second {
				t.Fatal(status, err, time.Since(start), budget.RetryUntil)
			}
		})
	}
}

func TestFeishuExchangeAndUserInfo(t *testing.T) {
	callback := "https://memberid.example.invalid/auth/feishu/callback"
	verifier := oauth2.GenerateVerifier()
	location, err := url.Parse(AuthorizationURL("cli_example", callback, "example-state", verifier))
	if err != nil || location.Query().Get("code_challenge") != oauth2.S256ChallengeFromVerifier(verifier) {
		t.Fatal("Feishu challenge does not match the verifier", err)
	}
	client := New()
	var requests int
	client.http.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		requests++
		switch r.URL.String() {
		case loginTokenURL:
			var body map[string]string
			if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json; charset=utf-8" || json.NewDecoder(r.Body).Decode(&body) != nil ||
				body["client_id"] != "cli_example" || body["client_secret"] != "example-secret" || body["grant_type"] != "authorization_code" ||
				body["code"] != "example-code" || body["code_verifier"] != verifier || body["redirect_uri"] != callback {
				t.Fatal("unexpected authorization code exchange")
			}
			return response(200, `{"code":0,"access_token":"example-token","expires_in":3600,"token_type":"Bearer"}`), nil
		case userInfoURL:
			if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer example-token" {
				t.Fatal("unexpected user info request")
			}
			return response(200, `{"code":0,"data":{"tenant_key":"example-tenant","open_id":"ou_example","name":"Example Member","mobile":"+8619900000001"}}`), nil
		default:
			t.Fatalf("unexpected destination %s", r.URL)
			return nil, nil
		}
	})
	profile, err := client.Login(t.Context(), "cli_example", "example-secret", callback, "example-code", verifier)
	if err != nil || profile != (Profile{"example-tenant", "ou_example", "Example Member"}) || requests != 2 {
		t.Fatal("login did not yield scoped user identity", err)
	}
}

func TestFeishuAuthorizationCheckClassifiesOnlyDefinitiveFailures(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		payload string
		want    error
	}{
		{"active", 200, `{"code":0,"access_token":"example-token","expires_in":3600,"token_type":"Bearer"}`, nil},
		{"missing installation", 400, `{"code":20009}`, ErrAuthorizationDenied},
		{"disabled application", 400, `{"code":20069}`, ErrAuthorizationDenied},
		{"secret rejected", 400, `{"code":20002,"error_description":"credential diagnostic"}`, ErrUnavailable},
		{"invalid envelope", 200, `{"access_token":"example-token","expires_in":3600,"token_type":"Bearer"}`, ErrUnavailable},
		{"oversized", 200, strings.Repeat("x", (64<<10)+1), ErrUnavailable},
		{"redirect", 307, "", ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := New()
			requests := 0
			client.http.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
				requests++
				if r.URL.String() != applicationTokenURL || r.Method != http.MethodPost || r.ParseForm() != nil ||
					r.PostForm.Get("grant_type") != "client_credentials" || r.PostForm.Get("client_id") != "cli_example" || r.PostForm.Get("client_secret") != "example-secret" {
					t.Fatal("unexpected credential-validation request")
				}
				res := response(tc.status, tc.payload)
				res.Header.Set("Location", "https://unexpected.example.invalid")
				return res, nil
			})
			if err := client.CheckAuthorization(t.Context(), "cli_example", "example-secret"); !errors.Is(err, tc.want) || requests != 1 {
				t.Fatal("unexpected authorization result", err, requests)
			}
		})
	}
}

func TestMembershipRequiresExplicitScopedEmployeeEvidence(t *testing.T) {
	for _, test := range []struct {
		name     string
		status   int
		body     string
		departed bool
		want     error
	}{
		{"present", 200, `{"code":0,"data":{"user":{"open_id":"ou_example","name":"Alex","en_name":"A. Smith","employee_no":"A-045","email":"other@example.com","status":{"is_resigned":false,"is_activated":true,"is_frozen":false,"is_exited":false,"is_unjoin":false}}}}`, false, nil},
		{"departed", 200, `{"code":0,"data":{"user":{"open_id":"ou_example","status":{"is_resigned":true}}}}`, true, nil},
		{"unknown user", 200, `{"code":41001}`, false, ErrMembershipUnknown},
		{"permission", 403, `{"code":41050}`, false, ErrPermissionDenied},
		{"missing status scope", 200, `{"code":0,"data":{"user":{"open_id":"ou_example"}}}`, false, ErrMembershipUnknown},
		{"different app subject", 200, `{"code":0,"data":{"user":{"open_id":"ou_other","status":{"is_resigned":true}}}}`, false, ErrMembershipUnknown},
		{"frozen", 200, `{"code":0,"data":{"user":{"open_id":"ou_example","status":{"is_resigned":false,"is_activated":true,"is_frozen":true,"is_exited":false,"is_unjoin":false}}}}`, false, ErrMembershipUnknown},
		{"incomplete restoration", 200, `{"code":0,"data":{"user":{"open_id":"ou_example","status":{"is_resigned":false}}}}`, false, ErrMembershipUnknown},
		{"ambiguous denial", 400, `{"code":20009}`, false, ErrUnavailable},
		{"not found", 404, `{"code":41001}`, false, ErrUnavailable},
		{"throttled", 429, "", false, ErrRateLimited},
		{"outage", 503, `{"code":0}`, false, ErrUnavailable},
		{"redirect", 307, `{}`, false, ErrUnavailable},
		{"oversized", 200, strings.Repeat("x", (64<<10)+1), false, ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := New()
			calls := 0
			client.http.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if calls == 1 {
					if r.URL.String() != applicationTokenURL || r.Method != "POST" || r.ParseForm() != nil || r.PostForm.Get("client_id") != "cli_example" || r.PostForm.Get("client_secret") != "example-secret" {
						t.Fatal("wrong application credential exchange")
					}
					return response(200, `{"code":0,"access_token":"example-token","expires_in":3600,"token_type":"Bearer"}`), nil
				}
				if r.Method != "GET" || r.URL.String() != "https://open.feishu.cn/open-apis/contact/v3/users/ou_example?user_id_type=open_id" || r.Header.Get("Authorization") != "Bearer example-token" {
					t.Fatal("unscoped membership lookup")
				}
				return response(test.status, test.body), nil
			})
			field := directory.Fields{Source: "jobNumber", EmailSource: "email", NameSource: "englishName"}
			departed, err := client.Membership(t.Context(), "cli_example", "example-secret", "ou_example", &field)
			if test.name == "present" && (field.DisplayName != "A. Smith" || field.Value != "A-045" || field.Email == nil || *field.Email != "other@example.com") {
				t.Fatal("missing employee number")
			}
			if departed != test.departed || !errors.Is(err, test.want) || calls != 2 {
				t.Fatal("unexpected membership evidence", departed, err, calls)
			}
		})
	}
}

func TestTransportFailureStaysUnavailable(t *testing.T) {
	client := New()
	client.http.Transport = transportFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("private upstream address")
	})
	err := client.CheckAuthorization(t.Context(), "cli_example", "example-secret")
	if err != ErrTransport || !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrAuthorizationDenied) {
		t.Fatal(err)
	}
}

func TestFeishuWorkFields(t *testing.T) {
	for _, tc := range []struct{ members, want string }{
		{`"department_ids":["od_a"]`, "Design"},
		{`"department_ids":["od_a"]`, "denied"},
		{`"department_ids":["od_b","od_a"],"orders":[{"department_id":"od_b","is_primary_dept":false},{"department_id":"od_a","is_primary_dept":true}]`, "Design"},
		{`"department_ids":["od_a","od_b"]`, "?"},
		{`"department_ids":["od_a","od_b"],"orders":[{"department_id":"od_a","is_primary_dept":true}]`, "?"},
		{`"department_ids":["od_a"],"orders":[{"department_id":"od_a","is_primary_dept":false}]`, "?"},
		{`"department_ids":["od_a","od_b"],"orders":[{"department_id":"od_a","is_primary_dept":true},{"department_id":"od_b","is_primary_dept":true}]`, "?"},
		{`"department_ids":[]`, ""},
	} {
		c := New()
		calls := 0
		c.http.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			switch calls {
			case 1:
				return response(200, `{"code":0,"access_token":"example-token","expires_in":3600,"token_type":"Bearer"}`), nil
			case 2:
				return response(200, `{"code":0,"data":{"user":{"open_id":"ou_example","employee_no":"0002","job_title":"","join_time":1704067200,"status":{"is_resigned":false,"is_activated":true,"is_frozen":false,"is_exited":false,"is_unjoin":false},`+tc.members+`}}}`), nil
			default:
				if tc.want == "denied" {
					return response(403, `{"code":99991672}`), nil
				}
				if tc.want != "Design" || r.URL.Path != "/open-apis/contact/v3/departments/od_a" || r.Header.Get("Authorization") != "Bearer example-token" {
					t.Fatal("unexpected department request", tc)
				}
				return response(200, `{"code":0,"data":{"department":{"open_department_id":"od_a","name":"Design"}}}`), nil
			}
		})
		fields := directory.Fields{WorkFields: directory.WorkKeys()}
		left, err := c.Membership(t.Context(), "cli_example", "example-secret", "ou_example", &fields)
		if err != nil || left || fields.EmployeeID == nil || *fields.EmployeeID != "0002" || fields.JobTitle == nil || *fields.JobTitle != "" || fields.HireDate == nil || *fields.HireDate != "2024-01-01T00:00:00Z" {
			t.Fatal(tc, err)
		}
		if tc.want == "denied" {
			if fields.Department != nil || len(fields.DeniedFields) != 1 || fields.DeniedFields[0] != "department" {
				t.Fatal("department permission", tc)
			}
			continue
		}
		if tc.want == "?" && fields.Department != nil || tc.want != "?" && (fields.Department == nil || *fields.Department != tc.want) {
			t.Fatal("department", tc)
		}
	}
}
