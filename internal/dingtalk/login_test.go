package dingtalk

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zhizhun-tech/memberid/internal/directory"
)

func loginResponses() []string {
	return []string{`{"accessToken":"synthetic-user-token","corpId":"example-corp"}`, `{"unionId":"example-union","mobile":"untrusted-contact","email":"unverified@example.invalid"}`, `{"access_token":"synthetic-application-token","expires_in":7200}`, `{"errcode":0,"result":{"userid":"example-employee","contact_type":0}}`, `{"errcode":0,"result":{"userid":"example-employee","unionid":"example-union","name":"Example Member","dept_id_list":[17,23]}}`}
}

func loginTransport(t *testing.T, responses []string) (*Client, *int) {
	t.Helper()
	return memberTransport(t, responses, 0)
}

func memberTransport(t *testing.T, responses []string, start int) (*Client, *int) {
	t.Helper()
	client := New()
	calls := new(int)
	client.http.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		index := *calls + start
		*calls++
		if index >= len(responses) {
			t.Fatal("unexpected additional provider call")
		}
		paths := []string{"/v1.0/oauth2/userAccessToken", "/v1.0/contact/users/me", "/v1.0/oauth2/example-corp/token", "/topapi/user/getbyunionid", "/topapi/v2/user/get", "/topapi/v2/department/get"}
		if r.URL.Path != paths[index] {
			t.Fatal("wrong provider request order")
		}
		if index < 3 && r.URL.Host != "api.dingtalk.com" || index >= 3 && r.URL.Host != "oapi.dingtalk.com" || r.URL.Scheme != "https" {
			t.Fatal("provider request changed origin")
		}
		if index == 1 {
			if r.Method != "GET" || r.Header.Get("x-acs-dingtalk-access-token") != "synthetic-user-token" {
				t.Fatal("wrong user credential transport")
			}
		} else {
			if r.Method != "POST" {
				t.Fatal("wrong provider request method")
			}
			var body map[string]any
			if json.NewDecoder(r.Body).Decode(&body) != nil {
				t.Fatal("invalid provider JSON")
			}
			switch index {
			case 0:
				if len(body) != 4 || body["grantType"] != "authorization_code" || body["clientId"] != "example-client" || body["clientSecret"] != "synthetic-secret" || body["code"] != "synthetic-code" {
					t.Fatal("wrong code exchange")
				}
			case 2:
				if body["grant_type"] != "client_credentials" || body["client_id"] != "example-client" || body["client_secret"] != "synthetic-secret" {
					t.Fatal("wrong corporation credential")
				}
			case 3:
				if body["unionid"] != "example-union" {
					t.Fatal("wrong subject lookup")
				}
			case 5:
				if body["dept_id"] != float64(17) {
					t.Fatal("wrong department")
				}
			case 4:
				if body["userid"] != "example-employee" {
					t.Fatal("wrong Member lookup")
				}
			}
		}
		if index >= 3 && (r.URL.Query().Get("access_token") != "synthetic-application-token" || r.Header.Get("x-acs-dingtalk-access-token") != "") {
			t.Fatal("directory request used the user token")
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(responses[index]))}, nil
	})
	return client, calls
}

func TestBackgroundMembershipRequestSpacing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, calls := memberTransport(t, loginResponses(), 2)
		ctx := directory.WithRequestBudget(t.Context(), &directory.RequestBudget{Spacing: 100 * time.Millisecond})
		start := time.Now()
		if _, err := client.VerifyMember(ctx, "example-corp", "example-client", "synthetic-secret", Subject{UnionID: "example-union"}, nil); err != nil {
			t.Fatal(err)
		}
		if *calls != 3 || time.Since(start) != 200*time.Millisecond {
			t.Fatal("expected a gap before both directory calls", *calls, time.Since(start))
		}
	})
}

func TestLoginVerifiesCorporationAndDirectoryMembership(t *testing.T) {
	client, calls := loginTransport(t, loginResponses())
	member, err := client.Login(t.Context(), "example-corp", "example-client", "synthetic-secret", "synthetic-code", nil)
	if err != nil || *calls != 5 || member.UnionID != "example-union" || member.UserID != "example-employee" || member.DisplayName != "Example Member" || !reflect.DeepEqual(member.DepartmentIDs, []string{"17", "23"}) {
		t.Fatal("failed verified membership", err)
	}
}

func TestLoginRejectsUncertainOrConflictingEvidence(t *testing.T) {
	for _, test := range []struct {
		name     string
		step     int
		response string
	}{
		{"wrong corporation", 0, `{"accessToken":"synthetic-user-token","corpId":"different-corp"}`},
		{"missing corporation", 0, `{"accessToken":"synthetic-user-token"}`},
		{"missing union", 1, `{"mobile":"untrusted-contact","email":"unverified@example.invalid"}`},
		{"directory denial", 3, `{"errcode":60121,"errmsg":"private directory details"}`},
		{"missing status", 3, `{"result":{"userid":"example-employee","contact_type":0}}`},
		{"external contact", 3, `{"errcode":0,"result":{"userid":"example-employee","contact_type":1}}`},
		{"unknown contact", 3, `{"errcode":0,"result":{"userid":"example-employee"}}`},
		{"wrong union", 4, `{"errcode":0,"result":{"userid":"example-employee","unionid":"different-union"}}`},
		{"wrong employee", 4, `{"errcode":0,"result":{"userid":"different-employee","unionid":"example-union"}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			responses := loginResponses()
			responses[test.step] = test.response
			client, calls := loginTransport(t, responses)
			member, err := client.Login(t.Context(), "example-corp", "example-client", "synthetic-secret", "synthetic-code", nil)
			want := ErrUnavailable
			if test.name == "external contact" {
				want = ErrNotMember
			}
			if test.name == "wrong union" || test.name == "wrong employee" {
				want = ErrIdentityConflict
			}
			if !errors.Is(err, want) || member.UnionID != "" || *calls != test.step+1 {
				t.Fatal("uncertain evidence admitted or retried", err)
			}
		})
	}
}

func TestOptionalDepartmentEvidencePreservesUnknownAndEmpty(t *testing.T) {
	for _, test := range []struct {
		raw  string
		want []string
	}{{"null", nil}, {`"unavailable"`, nil}, {`[17,17]`, nil}, {`[0]`, nil}, {`["17"]`, nil}, {`[]`, []string{}}, {`[17,23]`, []string{"17", "23"}}} {
		if actual := departments(json.RawMessage(test.raw)); !reflect.DeepEqual(actual, test.want) {
			t.Fatal("optional department state changed")
		}
	}
	responses := loginResponses()
	responses[4] = `{"errcode":"0","result":{"userid":"example-employee","unionid":"example-union","dept_id_list":"unavailable"}}`
	client, _ := loginTransport(t, responses)
	member, err := client.Login(t.Context(), "example-corp", "example-client", "synthetic-secret", "synthetic-code", nil)
	if err != nil || member.DepartmentIDs != nil {
		t.Fatal("optional evidence invalidated membership", err)
	}
}

func TestDirectoryVerificationNeedsOnlyApplicationCredentials(t *testing.T) {
	client, calls := memberTransport(t, loginResponses(), 2)
	member, err := client.VerifyMember(t.Context(), "example-corp", "example-client", "synthetic-secret", Subject{UnionID: "example-union"}, nil)
	if err != nil || *calls != 3 || member.UnionID != "example-union" || member.UserID != "example-employee" {
		t.Fatal("directory verification required fresh user authorization", err)
	}
}

func TestSelectedDirectoryField(t *testing.T) {
	for _, tc := range []struct{ source, fields, want string }{
		{"none", `"email":"other@example.com"`, ""},
		{"email", `"email":"First@example.com","org_email":"other@example.com"`, "First@example.com"},
		{"enterpriseEmail", `"email":"other@example.com","org_email":"Work@example.com"`, "Work@example.com"},
		{"jobNumber", `"job_number":"A-045","email":7`, "A-045"},
		{"jobNumber", `"job_number":"A-045","job_number":"Other"`, ""},
	} {
		responses := loginResponses()
		responses[4] = strings.Replace(responses[4], `"name":`, tc.fields+`,"name":`, 1)
		client, _ := loginTransport(t, responses)
		field := directory.Fields{Source: tc.source, EmailSource: "enterpriseEmail", NameSource: "name"}
		_, err := client.Login(t.Context(), "example-corp", "example-client", "synthetic-secret", "synthetic-code", &field)
		if tc.source == "email" && (field.Email == nil || *field.Email != "other@example.com") {
			t.Fatal("profile used username source")
		}
		if err != nil || field.Value != tc.want || field.DisplayName == "" {
			t.Fatal(tc.source, err)
		}
	}
}

func TestDingTalkWorkFields(t *testing.T) {
	for _, tc := range []struct{ ids, order, reply, want string }{
		{"[17]", "", "{\"errcode\":0,\"result\":{\"dept_id\":17,\"name\":\"Research\"}}", "Research"},
		{"[17]", "", `{"errcode":0,"result":{"dept_id":99,"name":"Other"}}`, "?"},
		{"[17]", "", `{"errcode":60011}`, "?"},
		{"[17,23]", "", "", "?"},
		{"[17]", `,"dept_order_list":[{"dept_id":23}]`, "", "?"},
		{"null", "", "", "?"},
		{"[]", "", "", ""},
	} {
		replies := loginResponses()
		replies[4] = strings.Replace(replies[4], "[17,23]", tc.ids+tc.order+`,"job_number":"001","title":"Analyst","hired_date":1704067200000`, 1)
		if tc.reply != "" {
			replies = append(replies, tc.reply)
		}
		c, calls := memberTransport(t, replies, 2)
		fields := directory.Fields{Source: "jobNumber", WorkFields: directory.WorkKeys()}
		_, err := c.VerifyMember(t.Context(), "example-corp", "example-client", "synthetic-secret", Subject{UnionID: "example-union"}, &fields)
		if err != nil || *calls != len(replies)-2 || fields.EmployeeID == nil || *fields.EmployeeID != "001" || fields.Value != "001" || fields.JobTitle == nil || *fields.JobTitle != "Analyst" || fields.HireDate == nil || *fields.HireDate != "2024-01-01T00:00:00Z" {
			t.Fatal(tc, err)
		}
		if strings.Contains(tc.reply, "60011") != reflect.DeepEqual(fields.DeniedFields, []string{"department"}) {
			t.Fatal("department permission", tc)
		}
		if tc.want == "?" && fields.Department != nil || tc.want != "?" && (fields.Department == nil || *fields.Department != tc.want) {
			t.Fatal("wrong department", tc)
		}
	}
}
