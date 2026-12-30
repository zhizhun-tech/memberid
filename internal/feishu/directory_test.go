package feishu

import (
	"encoding/json"
	"errors"
	"github.com/zhizhun-tech/memberid/internal/directory"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestFeishuDirectoryScope(t *testing.T) {
	c := New()
	payload := `{"code":0,"data":{"employees":[{"base_info":{"employee_id":"ou_test","name":{"name":{"default_value":"Alex","i18n_value":{"zh_cn":"小明"}}},"departments":[{"name":{"default_value":"Quality"}}],"email":"private@example.invalid","mobile":"12345"},"work_info":{"job_number":"00123","job_title":{"job_title_name":{"default_value":"Engineer"}}}}],"page_response":{"has_more":true,"page_token":"next"}}}`
	status := 200
	c.http.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() == applicationTokenURL {
			return response(200, `{"code":0,"access_token":"tenant","token_type":"Bearer","expires_in":60}`), nil
		}
		body, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || r.URL.Query().Get("employee_id_type") != "open_id" || r.Header.Get("Authorization") != "Bearer tenant" || strings.Contains(string(body), "email") || strings.Contains(string(body), "mobile") {
			t.Fatal("scope", r.URL, string(body))
		}
		return response(status, payload), nil
	})
	items, next, err := c.SearchEmployees(t.Context(), "cli_example", "synthetic", "小明", "")
	raw, _ := json.Marshal(items)
	if err != nil || next != "next" || len(items) != 1 || items[0].Department != "Quality" || items[0].Title != "Engineer" || items[0].JobNumber != "00123" || !strings.Contains(string(raw), "小明") || strings.Contains(string(raw), "private") {
		t.Fatal(err, string(raw))
	}
	for _, tc := range []struct {
		fields  string
		waiting string
		denied  bool
	}{
		{`"active_status":"5","is_resigned":false`, "acceptance", false},
		{`"active_status":1,"is_resigned":false`, "activation", false},
		{`"active_status":2,"is_resigned":false`, "", false},
		{`"active_status":3,"is_resigned":false`, "", true},
		{`"active_status":2,"is_resigned":true`, "", true},
		{`"active_status":2`, "", true},
		{`"is_resigned":false`, "", true},
	} {
		payload = `{"code":0,"data":{"employees":[{"base_info":{"employee_id":"ou_test","name":{"name":{"default_value":"Default"}} ,` + tc.fields + `},"work_info":{"job_number":"123"}}]}}`
		field := directory.Fields{Source: "jobNumber", NameSource: "englishName"}
		e, err := c.Employee(t.Context(), "cli_example", "synthetic", "ou_test", &field)
		if (err != nil || e.Frozen || e.Departed) != tc.denied || e.Waiting != tc.waiting || field.Value != "123" || (err == nil && field.DisplayName != "Default") {
			t.Fatal(tc, e, err)
		}
	}
	for _, tc := range []struct {
		status  int
		payload string
		want    error
	}{
		{429, "unavailable", ErrRateLimited},
		{200, `{"code":99991672,"msg":"private"}`, ErrPermissionDenied},
		{200, `{"code":0,"data":{"abnormals":[{"id":"ou_test","field_errors":{"base_info.is_resigned":1000}}]}}`, ErrPermissionDenied},
		{200, `{"code":0,"data":{"employees":[]}}`, ErrMembershipUnknown},
		{503, "private", ErrUnavailable},
	} {
		status, payload = tc.status, tc.payload
		if _, err := c.Employee(t.Context(), "cli_example", "synthetic", "ou_test", nil); !errors.Is(err, tc.want) || strings.Contains(err.Error(), "private") {
			t.Fatal(tc, err)
		}
	}
}
