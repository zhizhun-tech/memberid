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
	for _, denied := range []bool{false, true} {
		errorsJSON := ""
		if denied {
			errorsJSON = `"abnormals":[{"id":"ou_test","field_errors":{"base_info.departments.name":1000,"work_info.job_number":1000,"work_info.join_date":1000}}],`
		}
		payload = `{"code":0,"data":{` + errorsJSON + `"employees":[{"base_info":{"employee_id":"ou_test","active_status":2,"is_resigned":false,"departments":[{"department_id":"one","name":{"default_value":"Quality"}}],"employee_order_in_departments":[{"department_id":"one"}]},"work_info":{"job_number":"001","job_title":{"job_title_name":{"default_value":""}},"join_date":"2025-02-01"}}]}}`
		fields := directory.Fields{WorkFields: directory.WorkKeys()}
		if _, err := c.Employee(t.Context(), "cli_example", "synthetic", "ou_test", &fields); err != nil || fields.JobTitle == nil || *fields.JobTitle != "" {
			t.Fatal("optional work data", err)
		}
		if denied {
			if len(fields.DeniedFields) != 3 || fields.EmployeeID != nil || fields.Department != nil || fields.HireDate != nil {
				t.Fatal("denied field applied")
			}
		} else if fields.EmployeeID == nil || *fields.EmployeeID != "001" || fields.Department == nil || *fields.Department != "Quality" || fields.HireDate == nil || *fields.HireDate != "2025-02-01T00:00:00Z" {
			t.Fatal("missing employee fields")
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
