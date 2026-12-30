package feishu

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/zhizhun-tech/memberid/internal/directory"
	"net/http"
	"strings"
	"time"
)

var ErrRateLimited = errors.New("Feishu rate limit")

type DirectoryError struct {
	Operation string
	Cause     error
}

func (e *DirectoryError) Error() string { return e.Operation + ": " + e.Cause.Error() }
func (e *DirectoryError) Unwrap() error { return e.Cause }

type Employee struct {
	OpenID, Name, Department, Title, JobNumber string
	Names                                      []string
	Waiting                                    string
	Departed, Frozen, Cancelled                bool
}
type localized struct {
	Default *string           `json:"default_value"`
	Values  map[string]string `json:"i18n_value"`
}

// Malformed optional translations cannot invalidate employment evidence.
func (l *localized) UnmarshalJSON(raw []byte) error {
	type value localized
	var parsed value
	if json.Unmarshal(raw, &parsed) == nil {
		*l = localized(parsed)
	} else {
		*l = localized{}
	}
	return nil
}

func (l localized) display() string {
	if l.Default != nil && *l.Default != "" {
		return *l.Default
	}
	for _, key := range []string{"zh_cn", "en_us", "ja_jp"} {
		if l.Values[key] != "" {
			return l.Values[key]
		}
	}
	return ""
}

type employeeRecord struct {
	Base struct {
		ID   string `json:"employee_id"`
		Name struct {
			Name localized `json:"name"`
		} `json:"name"`
		Departments []struct {
			ID   string    `json:"department_id"`
			Name localized `json:"name"`
		} `json:"departments"`
		Order      json.RawMessage `json:"employee_order_in_departments"`
		Active     json.Number     `json:"active_status"`
		Resigned   *bool           `json:"is_resigned"`
		Email      directory.Field `json:"email"`
		Enterprise directory.Field `json:"enterprise_email"`
	} `json:"base_info"`
	Work struct {
		Title struct {
			Name localized `json:"job_title_name"`
		} `json:"job_title"`
		Join  directory.Field `json:"join_date"`
		Job   directory.Field `json:"job_number"`
		Staff json.Number     `json:"staff_status"`
	} `json:"work_info"`
}
type employeeResponse struct {
	Code *int `json:"code"`
	Data struct {
		Records []json.RawMessage `json:"employees"`
		Page    struct {
			More *bool  `json:"has_more"`
			Next string `json:"page_token"`
		} `json:"page_response"`
		Errors []struct {
			ID     string         `json:"id"`
			Row    int            `json:"row_error"`
			Fields map[string]int `json:"field_errors"`
		} `json:"abnormals"`
	} `json:"data"`
}

func (c *Client) employees(ctx context.Context, id, secret, op string, body any) (employeeResponse, error) {
	var response employeeResponse
	token, err := c.applicationToken(ctx, id, secret)
	if err != nil {
		return response, &DirectoryError{"applicationToken", err}
	}
	data, _ := json.Marshal(body)
	endpoint := "https://open.feishu.cn/open-apis/directory/v1/employees/" + op + "?employee_id_type=open_id"
	status := c.request(ctx, http.MethodPost, endpoint, "application/json; charset=utf-8", data, token, &response)
	switch {
	case status == transportFailure:
		err = ErrTransport
	case status == 429:
		err = ErrRateLimited
	case status == 403 || response.Code != nil && (*response.Code == 99991672 || *response.Code == 41050):
		err = ErrPermissionDenied
	case status != 200 || response.Code == nil || *response.Code != 0:
		err = ErrUnavailable
	default:
		return response, nil
	}
	operation := "employeeSearch"
	if op == "mget" {
		operation = "employeeDetail"
	}
	return response, &DirectoryError{operation, err}
}

func (c *Client) SearchEmployees(ctx context.Context, id, secret, q, page string) ([]Employee, string, error) {
	if strings.TrimSpace(q) == "" {
		return nil, "", ErrMembershipUnknown
	}
	response, err := c.employees(ctx, id, secret, "search", map[string]any{
		"query": q, "page_request": map[string]any{"page_size": 10, "page_token": page},
		"required_fields": []string{"base_info.employee_id", "base_info.name", "base_info.departments.name", "work_info.job_title.job_title_name", "work_info.job_number"},
	})
	if err != nil {
		return nil, "", err
	}
	data := response.Data
	if data.Page.More == nil || *data.Page.More && (data.Page.Next == "" || data.Page.Next == page) || len(data.Records) > 10 {
		return nil, "", &DirectoryError{"employeeSearch", ErrUnavailable}
	}
	var results []Employee
	for _, raw := range data.Records {
		var r employeeRecord
		var e Employee
		var field = directory.Fields{Source: "jobNumber"}
		field.Select(&r.Work.Job, nil, nil)
		if json.Unmarshal(raw, &r) != nil || !identifier.MatchString(r.Base.ID) {
			continue
		}
		e.OpenID = r.Base.ID
		e.Name = r.Base.Name.Name.display()
		for _, name := range r.Base.Name.Name.Values {
			e.Names = append(e.Names, name)
		}
		e.Title = r.Work.Title.Name.display()
		e.JobNumber = field.Value
		var departments []string
		for _, d := range r.Base.Departments {
			if name := d.Name.display(); name != "" {
				departments = append(departments, name)
			}
		}
		e.Department = strings.Join(departments, ", ")
		for _, a := range data.Errors {
			if a.ID != e.OpenID {
				continue
			}
			if a.Row != 0 || a.Fields["base_info.employee_id"] != 0 {
				e.OpenID = ""
			}
			if a.Fields["base_info.name"] != 0 {
				e.Name = ""
				e.Names = nil
			}
			if a.Fields["work_info.job_number"] != 0 {
				e.JobNumber = ""
			}
			if a.Fields["base_info.departments.name"] != 0 {
				e.Department = ""
			}
			if a.Fields["work_info.job_title.job_title_name"] != 0 {
				e.Title = ""
			}
		}
		if e.OpenID != "" {
			results = append(results, e)
		}
	}
	if !*data.Page.More {
		return results, "", nil
	}
	return results, data.Page.Next, nil
}

func (c *Client) Employee(ctx context.Context, id, secret, openID string, username *directory.Fields) (Employee, error) {
	var e Employee
	if !identifier.MatchString(openID) {
		return e, ErrMembershipUnknown
	}
	fields := []string{"base_info.employee_id", "base_info.active_status", "base_info.is_resigned", "work_info.staff_status"}
	var selected, mail string
	nameReadable := true
	unreadable := map[string]bool{}
	if username != nil {
		fields = append(fields, "base_info.name")
		selected = map[string]string{"jobNumber": "work_info.job_number", "email": "base_info.email", "enterpriseEmail": "base_info.enterprise_email"}[username.Source]
		if selected != "" {
			fields = append(fields, selected)
		}
		mail = map[string]string{"email": "base_info.email", "enterpriseEmail": "base_info.enterprise_email"}[username.EmailSource]
		if mail != "" && mail != selected {
			fields = append(fields, mail)
		}
		if username.Wants("employeeId") && selected != "work_info.job_number" {
			fields = append(fields, "work_info.job_number")
		}
		if username.Wants("jobTitle") {
			fields = append(fields, "work_info.job_title.job_title_name")
		}
		if username.Wants("employeeHireDate") {
			fields = append(fields, "work_info.join_date")
		}
		if username.Wants("department") {
			fields = append(fields, "base_info.departments.name", "base_info.departments.department_id", "base_info.employee_order_in_departments")
		}
	}
	response, err := c.employees(ctx, id, secret, "mget", map[string]any{"employee_ids": []string{openID}, "required_fields": fields})
	if err != nil {
		return e, err
	}
	for _, a := range response.Data.Errors {
		if a.ID != openID {
			return e, &DirectoryError{"identityStatus", ErrMembershipUnknown}
		}
		if a.Row == 1000 {
			return e, &DirectoryError{"employeeDetail", ErrPermissionDenied}
		}
		if a.Row != 0 {
			return e, &DirectoryError{"employeeDetail", ErrUnavailable}
		}
		for _, field := range fields[:3] {
			switch a.Fields[field] {
			case 0:
			case 1000:
				return e, &DirectoryError{"identityStatus", ErrPermissionDenied}
			case 2000:
				return e, &DirectoryError{"identityStatus", ErrUnavailable}
			default:
				return e, &DirectoryError{"identityStatus", ErrMembershipUnknown}
			}
		}
		if a.Fields["work_info.staff_status"] == 2000 {
			return e, &DirectoryError{"identityStatus", ErrUnavailable}
		}
		if username != nil {
			for key, code := range a.Fields {
				if code != 0 {
					unreadable[key] = true
					if code == 1000 {
						var field string
						switch key {
						case "base_info.name":
							field = "displayName"
						case "work_info.job_number":
							field = "employeeId"
						case "work_info.job_title", "work_info.job_title.job_title_name":
							field = "jobTitle"
						case "base_info.departments", "base_info.departments.name", "base_info.departments.department_id", "base_info.employee_order_in_departments":
							field = "department"
						case "work_info.join_date":
							field = "employeeHireDate"
						case mail:
							field = "email"
						}
						if field != "" {
							username.DeniedFields = append(username.DeniedFields, field)
						}
					}
				}
			}
			if a.Fields["base_info.name"] != 0 {
				nameReadable = false
			}
			if a.Fields[selected] != 0 {
				username.Source = ""
			}
			if a.Fields[mail] != 0 {
				username.EmailSource = ""
			}
		}
	}
	var r employeeRecord
	var joined *string
	r.Work.Join = directory.Optional(&joined)
	username.Select(&r.Work.Job, &r.Base.Email, &r.Base.Enterprise)
	if len(response.Data.Records) != 1 || json.Unmarshal(response.Data.Records[0], &r) != nil || r.Base.ID != openID || r.Base.Resigned == nil {
		return e, &DirectoryError{"identityStatus", ErrMembershipUnknown}
	}
	e.OpenID = openID
	if username.Wants("employeeId") && unreadable["work_info.job_number"] {
		username.EmployeeID = nil
	}
	if username.Wants("jobTitle") && !unreadable["work_info.job_title"] && !unreadable["work_info.job_title.job_title_name"] {
		if title := r.Work.Title.Name.display(); title != "" || r.Work.Title.Name.Default != nil {
			username.JobTitle = &title
		}
	}
	if username.Wants("employeeHireDate") && !unreadable["work_info.join_date"] && joined != nil {
		if *joined == "" {
			username.HireDate = new("")
		} else if day, err := time.Parse(time.DateOnly, *joined); err == nil {
			username.HireDate = new(day.Format(time.RFC3339))
		}
	}
	if username.Wants("department") && !unreadable["base_info.departments"] && !unreadable["base_info.departments.department_id"] && !unreadable["base_info.departments.name"] && !unreadable["base_info.employee_order_in_departments"] {
		var orders []struct {
			ID string `json:"department_id"`
		}
		if json.Unmarshal(r.Base.Order, &orders) == nil && orders != nil && len(orders) == len(r.Base.Departments) && r.Base.Departments != nil {
			if len(orders) == 0 {
				username.Department = new("")
			}
			if len(orders) == 1 && orders[0].ID != "" && orders[0].ID == r.Base.Departments[0].ID {
				if name := r.Base.Departments[0].Name.display(); name != "" {
					username.Department = &name
				}
			}
		}
	}
	if nameReadable {
		e.Name = r.Base.Name.Name.display()
		username.SelectName(e.Name, r.Base.Name.Name.Values["en_us"])
	}
	e.Departed = *r.Base.Resigned
	if e.Departed {
		return e, nil
	}
	switch r.Work.Staff.String() {
	case "4":
		e.Cancelled = true
		return e, nil
	case "", "1", "3", "5":
	default:
		return Employee{}, &DirectoryError{"identityStatus", ErrMembershipUnknown}
	}
	switch r.Base.Active.String() {
	case "5":
		e.Waiting = "acceptance"
	case "1":
		e.Waiting = "activation"
	case "2":
		if r.Work.Staff.String() == "3" {
			return Employee{}, &DirectoryError{"identityStatus", ErrMembershipUnknown}
		}
	case "3", "4":
		e.Frozen = true
	default:
		return Employee{}, &DirectoryError{"identityStatus", ErrMembershipUnknown}
	}
	return e, nil
}
