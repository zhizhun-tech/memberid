package dingtalk

import (
	"context"
	"net/http"
	"net/url"
)

// DirectoryEmployee contains only fields used to select and verify an employee.
type DirectoryEmployee struct{ UserID, UnionID, Name, Title, JobNumber, Department string }

const DirectoryPageSize = 10

type DirectoryOperation string

const (
	ApplicationToken DirectoryOperation = "applicationToken"
	EmployeeSearch   DirectoryOperation = "employeeSearch"
	EmployeeDetail   DirectoryOperation = "employeeDetail"
	MembershipLookup DirectoryOperation = "membershipLookup"
)

// DirectoryError records the failed call using only local operation names and errors.
type DirectoryError struct {
	Operation DirectoryOperation
	Cause     error
	info      responseInfo
}

func (e *DirectoryError) Error() string { return string(e.Operation) + ": " + e.Cause.Error() }
func (e *DirectoryError) Unwrap() error { return e.Cause }

func (client *Client) SearchEmployees(ctx context.Context, corp, app, secret, query string, offset int) ([]DirectoryEmployee, bool, error) {
	if !validValue(query, 128) || offset < 0 || offset > 10000 {
		return nil, false, ErrUnavailable
	}
	token, info, err := client.applicationToken(ctx, corp, app, secret)
	if err != nil {
		return nil, false, info.failure(ApplicationToken, err)
	}
	ids, more, err := client.searchEmployeeIDs(ctx, token, query, offset, DirectoryPageSize)
	if err != nil {
		return nil, false, err
	}
	employees := make([]DirectoryEmployee, 0, len(ids))
	for _, id := range ids {
		employee, err := client.employeeDetail(ctx, token, id)
		if err != nil {
			return nil, false, err
		}
		employees = append(employees, employee)
	}
	return employees, more, nil
}

func (client *Client) searchEmployeeIDs(ctx context.Context, token, query string, offset, size int) ([]string, bool, error) {
	var page struct {
		List []string `json:"list"`
		More *bool    `json:"hasMore"`
	}
	info, err := client.request(ctx, http.MethodPost, "https://api.dingtalk.com/v1.0/contact/users/search", map[string]any{"queryWord": query, "offset": offset, "size": size}, token, false, &page)
	if err != nil {
		return nil, false, info.failure(EmployeeSearch, err)
	}
	if page.List == nil || page.More == nil || len(page.List) > size || *page.More && len(page.List) == 0 {
		return nil, false, info.failure(EmployeeSearch, ErrUnavailable)
	}
	for _, id := range page.List {
		if !validValue(id, 512) {
			return nil, false, info.failure(EmployeeSearch, ErrUnavailable)
		}
	}
	return page.List, *page.More, nil
}

func (client *Client) employeeDetail(ctx context.Context, token, id string) (DirectoryEmployee, error) {
	var detail struct {
		Result struct {
			UserID     string `json:"userid"`
			UnionID    string `json:"unionid"`
			Name       string `json:"name"`
			Title      string `json:"title"`
			Department string `json:"department_name"`
			JobNumber  string `json:"job_number"`
		} `json:"result"`
	}
	info, err := client.request(ctx, http.MethodPost, "https://oapi.dingtalk.com/topapi/v2/user/get?access_token="+url.QueryEscape(token), map[string]string{"userid": id}, "", false, &detail)
	d := detail.Result
	if err != nil {
		return DirectoryEmployee{}, info.failure(EmployeeDetail, err)
	}
	if d.UserID != id || !validValue(d.UnionID, 512) || !validValue(d.Name, 128) {
		return DirectoryEmployee{}, info.failure(EmployeeDetail, ErrUnavailable)
	}
	return DirectoryEmployee{id, d.UnionID, d.Name, d.Title, d.JobNumber, d.Department}, nil
}
