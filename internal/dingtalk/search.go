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
	DepartureRecords DirectoryOperation = "departureRecords"
)

// DirectoryError records the failed call using only local operation names and errors.
type DirectoryError struct {
	Operation DirectoryOperation
	Cause     error
	info      responseInfo
}

func (e *DirectoryError) Error() string { return string(e.Operation) + ": " + e.Cause.Error() }
func (e *DirectoryError) Unwrap() error { return e.Cause }

// SearchEmployees walks upstream positions under one application token.
// The caller stops the walk after verifying the first match on the next page.
func (client *Client) SearchEmployees(ctx context.Context, corp, app, secret, query string, start int, visit func(int, DirectoryEmployee) bool) error {
	if !validValue(query, 128) || start < 0 || start >= 10000+DirectoryPageSize {
		return ErrUnavailable
	}
	token, info, err := client.applicationToken(ctx, corp, app, secret)
	if err != nil {
		return info.failure(ApplicationToken, err)
	}
	for pos := start - start%DirectoryPageSize; pos <= 10000; pos += DirectoryPageSize {
		ids, more, err := client.searchEmployeeIDs(ctx, token, query, pos, DirectoryPageSize)
		if err != nil {
			return err
		}
		for i, id := range ids {
			if pos+i < start {
				continue
			}
			employee, err := client.employeeDetail(ctx, token, id)
			if err != nil {
				return err
			}
			if !visit(pos+i, employee) {
				return nil
			}
		}
		if !more {
			break
		}
	}
	return nil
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
