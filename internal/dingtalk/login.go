package dingtalk

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/zhizhun-tech/memberid/internal/directory"
)

// Member is evidence from an exact corporation/application, never a cross-organization account.
type Member struct {
	UnionID       string
	UserID        string
	DisplayName   string
	DepartmentIDs []string
}

// IsMissingMapping identifies a validated 60121 from the UnionID lookup.
// It does not establish a departure.
func IsMissingMapping(err error) bool {
	failure, ok := errors.AsType[*DirectoryError](err)
	return ok && failure.Operation == MembershipLookup && failure.info.code == "60121"
}

// Login exchanges a browser authorization code and independently verifies corporation membership.
// Upstream access and refresh credentials never leave this transport.
func (client *Client) Login(ctx context.Context, corpID, clientID, secret, code string, username *directory.Fields) (Member, error) {
	if !ValidCredentials(corpID, clientID, secret) || !validValue(code, 4096) {
		return Member{}, ErrUnavailable
	}
	var token struct {
		AccessToken string `json:"accessToken"`
		CorpID      string `json:"corpId"`
	}
	_, err := client.request(ctx, http.MethodPost, "https://api.dingtalk.com/v1.0/oauth2/userAccessToken", map[string]string{"clientId": clientID, "clientSecret": secret, "code": code, "grantType": "authorization_code"}, "", false, &token)
	if err != nil || !validValue(token.AccessToken, 16384) || token.CorpID != corpID {
		return Member{}, ErrUnavailable
	}
	var user struct {
		UnionID string `json:"unionId"`
	}
	if _, err := client.request(ctx, http.MethodGet, "https://api.dingtalk.com/v1.0/contact/users/me", nil, token.AccessToken, false, &user); err != nil || !validValue(user.UnionID, 512) {
		return Member{}, ErrUnavailable
	}
	return client.VerifyMember(ctx, corpID, clientID, secret, Subject{UnionID: user.UnionID}, username)
}

// VerifyMember obtains current directory evidence for an already known provider subject.
// An unavailable lookup does not establish that the person left the organization.
func (client *Client) VerifyMember(ctx context.Context, corpID, clientID, secret string, subject Subject, username *directory.Fields) (Member, error) {
	unionID := subject.UnionID
	if !ValidCredentials(corpID, clientID, secret) || !validValue(unionID, 512) {
		return Member{}, ErrUnavailable
	}
	applicationToken, info, err := client.applicationToken(ctx, corpID, clientID, secret)
	if err != nil {
		return Member{}, info.failure(ApplicationToken, err)
	}
	var mapping struct {
		Result struct {
			UserID      string          `json:"userid"`
			ContactType json.RawMessage `json:"contact_type"`
		} `json:"result"`
	}
	info, err = client.request(ctx, http.MethodPost, "https://oapi.dingtalk.com/topapi/user/getbyunionid?access_token="+url.QueryEscape(applicationToken), map[string]string{"unionid": unionID}, "", false, &mapping)
	if err != nil {
		if info.code == "60121" && !subject.ConfirmedAt.IsZero() && validValue(subject.UserID, 512) {
			return Member{}, client.checkDeparture(ctx, applicationToken, subject)
		}
		return Member{}, info.failure(MembershipLookup, err)
	}
	if !validValue(mapping.Result.UserID, 512) {
		return Member{}, info.failure(MembershipLookup, ErrUnavailable)
	}
	if string(mapping.Result.ContactType) == "1" || string(mapping.Result.ContactType) == `"1"` {
		return Member{}, ErrNotMember
	}
	if !zero(mapping.Result.ContactType) {
		return Member{}, info.failure(MembershipLookup, ErrUnavailable)
	}
	var detail struct {
		Result struct {
			UserID          string          `json:"userid"`
			UnionID         string          `json:"unionid"`
			Name            directory.Field `json:"name"`
			JobNumber       directory.Field `json:"job_number"`
			Email           directory.Field `json:"email"`
			EnterpriseEmail directory.Field `json:"org_email"`
			Title           directory.Field `json:"title"`
			Hired           json.RawMessage `json:"hired_date"`
			Orders          json.RawMessage `json:"dept_order_list"`
			Departments     json.RawMessage `json:"dept_id_list"`
		} `json:"result"`
	}
	var name string
	detail.Result.Name = directory.Text(&name)
	if username.Wants("jobTitle") {
		detail.Result.Title = directory.Optional(&username.JobTitle)
	}
	username.Select(&detail.Result.JobNumber, &detail.Result.Email, &detail.Result.EnterpriseEmail)
	info, err = client.request(ctx, http.MethodPost, "https://oapi.dingtalk.com/topapi/v2/user/get?access_token="+url.QueryEscape(applicationToken), map[string]string{"userid": mapping.Result.UserID}, "", false, &detail)
	if err != nil {
		return Member{}, info.failure(EmployeeDetail, err)
	}
	if !validValue(detail.Result.UserID, 512) || !validValue(detail.Result.UnionID, 512) {
		return Member{}, info.failure(EmployeeDetail, ErrUnavailable)
	}
	if detail.Result.UserID != mapping.Result.UserID || detail.Result.UnionID != unionID {
		return Member{}, ErrIdentityConflict
	}
	username.SelectName(name, "")
	ids := departments(detail.Result.Departments)
	if username.Wants("employeeHireDate") {
		username.HireDate = directory.HireTimestamp(detail.Result.Hired, time.Millisecond)
	}
	if username.Wants("department") {
		username.Department = client.primaryDepartment(ctx, applicationToken, ids, detail.Result.Orders, username)
	}
	return Member{UnionID: unionID, UserID: detail.Result.UserID, DisplayName: name, DepartmentIDs: ids}, nil
}

// Missing or malformed optional attributes do not invalidate otherwise verified membership.
// Nil remains distinct from a verified empty department list.
func departments(raw json.RawMessage) []string {
	var ids []int64
	if json.Unmarshal(raw, &ids) != nil || ids == nil {
		return nil
	}
	result := make([]string, 0, len(ids))
	seen := map[int64]bool{}
	for _, id := range ids {
		if id <= 0 || seen[id] {
			return nil
		}
		seen[id] = true
		result = append(result, strconv.FormatInt(id, 10))
	}
	return result
}

// dept_order_list ranks an employee within a department. It cannot pick
// between departments, but it can reveal an incomplete membership list.
func (client *Client) primaryDepartment(ctx context.Context, token string, ids []string, raw json.RawMessage, fields *directory.Fields) *string {
	if ids == nil || len(ids) > 1 {
		return nil
	}
	var orders []struct {
		ID int64 `json:"dept_id"`
	}
	if len(raw) > 0 && (json.Unmarshal(raw, &orders) != nil || orders == nil) {
		return nil
	}
	for _, order := range orders {
		if len(ids) != 1 || strconv.FormatInt(order.ID, 10) != ids[0] {
			return nil
		}
	}
	if len(ids) == 0 {
		return new("")
	}
	id, _ := strconv.ParseInt(ids[0], 10, 64)
	var reply struct {
		Result struct {
			ID   int64  `json:"dept_id"`
			Name string `json:"name"`
		} `json:"result"`
	}
	lookup, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, err := client.request(lookup, http.MethodPost, "https://oapi.dingtalk.com/topapi/v2/department/get?access_token="+url.QueryEscape(token), map[string]int64{"dept_id": id}, "", false, &reply)
	if errors.Is(err, ErrDirectoryPermission) {
		fields.DeniedFields = append(fields.DeniedFields, "department")
	}
	if err != nil || reply.Result.ID != id || reply.Result.Name == "" {
		return nil
	}
	return &reply.Result.Name
}
