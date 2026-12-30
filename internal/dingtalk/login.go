package dingtalk

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"

	"github.com/zhizhun-tech/memberid/internal/directory"
)

// Member is evidence from an exact corporation/application, never a cross-organization account.
type Member struct {
	UnionID       string
	UserID        string
	DisplayName   string
	DepartmentIDs []string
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
	return client.VerifyMember(ctx, corpID, clientID, secret, user.UnionID, username)
}

// VerifyMember obtains current directory evidence for an already known provider subject.
// An unavailable lookup does not establish that the person left the organization.
func (client *Client) VerifyMember(ctx context.Context, corpID, clientID, secret, unionID string, username *directory.Fields) (Member, error) {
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
			Departments     json.RawMessage `json:"dept_id_list"`
		} `json:"result"`
	}
	var name string
	detail.Result.Name = directory.Text(&name)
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
	return Member{UnionID: unionID, UserID: detail.Result.UserID, DisplayName: name, DepartmentIDs: departments(detail.Result.Departments)}, nil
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
