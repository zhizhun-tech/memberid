// Package feishu implements OAuth login for Feishu enterprise self-built apps.
package feishu

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/oauth2"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/zhizhun-tech/memberid/internal/directory"
)

const (
	AuthURL             = "https://accounts.feishu.cn/open-apis/authen/v1/authorize"
	loginTokenURL       = "https://open.feishu.cn/open-apis/authen/v2/oauth/token"
	applicationTokenURL = "https://accounts.feishu.cn/oauth/v3/token"
	userInfoURL         = "https://open.feishu.cn/open-apis/authen/v1/user_info"
)

var ErrUnavailable = errors.New("Feishu provider unavailable")
var ErrTransport = fmt.Errorf("Feishu transport failed: %w", ErrUnavailable)
var ErrAuthorizationDenied = errors.New("Feishu application authorization denied")
var ErrPermissionDenied = errors.New("Feishu membership permission denied")
var ErrMembershipUnknown = errors.New("Feishu membership state unknown")

var identifier = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)
var appSecret = regexp.MustCompile(`^[\x21-\x7e]+$`)
var bearerToken = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]+$`)

func ValidApplication(tenantKey, clientID string) bool {
	return identifier.MatchString(tenantKey) && strings.HasPrefix(clientID, "cli_") && len(clientID) > 4 && identifier.MatchString(clientID)
}

func ValidSecret(secret string) bool { return len(secret) <= 4096 && appSecret.MatchString(secret) }

type Client struct{ http *http.Client }

func New() *Client {
	return &Client{http: directory.NewHTTPClient()}
}

func AuthorizationURL(clientID, callback, state, verifier string) string {
	client := oauth2.Config{ClientID: clientID, RedirectURL: callback, Endpoint: oauth2.Endpoint{AuthURL: AuthURL}}
	return client.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier))
}

type Profile struct {
	TenantKey string `json:"tenant_key"`
	OpenID    string `json:"open_id"`
	Name      string `json:"name"`
}

type tokenResponse struct {
	Code        *int   `json:"code"`
	Error       string `json:"error"`
	AccessToken string `json:"access_token"`
	ExpiresIn   int64  `json:"expires_in"`
	TokenType   string `json:"token_type"`
}

func (t tokenResponse) valid() bool {
	return t.Code != nil && *t.Code == 0 && t.Error == "" && strings.EqualFold(t.TokenType, "Bearer") &&
		t.ExpiresIn > 0 && len(t.AccessToken) <= 16384 && bearerToken.MatchString(t.AccessToken)
}

func denied(status int, code *int) bool {
	return status == http.StatusBadRequest && code != nil && (*code == 20009 || *code == 20048 || *code == 20069)
}

// CheckAuthorization validates stored or candidate credentials against the
// self-built application endpoint. The token is immediately discarded.
func (client *Client) CheckAuthorization(ctx context.Context, clientID, secret string) error {
	_, err := client.applicationToken(ctx, clientID, secret)
	return err
}

func (client *Client) applicationToken(ctx context.Context, clientID, secret string) (string, error) {
	payload := url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {secret}}
	var result tokenResponse
	status := client.request(ctx, http.MethodPost, applicationTokenURL, "application/x-www-form-urlencoded", []byte(payload.Encode()), "", &result)
	if status == transportFailure {
		return "", ErrTransport
	}
	if status == http.StatusTooManyRequests {
		return "", ErrRateLimited
	}
	if denied(status, result.Code) {
		return "", ErrAuthorizationDenied
	}
	if status != http.StatusOK || !result.valid() {
		return "", ErrUnavailable
	}
	return result.AccessToken, nil
}

func (client *Client) Login(ctx context.Context, clientID, secret, callback, code, verifier string) (Profile, error) {
	payload, _ := json.Marshal(map[string]string{
		"grant_type": "authorization_code", "client_id": clientID, "client_secret": secret,
		"redirect_uri": callback, "code": code, "code_verifier": verifier,
	})
	var token tokenResponse
	status := client.request(ctx, http.MethodPost, loginTokenURL, "application/json; charset=utf-8", payload, "", &token)
	if denied(status, token.Code) {
		return Profile{}, ErrAuthorizationDenied
	}
	if status != http.StatusOK || !token.valid() {
		return Profile{}, ErrUnavailable
	}
	var result struct {
		Code *int    `json:"code"`
		Data Profile `json:"data"`
	}
	status = client.request(ctx, http.MethodGet, userInfoURL, "", nil, token.AccessToken, &result)
	if status != http.StatusOK || result.Code == nil || *result.Code != 0 ||
		!identifier.MatchString(result.Data.TenantKey) || !identifier.MatchString(result.Data.OpenID) {
		return Profile{}, ErrUnavailable
	}
	return result.Data, nil
}

// Membership returns only explicit employee status for an application-scoped
// open ID. A self-built application's credential is restricted to its own tenant.
// Missing users, visibility errors and incomplete status are never departure proof.
func (client *Client) Membership(ctx context.Context, clientID, secret, openID string, username *directory.Fields) (bool, error) {
	if !identifier.MatchString(openID) {
		return false, ErrMembershipUnknown
	}
	token, err := client.applicationToken(ctx, clientID, secret)
	if err != nil {
		return false, err
	}
	var result struct {
		Code *int `json:"code"`
		Data struct {
			User struct {
				OpenID          string          `json:"open_id"`
				Name            directory.Field `json:"name"`
				English         directory.Field `json:"en_name"`
				Title           directory.Field `json:"job_title"`
				Joined          json.RawMessage `json:"join_time"`
				Departments     json.RawMessage `json:"department_ids"`
				Orders          json.RawMessage `json:"orders"`
				JobNumber       directory.Field `json:"employee_no"`
				Email           directory.Field `json:"email"`
				EnterpriseEmail directory.Field `json:"enterprise_email"`
				Status          struct {
					Resigned  *bool `json:"is_resigned"`
					Activated *bool `json:"is_activated"`
					Frozen    *bool `json:"is_frozen"`
					Exited    *bool `json:"is_exited"`
					Unjoined  *bool `json:"is_unjoin"`
				} `json:"status"`
			} `json:"user"`
		} `json:"data"`
	}
	var name, english string
	if username.Wants("jobTitle") {
		result.Data.User.Title = directory.Optional(&username.JobTitle)
	}
	result.Data.User.Name = directory.Text(&name)
	result.Data.User.English = directory.Text(&english)
	username.Select(&result.Data.User.JobNumber, &result.Data.User.Email, &result.Data.User.EnterpriseEmail)
	endpoint := "https://open.feishu.cn/open-apis/contact/v3/users/" + url.PathEscape(openID) + "?user_id_type=open_id"
	status := client.request(ctx, http.MethodGet, endpoint, "application/json; charset=utf-8", nil, token, &result)
	if status == transportFailure {
		return false, ErrTransport
	}
	if status == http.StatusTooManyRequests {
		return false, ErrRateLimited
	}
	if result.Code != nil && (*result.Code == 41050 || *result.Code == 99991672) {
		return false, ErrPermissionDenied
	}
	if status != http.StatusOK || result.Code == nil {
		return false, ErrUnavailable
	}
	if *result.Code != 0 || result.Data.User.OpenID != openID || result.Data.User.Status.Resigned == nil {
		return false, ErrMembershipUnknown
	}
	state := result.Data.User.Status
	if *state.Resigned {
		return true, nil
	}
	if state.Activated == nil || state.Frozen == nil || state.Exited == nil || state.Unjoined == nil ||
		!*state.Activated || *state.Frozen || *state.Exited || *state.Unjoined {
		return false, ErrMembershipUnknown
	}
	username.SelectName(name, english)
	if username.Wants("employeeHireDate") {
		username.HireDate = directory.HireTimestamp(result.Data.User.Joined, time.Second)
	}
	if username.Wants("department") {
		username.Department = client.primaryDepartment(ctx, token, result.Data.User.Departments, result.Data.User.Orders, username)
	}
	return false, nil
}

// A failed HTTP exchange has no status code. Zero remains an ambiguous response.
const transportFailure = -1

// Requests use fixed HTTPS origins and bounded responses. Errors never return
// provider messages, upstream codes, or credential-bearing transport details.
func (client *Client) request(ctx context.Context, method, endpoint, contentType string, payload []byte, token string, result any) int {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(payload))
	if err != nil {
		return 0
	}
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if directory.WaitRequest(ctx) != nil {
		return transportFailure
	}
	res, err := client.http.Do(req)
	if err != nil {
		return transportFailure
	}
	defer res.Body.Close()
	directory.ObserveRetry(ctx, res)
	if res.StatusCode == http.StatusTooManyRequests {
		directory.ObserveRetryAfter(ctx, res.Header.Get("x-ogw-ratelimit-reset"))
		return res.StatusCode
	}
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusBadRequest && res.StatusCode != http.StatusForbidden && res.StatusCode != http.StatusNotFound {
		return 0
	}
	const limit = 64 << 10
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(data) > limit {
		return 0
	}
	// Older Feishu APIs report throttling as HTTP 400 with this code.
	if res.StatusCode == http.StatusBadRequest {
		var failure struct {
			Code int `json:"code"`
		}
		if json.Unmarshal(data, &failure) == nil && failure.Code == 99991400 {
			directory.ObserveRetryAfter(ctx, res.Header.Get("Retry-After"))
			directory.ObserveRetryAfter(ctx, res.Header.Get("x-ogw-ratelimit-reset"))
			return http.StatusTooManyRequests
		}
	}
	if json.Unmarshal(data, result) != nil {
		return 0
	}
	return res.StatusCode
}

func (client *Client) primaryDepartment(ctx context.Context, token string, rawIDs, rawOrders json.RawMessage, fields *directory.Fields) *string {
	var ids []string
	if json.Unmarshal(rawIDs, &ids) != nil || ids == nil {
		return nil
	}
	var orders []struct {
		ID      string `json:"department_id"`
		Primary *bool  `json:"is_primary_dept"`
	}
	if len(rawOrders) > 0 && (json.Unmarshal(rawOrders, &orders) != nil || orders == nil) {
		return nil
	}
	if len(ids) == 0 && len(orders) == 0 {
		return new("")
	}
	members := map[string]bool{}
	for _, id := range ids {
		if !identifier.MatchString(id) || members[id] {
			return nil
		}
		members[id] = true
	}
	var primary string
	for _, order := range orders {
		if !members[order.ID] {
			return nil
		}
		delete(members, order.ID)
		if order.Primary != nil && *order.Primary {
			if primary != "" {
				return nil
			}
			primary = order.ID
		}
	}
	if len(orders) > 0 && len(members) > 0 {
		return nil
	}
	if primary == "" {
		if len(ids) != 1 || (len(orders) > 0 && orders[0].Primary != nil) {
			return nil
		}
		primary = ids[0]
	}
	var reply struct {
		Code *int `json:"code"`
		Data struct {
			Department struct {
				ID   string `json:"open_department_id"`
				Name string `json:"name"`
			} `json:"department"`
		} `json:"data"`
	}
	lookup, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	status := client.request(lookup, http.MethodGet, "https://open.feishu.cn/open-apis/contact/v3/departments/"+url.PathEscape(primary)+"?department_id_type=open_department_id", "", nil, token, &reply)
	if reply.Code != nil && (*reply.Code == 41050 || *reply.Code == 99991672) {
		fields.DeniedFields = append(fields.DeniedFields, "department")
	}
	dept := reply.Data.Department
	if status != http.StatusOK || reply.Code == nil || *reply.Code != 0 || dept.ID != primary || dept.Name == "" {
		return nil
	}
	return &dept.Name
}
