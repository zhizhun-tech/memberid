// Package dingtalk contains the optional DingTalk provider transport.
package dingtalk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/zhizhun-tech/memberid/internal/directory"
)

var ErrUnavailable = errors.New("DingTalk provider unavailable")
var ErrTransport = fmt.Errorf("DingTalk transport failed: %w", ErrUnavailable)

// A client rejection alone never establishes corporation authorization loss.
var ErrClientRejected = fmt.Errorf("DingTalk client rejected: %w", ErrUnavailable)
var ErrAuthorizationDenied = errors.New("DingTalk application authorization denied")
var ErrNotMember = errors.New("DingTalk subject is not an internal employee")
var ErrIdentityConflict = errors.New("DingTalk identity evidence conflicts")
var ErrDirectoryPermission = errors.New("DingTalk directory permission denied")
var ErrRateLimited = errors.New("DingTalk rate limit reached")

var identifier = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)

func ValidCredentials(corpID, clientID, secret string) bool {
	return identifier.MatchString(corpID) && identifier.MatchString(clientID) && validValue(secret, 4096)
}

func validValue(value string, maximum int) bool {
	return utf8.ValidString(value) && len(value) > 0 && len(value) <= maximum && strings.TrimSpace(value) == value && strings.IndexFunc(value, unicode.IsControl) == -1
}

type Client struct{ http *http.Client }

func New() *Client {
	return &Client{http: directory.NewHTTPClient()}
}

func zero(code json.RawMessage) bool { return string(code) == "0" || string(code) == `"0"` }

// All callers construct fixed provider URLs. Transport failures and provider descriptions stay private.
func (client *Client) request(ctx context.Context, method, address string, body any, token string, applicationToken bool, target any) (responseInfo, error) {
	var info responseInfo
	var data []byte
	var err error
	if body != nil {
		data, err = json.Marshal(body)
		if err != nil {
			return info, ErrUnavailable
		}
	}
	request, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(data))
	if err != nil {
		return info, ErrUnavailable
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	if token != "" {
		request.Header.Set("x-acs-dingtalk-access-token", token)
	}
	if err := directory.WaitRequest(ctx); err != nil {
		info.timeout = errors.Is(err, context.DeadlineExceeded)
		return info, ErrTransport
	}
	response, err := client.http.Do(request)
	if err != nil {
		info.timeout = errors.Is(err, context.DeadlineExceeded)
		return info, ErrTransport
	}
	defer response.Body.Close()
	directory.ObserveRetry(ctx, response)
	info.status = response.StatusCode
	requestData := string(data)
	data, err = io.ReadAll(io.LimitReader(response.Body, (64<<10)+1))
	var envelope struct {
		Code            json.RawMessage `json:"code"`
		ErrCode         json.RawMessage `json:"errcode"`
		RequestID       json.RawMessage `json:"requestId"`
		LegacyRequestID json.RawMessage `json:"request_id"`
	}
	legacy := strings.HasPrefix(address, "https://oapi.dingtalk.com/")
	var legacyFailure error
	valid := err == nil && len(data) <= 64<<10 && json.Unmarshal(data, &envelope) == nil
	if valid {
		if legacy {
			info.code, legacyFailure = legacyProviderError(envelope.ErrCode)
		} else {
			info.code = providerCode(envelope.Code)
		}
	}
	if valid || err == nil && len(data) == 0 {
		info.requestID = safeRequestID(response.Header.Get("x-acs-request-id"), envelope.RequestID, envelope.LegacyRequestID, data, requestData, token, address)
	}
	if response.StatusCode == http.StatusTooManyRequests {
		return info, ErrRateLimited
	}
	if !valid {
		info.timeout = errors.Is(err, context.DeadlineExceeded)
		return info, ErrUnavailable
	}
	if applicationToken && response.StatusCode == http.StatusBadRequest && string(envelope.Code) == `"unauthorized.client"` {
		return info, ErrAuthorizationDenied
	}
	if response.StatusCode == http.StatusBadRequest && info.code == "invalid.client" {
		return info, ErrClientRejected
	}
	if !applicationToken && response.StatusCode == http.StatusForbidden && string(envelope.Code) == `"Forbidden.AccessDenied.AccessTokenPermissionDenied"` {
		return info, ErrDirectoryPermission
	}
	if response.StatusCode != http.StatusOK {
		return info, ErrUnavailable
	}
	if legacyFailure != nil {
		return info, legacyFailure
	}
	// Only a valid legacy HTTP 200 response may report a missing mapping.
	if legacy && (len(envelope.Code) == 0 || zero(envelope.Code)) &&
		(string(envelope.ErrCode) == "60121" || string(envelope.ErrCode) == `"60121"`) {
		info.code = "60121"
	}
	for _, code := range []json.RawMessage{envelope.Code, envelope.ErrCode} {
		if len(code) != 0 && string(code) != "null" && !zero(code) {
			return info, ErrUnavailable
		}
	}
	if legacy && !zero(envelope.ErrCode) {
		return info, ErrUnavailable
	}
	if json.Unmarshal(data, target) != nil {
		return info, ErrUnavailable
	}
	return info, nil
}

func (client *Client) applicationToken(ctx context.Context, corpID, clientID, secret string) (string, responseInfo, error) {
	if !ValidCredentials(corpID, clientID, secret) {
		return "", responseInfo{}, ErrUnavailable
	}
	var result struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	info, err := client.request(ctx, http.MethodPost, "https://api.dingtalk.com/v1.0/oauth2/"+corpID+"/token", map[string]string{"client_id": clientID, "client_secret": secret, "grant_type": "client_credentials"}, "", true, &result)
	if err != nil {
		return "", info, err
	}
	if !validValue(result.AccessToken, 16384) || strings.IndexFunc(result.AccessToken, unicode.IsSpace) != -1 || result.ExpiresIn <= 0 || result.ExpiresIn > 86400 {
		return "", info, ErrUnavailable
	}
	return result.AccessToken, info, nil
}

// CheckAuthorization obtains a fresh application token without retaining or exposing it.
// Unknown failures do not establish that an existing application's authorization was revoked.
func (client *Client) CheckAuthorization(ctx context.Context, corpID, clientID, secret string) error {
	_, _, err := client.applicationToken(ctx, corpID, clientID, secret)
	return err
}
