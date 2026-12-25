package oidcprovider

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zhizhun-tech/memberid/internal/browserauth"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

const (
	directStartsPerMinute  = 600
	browserStartsPerMinute = 12
)

// The process-wide cap also bounds the number of browser keys held in memory.
type directLoginQuota struct {
	mu       sync.Mutex
	resetsAt time.Time
	total    int
	browsers map[string]int
}

func (quota *directLoginQuota) allow(browser string, now time.Time) bool {
	quota.mu.Lock()
	defer quota.mu.Unlock()
	if !now.Before(quota.resetsAt) {
		quota.resetsAt = now.Add(time.Minute)
		quota.total = 0
		quota.browsers = make(map[string]int)
	}
	if quota.total >= directStartsPerMinute || quota.browsers[browser] >= browserStartsPerMinute {
		return false
	}
	quota.total++
	quota.browsers[browser]++
	return true
}

func (service *Service) activeMember(r *http.Request) (identity.Member, bool) {
	session, err := service.accountSession(r, service.store.Database(), false)
	if err != nil || session.memberID == "" {
		return identity.Member{}, false
	}
	member, _, err := service.accountMember(r, session, session.memberID)
	return member, err == nil
}

func (service *Service) directLogin(w http.ResponseWriter, r *http.Request, organizationID string) {
	browser := accountBrowser(r)
	id := r.PostForm.Get("request")
	if r.Method == http.MethodGet {
		prefix := "direct."
		if r.URL.Query().Get("reauth") == "1" {
			prefix += "fresh."
		}
		id = fmt.Sprintf("%s%d.%s", prefix, service.now().Add(time.Duration(service.loginMinutes.Browser)*time.Minute).Unix(), newID())
	}
	payload, fresh := strings.CutPrefix(strings.TrimPrefix(id, "direct."), "fresh.")
	// Bind the unpersisted form to its browser, organization page and deadline.
	mac := hmac.New(sha256.New, []byte(service.configuration.Secrets.ProtocolKey))
	fmt.Fprintf(mac, "memberid/direct-login\x00%s\x00%s\x00%s\x00%s", service.configuration.Issuer, browser, organizationID, id)
	// A fresh check from personal settings is scoped to the selected Member.
	// Recompute this binding on POST so a tab switch invalidates the old form.
	var target string
	if fresh && organizationID != "" {
		if active, ok := service.activeMember(r); ok && active.OrganizationID == organizationID {
			target = active.ID
			fmt.Fprintf(mac, "\x00%s", target)
		}
	}
	request := &authorizationRequest{
		ID:          id,
		Interaction: browserauth.Interaction{SelectedMemberID: target, Fresh: fresh, BrowserHash: config.SecretHash(browser), CSRF: base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), ProviderOrganizationID: organizationID},
	}
	if r.Method == http.MethodPost && !validLoginSubmission(r, service.configuration.Issuer, request.CSRF) {
		service.loginRecovery(w, http.StatusForbidden, "/login")
		return
	}
	if organizationID != "" {
		if err := service.requireLoginOrganization(r.Context(), organizationID); err != nil {
			service.organizationFailure(w, err)
			return
		}
	}
	policy := directLoginPolicy(organizationID)
	if r.Method == http.MethodGet {
		if organizationID != "" && !fresh && r.URL.Query().Get("addAccount") != "1" {
			service.loadSession(r, request)
		}
		service.renderLogin(w, r, request, policy, "")
		return
	}
	deadline, transactionID, ok := strings.Cut(payload, ".")
	expires, err := strconv.ParseInt(deadline, 10, 64)
	if !ok || err != nil || !service.now().Before(time.Unix(expires, 0)) {
		restart := organizationLoginPath(organizationID)
		if fresh {
			restart += "?reauth=1"
		}
		service.loginRecovery(w, http.StatusBadRequest, restart)
		return
	}
	action := r.PostForm.Get("action")
	if organizationID == "" {
		if action == "choose-sign-in" {
			if r.PostForm.Has("signOutAll") {
				service.reviewBrowserLogout(w, r, logoutScope{})
				return
			}
			options, err := service.personalOptions(r, request.CSRF)
			if err != nil {
				service.loginFailure(w, http.StatusServiceUnavailable, "Sign-ins temporarily unavailable")
				return
			}
			for _, option := range options {
				if option.member.ID != "" && sameSecret(option.key, r.PostForm.Get("signOutAccount")) {
					service.reviewBrowserLogout(w, r, logoutScope{MemberID: option.member.ID})
					return
				}
				if option.member.ID != "" && sameSecret(option.key, r.PostForm.Get("choice")) {
					service.selectAccount(w, r, option)
					return
				}
				if sameSecret(option.key, r.PostForm.Get("signOut")) {
					service.reviewBrowserLogout(w, r, logoutScope{FactorID: option.session.verified.Factor.ID})
					return
				}
			}
			service.loginFailure(w, http.StatusForbidden, "This sign-in is no longer available.")
			return
		}
		if action != "choose-organization" && action != "password" {
			service.loginFailure(w, http.StatusBadRequest, "Select an organization before continuing")
			return
		}
		selected := service.selectedLoginOrganization(w, r, request, policy)
		if selected == "" {
			return
		}
		if action == "choose-organization" {
			path := "/login/" + selected
			if fresh {
				path += "?reauth=1"
			} else if r.PostForm.Get("addAccount") == "1" {
				path += "?addAccount=1"
			}
			http.Redirect(w, r, path, http.StatusSeeOther)
			return
		}
	}
	switch action {
	case "continue":
		if fresh || !service.loadSession(r, request) {
			service.renderLogin(w, r, request, policy, "Sign in again to continue.")
			return
		}
		session := accountSession{id: request.SessionID, memberID: request.SelectedMemberID, verified: *request.Verification}
		member, _, err := service.accountMember(r, session, r.PostForm.Get("member"))
		if err != nil || member.OrganizationID != organizationID {
			service.loginFailure(w, http.StatusForbidden, "Member identity is unavailable")
			return
		}
		http.Redirect(w, r, "/account?memberId="+url.QueryEscape(member.ID), http.StatusSeeOther)
	case "cancel":
		service.renderLogin(w, r, request, policy, "")
	case "password", "send", "dingtalk", "feishu":
		service.startDirectAuthentication(w, r, request, transactionID, time.Unix(expires, 0))
	default:
		http.Error(w, "Invalid login action", http.StatusBadRequest)
	}
}

func (service *Service) startDirectAuthentication(w http.ResponseWriter, r *http.Request, request *authorizationRequest, transactionID string, formDeadline time.Time) {
	if !service.directStarts.allow(accountBrowser(r), service.now()) {
		w.Header().Set("Retry-After", "60")
		service.loginFailure(w, http.StatusTooManyRequests, "Too many new login attempts. Try again later.")
		return
	}
	request.ID, request.InteractionID, request.Revision = transactionID, newID(), 1
	data, err := json.Marshal(request)
	if err != nil {
		service.loginFailure(w, http.StatusServiceUnavailable, "Login temporarily unavailable")
		return
	}
	// One form can start only one authentication, including across replicas.
	// A shorter setting on a new replica must not let cleanup free a still-valid form ID.
	deadline := service.now().Add(time.Duration(service.loginMinutes.Browser) * time.Minute)
	if deadline.Before(formDeadline) {
		deadline = formDeadline
	}
	result, err := service.store.Database().Exec(r.Context(), "INSERT INTO authentication_requests(id,data,expires_at) VALUES($1,$2,$3) ON CONFLICT (id) DO NOTHING", identity.ParseRuntimeUUID(request.ID), data, deadline)
	if err != nil {
		service.loginFailure(w, http.StatusServiceUnavailable, "Login temporarily unavailable")
		return
	}
	if result.RowsAffected() == 0 {
		http.Redirect(w, r, requestLoginURL(request), http.StatusSeeOther)
		return
	}
	service.loginTransaction(w, r, request, request.ProviderOrganizationID)
}

func (service *Service) finishDirectLogin(w http.ResponseWriter, r *http.Request, request *authorizationRequest) error {
	if request.MemberID == "" {
		return identity.ErrIneligible
	}
	// An additional direct sign-in does not select a different Member.
	destination := "/account?memberId=" + url.QueryEscape(request.MemberID)
	if service.cookieValue(r, "session") != "" {
		current, err := service.accountSession(r, service.store.Database(), false)
		if err != nil || current.memberID != request.MemberID {
			destination = "/login"
		}
	}
	request.Complete = true
	if err := service.storage.saveRequest(r.Context(), request); err != nil {
		return err
	}
	service.rememberOrganization(w, r, request)
	http.Redirect(w, r, destination, http.StatusSeeOther)
	return nil
}
