package oidcprovider

import (
	"errors"
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

type accountPasswordPageData struct {
	Navigation                     accountNavigation
	Footer                         []config.FooterItem
	Nonce, CSRF, Username, Message string
	Changed                        bool
}

func (service *Service) accountPassword(w http.ResponseWriter, r *http.Request, member identity.Member, session accountSession, binding string, principal identity.Principal) {
	page := accountPasswordPageData{
		Footer: service.configuration.Footer.Items, Nonce: config.RandomSecret(),
		CSRF: service.accountCSRF("account-password", r, session, member.ID, binding),
	}
	if r.Method == http.MethodPost && !validLoginSubmission(r, service.configuration.Issuer, page.CSRF) {
		http.Error(w, "Invalid account submission", 403)
		return
	}
	org, err := service.store.Organization(r.Context(), identity.ParseKey[identity.Organization](member.OrganizationID))
	if err != nil {
		http.Error(w, "Account management temporarily unavailable", 503)
		return
	}
	page.Navigation = methodsNavigation(member, org)
	status := http.StatusOK
	if r.Method == http.MethodPost {
		err := service.changePassword(r, principal, org.ID)
		switch {
		case err == nil:
			page.Changed = true
		case errors.Is(err, identity.ErrPasswordCredential):
			status, page.Message = 400, "The current password is incorrect."
		case errors.Is(err, identity.ErrInvalid):
			status, page.Message = 400, "Use a different password of 15–128 characters."
		case errors.Is(err, identity.ErrRateLimited):
			status, page.Message = 429, "Too many attempts. Try again later."
		case errors.Is(err, identity.ErrConflict):
			status, page.Message = 409, "Your sign-in details changed. Check your current password and try again."
		case errors.Is(err, identity.ErrForbidden):
			http.Error(w, "Password change unavailable for this account.", 403)
			return
		default:
			http.Error(w, "Account management temporarily unavailable", 503)
			return
		}
	}
	if !page.Changed {
		name, err := service.store.AccountPasswordName(r.Context(), principal, org.ID)
		if err != nil {
			http.Error(w, "Account management temporarily unavailable", 503)
			return
		}
		if name == "" {
			http.Error(w, "There is no local password to change.", 403)
			return
		}
		if service.freshAccountSession(session) {
			suffix, err := service.store.OrganizationLoginSuffix(r.Context(), org.ID)
			if err != nil {
				http.Error(w, "Account management temporarily unavailable", 503)
				return
			}
			page.Username = name + "@" + suffix
		}
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'nonce-"+page.Nonce+"'; script-src 'nonce-"+page.Nonce+"'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	writeHTMLPageStatus(w, accountPasswordPage, page, status)
}

func (service *Service) changePassword(r *http.Request, principal identity.Principal, org string) error {
	select {
	case service.passwordWork <- struct{}{}:
		defer func() { <-service.passwordWork }()
	default:
		return identity.ErrRateLimited
	}
	return service.store.ChangeAccountPassword(r.Context(), principal, org, r.PostForm.Get("currentPassword"), r.PostForm.Get("newPassword"))
}
