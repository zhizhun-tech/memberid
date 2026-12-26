package oidcprovider

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func (service *Service) accountHome(w http.ResponseWriter, r *http.Request) {
	fields := []string{"memberId"}
	switch r.Method {
	case http.MethodGet:
	case http.MethodPost:
		if r.URL.Path == "/account/password" {
			fields = append(fields, "csrf", "currentPassword", "newPassword")
		} else {
			fields = append(fields, "csrf", "username")
		}
		if r.URL.RawQuery != "" {
			http.Error(w, "Invalid account request", 400)
			return
		}
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed", 405)
		return
	}
	if !accountFields(r, fields...) || !identity.ValidID(r.Form.Get("memberId"), identity.MemberKind) {
		http.Error(w, "Invalid account request", 400)
		return
	}
	session, err := service.accountSession(r, service.store.Database(), false)
	if err != nil {
		http.Error(w, "Sign in through a registered application, then reopen this account page.", 401)
		return
	}
	member, binding, err := service.accountMember(r, session, r.Form.Get("memberId"))
	if err != nil {
		http.Error(w, "This Member identity is not available to the current session.", 403)
		return
	}
	principal := identity.AccountPrincipal(session.id, member.ID, session.verified.Factor.ID, binding)
	if r.URL.Path == "/account/password" {
		service.accountPassword(w, r, member, session, binding, principal)
		return
	}
	if !service.freshAccountSession(session) {
		name, err := service.store.AccountPasswordName(r.Context(), principal, member.OrganizationID)
		if err != nil {
			http.Error(w, "Account management temporarily unavailable", 503)
			return
		}
		service.renderAccountHome(w, r, member, methodsPageData{VerifyAgain: true, CanChangePassword: name != ""}, "", http.StatusUnauthorized)
		return
	}
	csrf := service.accountCSRF("account-login-name", r, session, member.ID, binding)
	status, message := http.StatusOK, ""
	if r.Method == http.MethodPost {
		if !validLoginSubmission(r, service.configuration.Issuer, csrf) {
			http.Error(w, "Invalid account submission", 403)
			return
		}
		err := service.store.SetFirstAccountLoginName(r.Context(), principal, member.OrganizationID, r.PostForm.Get("username"))
		switch {
		case err == nil:
			http.Redirect(w, r, "/account?"+url.Values{"memberId": {member.ID}}.Encode(), http.StatusSeeOther)
			return
		case errors.Is(err, identity.ErrPasswordUsernameTaken):
			status, message = 409, "This username is already in use in your organization. Choose another."
		case errors.Is(err, identity.ErrConflict):
			status, message = 409, "Your login username is already set. Contact your organization administrator to change it."
		case errors.Is(err, identity.ErrInvalid):
			status, message = 400, "Use 1–64 letters, digits, dots, underscores or hyphens, starting with a letter or digit."
		case errors.Is(err, identity.ErrForbidden), errors.Is(err, identity.ErrIneligible):
			http.Error(w, "This account change is unavailable. Sign in again or contact your administrator.", 403)
			return
		default:
			http.Error(w, "Account management temporarily unavailable", 503)
			return
		}
	}
	loginName, err := service.store.AccountLoginName(r.Context(), principal, member.OrganizationID)
	if err != nil {
		http.Error(w, "Account management temporarily unavailable", 503)
		return
	}
	page := methodsPageData{AccountLoginNameState: loginName, CSRF: csrf, Message: message}
	service.renderAccountHome(w, r, member, page, session.verified.Factor.ID, status)
}

func (service *Service) accountCSRF(purpose string, r *http.Request, session accountSession, memberID, binding string) string {
	mac := hmac.New(sha256.New, []byte(service.configuration.Secrets.ProtocolKey))
	fmt.Fprintf(mac, "memberid/%s\x00%s\x00%s\x00%s\x00%s\x00%s", purpose, service.configuration.Issuer, accountBrowser(r), session.id, memberID, binding)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (service *Service) renderAccountHome(w http.ResponseWriter, r *http.Request, member identity.Member, page methodsPageData, sourceFactor string, status int) {
	org, err := service.store.Organization(r.Context(), identity.ParseKey[identity.Organization](member.OrganizationID))
	if err != nil {
		http.Error(w, "Account management temporarily unavailable", 503)
		return
	}
	page.Footer = service.configuration.Footer.Items
	page.Navigation = methodsNavigation(member, org)
	page.Nonce = config.RandomSecret()
	if !page.VerifyAgain {
		if err := service.populateMethods(r, member, sourceFactor, &page); err != nil {
			http.Error(w, "Account management temporarily unavailable", 503)
			return
		}
		if page.Message != "" {
			page.Attempt = r.PostForm.Get("username")
		}
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'nonce-"+page.Nonce+"'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	writeHTMLPageStatus(w, accountHomePage, page, status)
}

func methodsNavigation(member identity.Member, org identity.Organization) accountNavigation {
	return accountNavigation{Current: "methods", MemberID: member.ID, Name: member.DisplayName, OrgName: org.DisplayName, OrgID: org.ID}
}

type methodsPageData struct {
	Footer     []config.FooterItem
	Navigation accountNavigation
	identity.AccountLoginNameState
	Links                                        []methodLink
	Methods                                      []linkedMethod
	Nonce, CSRF, Message, Attempt, Password      string
	VerifyAgain, PasswordUsed, CanChangePassword bool
}

type methodLink struct{ Label, URL string }
type linkedMethod struct {
	Name, Detail, Status string
	Used                 bool
}

func (service *Service) populateMethods(r *http.Request, member identity.Member, sourceFactor string, page *methodsPageData) error {
	providers, err := service.store.Providers(r.Context(), member.OrganizationID)
	if err != nil {
		return err
	}
	bindings, err := service.store.Bindings(r.Context(), member.OrganizationID, member.ID)
	if err != nil {
		return err
	}
	occupiedKinds, occupiedProviders := map[string]bool{}, map[string]bool{}
	page.Password = "Not set"
	for _, binding := range bindings {
		used := binding.FactorID == sourceFactor
		if binding.FactorType == "password" {
			page.Password, page.PasswordUsed = "Set", used
			if binding.Status != "active" {
				page.Password = "Revoked"
			} else {
				page.CanChangePassword = true
			}
			continue
		}
		factor, err := service.store.Factor(r.Context(), identity.ParseKey[identity.Factor](binding.FactorID))
		if err != nil {
			return err
		}
		method := linkedMethod{Used: used, Status: "Linked"}
		if binding.FactorType == "feishu" {
			occupiedProviders[factor.ProviderID] = true
		} else {
			occupiedKinds[binding.FactorType] = true
		}
		switch binding.FactorType {
		case "phone":
			method.Name, method.Detail = "Phone", maskedPhone(factor.Subject)
		case "feishu", "dingtalk":
			method.Name = "Feishu"
			if binding.FactorType == "dingtalk" {
				method.Name = "DingTalk"
			}
			for _, provider := range providers {
				if provider.ID == factor.ProviderID {
					method.Detail = provider.DisplayName
					break
				}
			}
		}
		if binding.Status != "active" {
			method.Status, method.Detail = "Revoked", ""
		} else if factor.Status != "active" {
			method.Status = "Unavailable"
		}
		page.Methods = append(page.Methods, method)
	}
	query := url.Values{"memberId": {member.ID}}.Encode()
	if service.phone != nil && !occupiedKinds["phone"] {
		page.Links = append(page.Links, methodLink{"Link phone", "/account/link/phone?" + query})
	}
	for _, kind := range []string{"dingtalk", "feishu"} {
		if !service.accountProviderEnabled(kind) || occupiedKinds[kind] || kind == "feishu" && member.OrganizationID == service.store.SystemOrganizationID() {
			continue
		}
		for _, provider := range providers {
			if provider.Type == kind && provider.Enabled && provider.AuthorizationStatus == "active" && !occupiedProviders[provider.ID] {
				label := "Link DingTalk"
				if kind == "feishu" {
					label = "Link Feishu"
				}
				page.Links = append(page.Links, methodLink{label, "/account/link/" + kind + "?" + query})
				break
			}
		}
	}
	return nil
}
