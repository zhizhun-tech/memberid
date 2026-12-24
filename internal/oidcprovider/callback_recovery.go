package oidcprovider

import (
	"errors"
	"html/template"
	"net/http"

	"github.com/zhizhun-tech/memberid/internal/authevent"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/pagefooter"
)

var callbackPage = template.Must(pagefooter.Parse(pageFiles, "callback_recovery.html").ParseFS(pageFiles, "brand.css"))

const (
	callbackExpired    = "This verification has expired."
	callbackHandled    = "This verification has already been handled. Check the original window for the result."
	callbackIneligible = "We could not finish verification. Contact your organization administrator if this continues."
)

func callbackRoute(path string) (method, purpose string) {
	switch path {
	case "/auth/dingtalk/callback":
		return "dingtalk", "login"
	case feishuCallbackPath:
		return "feishu", "login"
	case "/account/dingtalk/callback":
		return "dingtalk", "accountLinking"
	case feishuAccountCallbackPath:
		return "feishu", "accountLinking"
	}
	return "", ""
}

func (service *Service) loginFailure(w http.ResponseWriter, status int, message string) {
	service.renderRecovery(w, status, recoveryPage{Message: message, Restart: "/login"})
}

// A retry cancels a validated attempt. It never submits to a callback or carries provider parameters.
type callbackRetry struct{ Action, ID, CSRF string }

func callbackMessage(err error, message string) string {
	switch {
	case errors.Is(err, errCallbackCanceled):
		return "Verification was canceled."
	case errors.Is(err, identity.ErrProviderUnavailable):
		return message + " The provider is temporarily unavailable. Try again later."
	}
	return message
}

// Never copy an old authorization request, callback parameters or a return URL
// into the next sign-in. Only the initiating client can start a new OIDC flow.
func (service *Service) loginRecovery(w http.ResponseWriter, status int, restart string) {
	message := "This sign-in request has expired or is no longer valid."
	if status == http.StatusForbidden {
		message = "We could not confirm this sign-in request in this browser."
	}
	service.renderRecovery(w, status, recoveryPage{Message: message, Restart: restart})
}

type recoveryPage struct {
	Nonce, Provider, Message, Reference, Restart string
	Linking                                      bool
	Retry                                        *callbackRetry
	Footer                                       []config.FooterItem
}

func (service *Service) callbackRecovery(w http.ResponseWriter, r *http.Request, status int, message string, retry *callbackRetry) {
	method, purpose := callbackRoute(r.URL.Path)
	label := "DingTalk"
	if method == "feishu" {
		label = "Feishu"
	}
	if message == "" {
		// Reveal only what the caller knows about its own browser, even for an unknown state.
		message = "We could not confirm this request. The browser session may have changed."
		if len(service.cookieValue(r, "browser")) != 43 {
			message = "The original browser session is missing here."
		}
	}
	service.renderRecovery(w, status, recoveryPage{
		Provider: label, Message: message, Reference: authevent.FromContext(r.Context()).RequestID,
		Linking: purpose == "accountLinking", Retry: retry,
	})
}

func (service *Service) renderRecovery(w http.ResponseWriter, status int, page recoveryPage) {
	nonce := config.RandomSecret()
	w.Header().Set("Referrer-Policy", "origin")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'nonce-"+nonce+"'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	page.Nonce, page.Footer = nonce, service.configuration.Footer.Items
	writeHTMLPageStatus(w, callbackPage, page, status)
}
