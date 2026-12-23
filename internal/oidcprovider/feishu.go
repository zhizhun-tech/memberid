package oidcprovider

import (
	"html/template"
	"net/http"
	"time"

	"github.com/zhizhun-tech/memberid/internal/browserauth"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/feishu"
	"golang.org/x/oauth2"
)

const feishuCallbackPath = "/auth/feishu/callback"

type feishuAttempt = browserauth.FeishuAttempt

func (service *Service) startFeishu(w http.ResponseWriter, r *http.Request, request *authorizationRequest, registered loginPolicy) {
	if service.feishu == nil || registered.registration.SubjectKind != "member" || request.Verification != nil || request.phonePending() || request.externalPending() {
		http.Error(w, "Feishu login is unavailable for this transaction.", http.StatusBadRequest)
		return
	}
	organizationID, providerID := loginOrganizationID(request, registered), r.PostForm.Get("provider")
	if providerID == "" || organizationID == "" || r.PostForm.Get("organization") != organizationID {
		http.Error(w, "Invalid Feishu provider selection", http.StatusBadRequest)
		return
	}
	app, login, err := service.feishu.LoginSource(r.Context(), organizationID, providerID)
	if err != nil {
		service.renderLogin(w, r, request, registered, "Feishu is not available for that organization.")
		return
	}
	if !service.allowLoginMethod(w, r, request, registered, "feishu", login.ProviderID) {
		return
	}
	state, verifier := config.RandomSecret(), oauth2.GenerateVerifier()
	request.Feishu = &feishuAttempt{FeishuLoginContext: login, StateHash: config.SecretHash(state), Verifier: verifier, ExpiresAt: service.now().Add(time.Duration(service.loginMinutes.Feishu) * time.Minute)}
	request.Fresh = true
	request.ProviderOrganizationID = organizationID
	if err := service.saveExternalLogin(w, r, request, state, service.loginMinutes.Feishu); err != nil {
		service.loginRecovery(w, http.StatusBadRequest, "/login")
		return
	}
	writeFeishuNavigation(w, feishu.AuthorizationURL(app.ClientID, service.configuration.Issuer+feishuCallbackPath, state, verifier), requestLoginURL(request))
}

var feishuNavigation = template.Must(template.New("feishu-navigation").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Continue to Feishu</title></head><body><main>
<p><a id="provider" href="{{.Destination}}">Continue to Feishu</a></p>
<p><a id="resume" href="{{.Resume}}">Return to MemberID</a></p></main>
<script nonce="{{.Nonce}}">
// Back and reload must reopen the pending interaction with GET.
history.replaceState(null, "", document.getElementById("resume").href);
history.pushState(null, "", location.href);
location.replace(document.getElementById("provider").href);
</script></body></html>`))

func writeFeishuNavigation(w http.ResponseWriter, destination, resume string) {
	nonce := config.RandomSecret()
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	writeHTMLPage(w, feishuNavigation, struct{ Destination, Resume, Nonce string }{destination, resume, nonce})
}
