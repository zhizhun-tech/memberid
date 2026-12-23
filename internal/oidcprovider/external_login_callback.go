package oidcprovider

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/authevent"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func externalCallbackCode(r *http.Request, kind string) (string, bool) {
	if kind == "feishu" {
		return r.Form.Get("code"), accountFields(r, "state", "code", "error", "error_description")
	}
	return dingTalkCallbackCode(r)
}

func (service *Service) externalLoginCallback(w http.ResponseWriter, r *http.Request, kind string) {
	if !service.accountProviderEnabled(kind) {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	event := authevent.Event{Purpose: "login"}
	failure := errCallbackRejected
	completed := false
	defer func() {
		if !completed {
			service.recordVerification(r, event, kind, failure)
		}
	}()
	code, valid := externalCallbackCode(r, kind)
	state := r.Form.Get("state")
	if !valid || len(state) != 43 {
		event.CallbackStage, event.CallbackReason = "request", "malformed"
		service.callbackRecovery(w, r, 400, "", nil)
		return
	}
	column := "data->'dingtalk'->>'stateHash'"
	if kind == "feishu" {
		column = "data->'feishu'->>'stateHash'"
	}
	request, err := service.externalLoginRequest(r, state, column)
	if err != nil {
		callbackLookupFailure(&event, r, err)
		if kind != "feishu" || !errors.Is(err, identity.ErrIneligible) {
			failure = err
		}
		service.callbackRecovery(w, r, 400, "We could not confirm this sign-in. It may have expired or the browser session may have changed.", nil)
		return
	}
	var deadline time.Time
	var consumed bool
	hash := config.SecretHash(state)
	switch {
	case kind == "feishu" && request.Feishu != nil && sameSecret(request.Feishu.StateHash, hash):
		attempt := request.Feishu
		event = service.loginEvent(r.Context(), request)
		event.OrganizationID, event.ProviderID = attempt.OrganizationID, attempt.ProviderID
		deadline, consumed = attempt.ExpiresAt, attempt.Verifier == ""
	case kind == "dingtalk" && request.DingTalk != nil && sameSecret(request.DingTalk.StateHash, hash):
		attempt := request.DingTalk
		event = service.loginEvent(r.Context(), request)
		event.OrganizationID, event.ProviderID = attempt.OrganizationID, attempt.ProviderID
		deadline, consumed = attempt.ExpiresAt, attempt.Consumed
	default:
		event.CallbackStage, event.CallbackReason = "request", "attemptUnknown"
		service.callbackRecovery(w, r, 400, "", nil)
		return
	}
	registered, err := service.loginPolicy(r.Context(), request)
	if err != nil || request.Complete || request.Verification != nil || registered.registration.SubjectKind != "member" ||
		registered.registration.OrganizationID != "" && registered.registration.OrganizationID != event.OrganizationID {
		if err == nil {
			err = identity.ErrIneligible
		}
		callbackError(&event, "eligibility", err)
		service.callbackRecovery(w, r, 400, "", nil)
		return
	}
	if consumed {
		event.CallbackStage, event.CallbackReason = "attempt", "consumed"
		service.callbackRecovery(w, r, 400, callbackHandled, nil)
		return
	}
	// Saving an attempt replaces the browser-held SAML continuation.
	retry := func() *callbackRetry {
		return &callbackRetry{organizationLoginPath(request.ProviderOrganizationID), request.GetID(), request.CSRF}
	}
	if !deadline.After(service.now()) {
		event.CallbackStage, event.CallbackReason = "attempt", "expired"
		service.callbackRecovery(w, r, 400, callbackExpired, retry())
		return
	}
	// Consume the attempt before provider I/O. Only a fresh authorization may retry.
	var verifier string
	if kind == "feishu" {
		verifier, request.Feishu.Verifier = request.Feishu.Verifier, ""
	} else {
		request.DingTalk.Consumed = true
	}
	if err := service.storage.saveRequest(r.Context(), request); err != nil {
		callbackError(&event, "attempt", err)
		failure = err
		service.callbackRecovery(w, r, 400, "", nil)
		return
	}
	if r.Form.Get("error") != "" || code == "" {
		failure = callbackFailure(&event, r.Form.Get("error"))
		service.callbackRecovery(w, r, 200, callbackMessage(failure, "Verification did not complete."), retry())
		return
	}
	allowed, err := service.loginMethodAllowed(r, request, registered, kind, event.ProviderID)
	if err != nil {
		failure = err
		callbackError(&event, "eligibility", err)
		service.callbackRecovery(w, r, 503, "Sign-in is temporarily unavailable. Try again later.", nil)
		return
	}
	if !allowed {
		failure = identity.ErrIneligible
		event.CallbackStage, event.CallbackReason = "eligibility", "ineligible"
		service.callbackRecovery(w, r, 403, "This sign-in method is unavailable for this application.", retry())
		return
	}
	if kind == "feishu" {
		proof, err := service.feishu.Verify(r.Context(), request.Feishu.FeishuLoginContext, service.configuration.Issuer+feishuCallbackPath, code, verifier)
		if err != nil {
			failure = err
			callbackError(&event, "provider", err)
			service.callbackRecovery(w, r, 200, callbackMessage(err, "Unable to verify the Feishu identity."), retry())
			return
		}
		completed = true
		service.completeExternalLogin(w, r, request, deadline, "Feishu", event, func(ctx context.Context, tx pgx.Tx) (identity.MemberAdmission, error) {
			return service.feishu.Admit(ctx, tx, proof)
		})
		return
	}
	proof, err := service.dingtalk.Verify(r.Context(), request.DingTalk.DingTalkLoginContext, code)
	if err != nil {
		failure = err
		callbackError(&event, "provider", err)
		service.callbackRecovery(w, r, 200, callbackMessage(err, "Unable to verify DingTalk membership."), retry())
		return
	}
	completed = true
	service.completeExternalLogin(w, r, request, deadline, "DingTalk", event, func(ctx context.Context, tx pgx.Tx) (identity.MemberAdmission, error) {
		return service.dingtalk.Admit(ctx, tx, proof)
	})
}
