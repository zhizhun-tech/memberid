package oidcprovider

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/authevent"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

var errCallbackRejected = errors.New("authentication callback rejected")
var errCallbackCanceled = errors.New("authentication canceled")

func (service *Service) recordVerification(r *http.Request, event authevent.Event, method string, err error) {
	event.RequestID = authevent.FromContext(r.Context()).RequestID
	event.Type, event.Method, event.Outcome = "authentication.verify", method, "succeeded"
	if err != nil {
		event.Outcome, event.ReasonCode = "failed", "backendUnavailable"
		var username *identity.UsernameRejection
		var protocolError *oidc.Error
		switch {
		case errors.As(err, &username):
			event.Outcome, event.ReasonCode = "rejected", identity.UsernameReasonCode(username.Reason)
		case errors.Is(err, identity.ErrVerificationCommitUnconfirmed):
			event.ReasonCode = "commitUnconfirmed"
		case errors.Is(err, identity.ErrProviderUnavailable):
			event.ReasonCode = "providerUnavailable"
		case errors.Is(err, errCallbackCanceled):
			event.Outcome, event.ReasonCode = "rejected", "canceled"
		case errors.Is(err, identity.ErrRateLimited):
			event.Outcome, event.ReasonCode = "rejected", "rateLimited"
		case errors.Is(err, identity.ErrPhoneChallenge), errors.Is(err, identity.ErrPasswordCredential), errors.Is(err, errCallbackRejected), errors.Is(err, pgx.ErrNoRows):
			event.Outcome, event.ReasonCode = "rejected", "invalidCredential"
		case errors.Is(err, identity.ErrIneligible), errors.Is(err, identity.ErrForbidden), errors.Is(err, identity.ErrConflict):
			event.Outcome, event.ReasonCode = "rejected", "ineligible"
		case errors.As(err, &protocolError) && protocolError.ErrorType == oidc.InvalidGrant:
			event.Outcome, event.ReasonCode = "rejected", "invalidCredential"
		case errors.As(err, &protocolError) && protocolError.ErrorType == oidc.InvalidRequest:
			event.Outcome, event.ReasonCode = "rejected", "ineligible"
		}
	}
	service.events.Offer(event)
}

func accountVerificationError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return identity.ErrIneligible
	}
	return err
}

var errBrowserMismatch = fmt.Errorf("browser binding mismatch: %w", identity.ErrIneligible)
var errRequestExpired = errors.New("authentication request expired")

// A missing row is not evidence that a callback expired or was replayed.
// Lookup failures carry no workflow or tenant references.
func callbackLookupFailure(event *authevent.Event, r *http.Request, err error) {
	switch {
	case len(accountBrowser(r)) != 43:
		event.CallbackStage, event.CallbackReason = "browser", "browserMissing"
	case errors.Is(err, errBrowserMismatch):
		event.CallbackStage, event.CallbackReason = "browser", "browserMismatch"
	case errors.Is(err, errRequestExpired):
		event.CallbackStage, event.CallbackReason = "attempt", "expired"
	case errors.Is(err, pgx.ErrNoRows), errors.Is(err, identity.ErrIneligible), err == nil:
		event.CallbackStage, event.CallbackReason = "request", "attemptUnknown"
	default:
		event.CallbackStage, event.CallbackReason = "request", "lookupFailed"
	}
}

func callbackFailure(event *authevent.Event, value string) error {
	event.CallbackStage = "provider"
	switch value {
	case "access_denied":
		event.CallbackReason = "canceled"
		return errCallbackCanceled
	case "server_error", "temporarily_unavailable":
		event.CallbackReason = "providerUnavailable"
		return identity.ErrProviderUnavailable
	case "":
		event.CallbackReason = "missingCode"
	default:
		event.CallbackReason = "providerError"
	}
	return errCallbackRejected
}

// Keep the existing outcome and reasonCode independent of the additional evidence.
func callbackError(event *authevent.Event, stage string, err error) {
	var protocolError *oidc.Error
	switch {
	case errors.Is(err, identity.ErrVerificationCommitUnconfirmed):
		event.CallbackStage, event.CallbackReason = "commit", "commitUnconfirmed"
	case errors.Is(err, identity.ErrStaleVerification):
		event.CallbackStage, event.CallbackReason = "attempt", "stateChanged"
	case errors.Is(err, identity.ErrIneligible), errors.Is(err, identity.ErrConflict), errors.Is(err, identity.ErrForbidden), errors.Is(err, identity.ErrMemberCreationDisabled):
		event.CallbackStage, event.CallbackReason = "eligibility", "ineligible"
	case errors.Is(err, identity.ErrProviderUnavailable):
		event.CallbackStage, event.CallbackReason = "provider", "providerUnavailable"
	case errors.As(err, &protocolError) && protocolError.ErrorType == oidc.InvalidRequest:
		event.CallbackStage, event.CallbackReason = "attempt", "stateChanged"
	case stage == "attempt":
		event.CallbackStage, event.CallbackReason = stage, "updateFailed"
	case stage == "eligibility":
		event.CallbackStage, event.CallbackReason = stage, "checkFailed"
	case stage == "provider":
		event.CallbackStage, event.CallbackReason = stage, "verificationFailed"
	case stage == "commit":
		event.CallbackStage, event.CallbackReason = stage, "transactionFailed"
	}
}
