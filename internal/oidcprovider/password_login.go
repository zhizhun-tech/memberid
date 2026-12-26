package oidcprovider

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/authevent"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

func splitPasswordLoginName(value string) (name, suffix string, qualified bool) {
	name, suffix, qualified = strings.Cut(value, "@")
	if _, slug := parseLoginOrganization(suffix); slug != "" {
		suffix = slug
	}
	return identity.CanonicalLoginName(name), suffix, qualified
}

func (service *Service) passwordLogin(w http.ResponseWriter, r *http.Request, request *authorizationRequest, registered loginPolicy) {
	if registered.registration.SubjectKind != "member" || request.phonePending() || request.externalPending() || request.Verification != nil ||
		slices.Contains(request.prompts(), "none") {
		service.loginFailure(w, http.StatusBadRequest, "Password login is unavailable for this request")
		return
	}
	organizationID := loginOrganizationID(request, registered)
	username, suffix, qualified := splitPasswordLoginName(r.PostForm.Get("username"))
	if organizationID == "" {
		organizationID = service.selectedLoginOrganization(w, r, request, registered)
		if organizationID == "" {
			return
		}
		// Browser-held OIDC entries are inserted below. Other requests must
		// retain this selection even when the first password attempt fails.
		if request.entry == nil {
			if err := service.saveLoginNavigation(r.Context(), request); err != nil {
				service.loginRecovery(w, http.StatusBadRequest, "/login")
				return
			}
		}
	} else if qualified && suffix != organizationID {
		id, slug := parseLoginOrganization(suffix)
		if slug != "" {
			var err error
			id, err = service.store.LoginOrganizationIDBySlug(r.Context(), slug)
			if err != nil && !errors.Is(err, identity.ErrNotFound) {
				service.organizationFailure(w, err)
				return
			}
		}
		if id != organizationID {
			service.renderLogin(w, r, request, registered, "The username does not match this organization.")
			return
		}
	}
	if !service.allowLoginMethod(w, r, request, registered, "password", "") {
		return
	}
	if request.entry != nil {
		if err := service.storage.insertLoginEntry(r.Context(), request); err != nil {
			service.loginRecovery(w, http.StatusBadRequest, "/login")
			return
		}
	}
	event := service.loginEvent(r.Context(), request)
	err := service.verifyPasswordLogin(w, r, request, organizationID, username, r.PostForm.Get("password"), &event)
	var mismatch *identity.PasswordMismatch
	if errors.As(err, &mismatch) {
		event.OrganizationID, event.MemberID = organizationID, mismatch.MemberID
	}
	service.recordVerification(r, event, "pwd", err)
	if errors.Is(err, identity.ErrRateLimited) {
		service.renderLogin(w, r, request, registered, "Too many sign-in attempts. Try again later.")
		return
	}
	if errors.Is(err, errAccountChanged) {
		service.renderLogin(w, r, request, registered, "Use the password for the account shown above.")
		return
	}
	if errors.Is(err, identity.ErrPasswordCredential) {
		service.renderLogin(w, r, request, registered, "The organization, username, or password is incorrect.")
		return
	}
	if err != nil {
		service.loginFailure(w, http.StatusServiceUnavailable, "Login temporarily unavailable")
		return
	}
	if required, err := service.consentNeeded(r.Context(), request, registered, event.MemberID, event.OrganizationID); err != nil || required {
		service.renderLogin(w, r, request, registered, "")
		return
	}
	request.MemberID, request.OrganizationID = event.MemberID, event.OrganizationID
	if err := service.finish(w, r, request); err != nil {
		service.loginFailure(w, http.StatusForbidden, "Identity is no longer eligible. Start a new login.")
	}
}

func (service *Service) verifyPasswordLogin(w http.ResponseWriter, r *http.Request, request *authorizationRequest, organizationID, username, password string, event *authevent.Event) error {
	select {
	case service.passwordWork <- struct{}{}:
		defer func() { <-service.passwordWork }()
	default:
		return identity.ErrRateLimited
	}
	completed := *request
	completed.SessionID = newID()
	secret := config.RandomSecret()
	var next browserInventory
	var admission identity.MemberAdmission
	err := service.store.VerifyPasswordAndApply(r.Context(), organizationID, username, password, func(tx pgx.Tx, verified identity.MemberAdmission) error {
		admission = verified
		err := service.persistVerifiedSession(r.Context(), tx, &completed, verified.Verification, verified.MemberID, secret)
		if err == nil {
			next, err = service.verifiedInventory(r, tx, request, secret)
		}
		return err
	})
	if err != nil {
		return err
	}
	*request = completed
	event.Actor = authevent.Actor{Kind: "member", ID: admission.MemberID}
	event.MemberID, event.OrganizationID, event.BindingID = admission.MemberID, admission.OrganizationID, admission.BindingID
	event.FactorID, event.SessionID = admission.Factor.ID, completed.SessionID
	service.publishInventory(w, next)
	return nil
}
