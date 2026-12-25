package oidcprovider

import (
	"context"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

func (service *Service) loadSession(r *http.Request, request *authorizationRequest) bool {
	if request.Fresh || request.externalPending() || slices.Contains(request.prompts(), "login") {
		return false
	}
	client, err := service.loginPolicy(r.Context(), request)
	if err != nil {
		return false
	}
	sessions, err := service.browserSignIns(r)
	if err != nil {
		return false
	}
	current := service.selection(r)
	for _, s := range sessions {
		if request.SessionID != "" && s.id == request.SessionID || request.SessionID == "" && s.hash == current.hash {
			if request.ClientID == "" && request.SessionID == "" {
				request.SelectedMemberID = current.memberID
				if request.SelectedMemberID == "" {
					request.SelectedMemberID = s.memberID
				}
			}
			return service.reuseSignIn(r, request, client, s)
		}
	}
	return false
}

func (service *Service) reuseSignIn(r *http.Request, request *authorizationRequest, registered loginPolicy, session browserSignIn) bool {
	verified := session.verified
	if maxAge := request.Input.MaxAge; request.SAML == nil && maxAge != nil {
		age := service.now().Sub(verified.AuthenticatedAt)
		// OIDC Core 3.1.2.1 equates zero with prompt=login, even within the same second.
		if *maxAge == 0 || age < 0 || age.Seconds() > float64(*maxAge) {
			return false
		}
	}
	if request.ClientID == "" && !service.freshAccountSession(accountSession{verified: verified}) {
		return false
	}
	factor, err := service.store.Factor(r.Context(), identity.ParseKey[identity.Factor](verified.Factor.ID))
	if err != nil || factor.Status != "active" {
		return false
	}
	if registered.registration.SubjectKind == "factor" && factor.Type != "phone" {
		return false
	}
	if factor.Type != "phone" {
		members, err := service.store.SessionMembers(r.Context(), factor.ID, session.id)
		if err != nil || len(members) == 0 {
			return false
		}
	}
	organizationID := loginOrganizationID(request, registered)
	// The no-choice fallback can display a verified account with no binding.
	// A pre-block sign-in must offer fresh authentication instead.
	if organizationID != "" && registered.registration.SubjectKind == "member" {
		var stale bool
		err := service.store.Database().QueryRow(r.Context(), `SELECT EXISTS (
			SELECT FROM authentication_sessions s
			JOIN member_auth_factor_bindings b ON b.authentication_factor_id=s.authentication_factor_id
			JOIN members m ON m.id=b.member_id
			WHERE s.id=$1 AND b.organization_id=$2 AND b.status='active' AND (s.sign_in_order<m.sign_in_floor OR m.id=ANY(s.browser_signed_out_members)))`,
			identity.ParseRuntimeUUID(session.id), identity.ParseKey[identity.Organization](organizationID)).Scan(&stale)
		if err != nil || stale {
			return false
		}
	}
	policy, err := registered.authentication(r.Context(), service.store.Database(), request, organizationID)
	if err != nil || policy != nil && !policy.Allows(factor.Type, factor.ProviderID) {
		return false
	}
	switch factor.Type {
	case "dingtalk":
		if service.dingtalk == nil {
			return false
		}
		if organizationID != "" {
			if _, err := service.dingtalk.ApplicationSource(r.Context(), organizationID, factor.ProviderID); err != nil {
				return false
			}
		}
	case "feishu":
		if service.feishu == nil {
			return false
		}
		if organizationID != "" {
			if _, _, err := service.feishu.LoginSource(r.Context(), organizationID, factor.ProviderID); err != nil {
				return false
			}
		}
	}
	verified.Factor = factor
	request.SessionID = session.id
	setVerification(request, verified)
	return true
}

func setVerification(request *authorizationRequest, verified identity.Verification) {
	request.Verification = &verified
	request.FactorID, request.FactorType, request.Method = verified.Factor.ID, verified.Factor.Type, verified.Method
	request.AuthTime = verified.AuthenticatedAt
	request.MemberID, request.OrganizationID, request.BindingID = "", "", ""
}
func (service *Service) members(r *http.Request, request *authorizationRequest, client loginPolicy) ([]identity.Member, error) {
	if request.Verification == nil || client.registration.SubjectKind == "factor" {
		return nil, nil
	}
	members, err := service.store.SessionMembers(r.Context(), request.FactorID, request.SessionID)
	if err != nil {
		return nil, err
	}
	return service.filterMembers(r, request, client, members)
}

func (service *Service) submittedMembers(r *http.Request, request *authorizationRequest, client loginPolicy) ([]identity.Member, error) {
	if request.SAML == nil {
		return service.members(r, request, client)
	}
	// Resolve the submitted Member from the binding first. SAML checks the
	// sign-in under lock in finishSAML and audits a failed session read there.
	members, err := service.store.EligibleMembers(r.Context(), request.FactorID)
	if err != nil {
		return nil, err
	}
	return service.filterMembers(r, request, client, members)
}

func (service *Service) filterMembers(r *http.Request, request *authorizationRequest, client loginPolicy, members []identity.Member) ([]identity.Member, error) {
	organizationID := loginOrganizationID(request, client)
	filtered := members[:0]
	for _, member := range members {
		if request.SelectedMemberID != "" && request.SelectedMemberID != member.ID {
			continue
		}
		if (organizationID == "" || member.OrganizationID == organizationID) &&
			(request.SAML != nil || !identity.ValidID(request.Input.LoginHint, identity.MemberKind) || member.ID == request.Input.LoginHint) {
			if organizationID == "" && client.activation != nil {
				if _, err := client.activation(r.Context(), member.OrganizationID); errors.Is(err, identity.ErrIneligible) {
					continue
				} else if err != nil {
					return nil, err
				}
			}
			policy, err := client.authentication(r.Context(), service.store.Database(), request, member.OrganizationID)
			if errors.Is(err, identity.ErrIneligible) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if policy != nil && !policy.Allows(request.Verification.Factor.Type, request.Verification.Factor.ProviderID) {
				continue
			}
			if request.SAML != nil || client.activation != nil {
				revision := request.AdmissionRevision
				if request.SAML != nil {
					revision = request.SAML.AdmissionOrder
				}
				err := identity.CheckMemberAdmission(r.Context(), service.store.Database(), member.OrganizationID, request.ClientID, member.ID, revision)
				if errors.Is(err, identity.ErrIneligible) {
					continue
				}
				if err != nil {
					return nil, err
				}
			}
			if organizationID == "" && len(request.APIAccess) > 0 {
				allowed := true
				for id := range request.APIAccess {
					if _, err := request.approvedAPI(r.Context(), service.store.Database(), member.OrganizationID, id); err != nil {
						allowed = false
						break
					}
				}
				if !allowed {
					continue
				}
			}
			filtered = append(filtered, member)
		}
	}
	return filtered, nil
}

func (service *Service) finish(w http.ResponseWriter, r *http.Request, request *authorizationRequest) error {
	if request.ClientID == "" {
		return service.finishDirectLogin(w, r, request)
	}
	if request.SAML != nil {
		return service.finishSAML(w, r, request, "")
	}
	if request.HintSubject != "" && request.GetSubject() != request.HintSubject {
		service.loginError(w, r, request, "login_required")
		return nil
	}
	// Bound a new application grant separately from the browser login.
	if !request.AbsoluteExpiry.IsZero() && !canIssue(service.now(), request.AbsoluteExpiry) {
		return oidc.ErrInvalidGrant()
	}
	if err := service.storage.eligible(r.Context(), service.store.Database(), &request.grant); err != nil {
		return err
	}
	if _, err := service.limitAPIRequest(r.Context(), request, request.OrganizationID, request.MemberID); err != nil {
		if errors.Is(err, errAdminConsent) {
			service.loginError(w, r, request, "consent_required")
			return nil
		}
		if errors.Is(err, oidc.ErrAccessDenied()) {
			service.loginError(w, r, request, "access_denied")
			return nil
		}
		return err
	}
	request.Complete = true
	if err := service.storage.saveRequest(r.Context(), request); err != nil {
		return err
	}
	service.rememberOrganization(w, r, request)
	http.Redirect(w, r, service.configuration.Issuer+"/oauth/authorize/callback?id="+url.QueryEscape(request.ID), http.StatusSeeOther)
	return nil
}

func (service *Service) declineLogin(w http.ResponseWriter, r *http.Request, request *authorizationRequest) {
	if request.SAML != nil {
		if err := service.finishSAML(w, r, request, "RequestDenied"); err != nil {
			service.loginRecovery(w, http.StatusBadRequest, "/login")
		}
		return
	}
	// Retain the request ID through the original deadline. A previously
	// rendered form must not complete a declined request in another tab.
	request.Denied = true
	if err := service.storage.saveRequest(r.Context(), request); err != nil {
		service.loginRecovery(w, http.StatusBadRequest, "/login")
		return
	}
	service.loginError(w, r, request, "access_denied")
}

func (service *Service) loginError(w http.ResponseWriter, r *http.Request, request *authorizationRequest, kind string) {
	if request.SAML != nil {
		if err := service.finishSAML(w, r, request, "NoPassive"); err != nil {
			http.Error(w, "SAML login could not complete", http.StatusBadRequest)
		}
		return
	}
	protocolError := &oidc.Error{ErrorType: "login_required"}
	switch kind {
	case "access_denied":
		protocolError.ErrorType = "access_denied"
	case "consent_required":
		protocolError.ErrorType = "consent_required"
	case "interaction_required":
		protocolError.ErrorType = "interaction_required"
	}
	op.AuthRequestError(w, r.WithContext(op.ContextWithIssuer(r.Context(), service.configuration.Issuer)), &request.Input, protocolError, service.protocol)
}

func loginOrganizationID(request *authorizationRequest, registered loginPolicy) string {
	if registered.registration.OrganizationID != "" {
		return registered.registration.OrganizationID
	}
	return request.ProviderOrganizationID
}

// IDs are case-sensitive. Only login names may be folded or looked up as aliases.
func parseLoginOrganization(value string) (id, slug string) {
	if identity.ValidID(value, identity.OrganizationKind) {
		return value, ""
	}
	if identity.ValidOrganizationSlug(value) {
		return "", identity.CanonicalLoginName(value)
	}
	return "", ""
}

func (service *Service) requireLoginOrganization(ctx context.Context, organizationID string) error {
	organization, err := service.store.Organization(ctx, identity.ParseKey[identity.Organization](organizationID))
	if errors.Is(err, identity.ErrNotFound) {
		return identity.ErrIneligible
	}
	if err != nil {
		return err
	}
	if organization.Status != "enabled" {
		return identity.ErrIneligible
	}
	return nil
}

func (service *Service) organizationFailure(w http.ResponseWriter, err error) {
	status, message := loginOrganizationFailure(err)
	service.loginFailure(w, status, message)
}

func loginOrganizationFailure(err error) (int, string) {
	if errors.Is(err, identity.ErrIneligible) || errors.Is(err, identity.ErrNotFound) {
		return http.StatusNotFound, "Organization login is unavailable"
	}
	return http.StatusServiceUnavailable, "Login temporarily unavailable"
}

// Slugs are bookmarkable aliases. Only the permanent ID enters a transaction.
func (service *Service) organizationSlugLogin(w http.ResponseWriter, r *http.Request, slug string) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id, err := service.store.LoginOrganizationIDBySlug(r.Context(), slug)
	if err != nil {
		service.organizationFailure(w, err)
		return
	}
	path := "/login/" + id
	if requestID := r.Form.Get("request"); requestID != "" {
		path = organizationLoginURL(id, requestID)
	}
	http.Redirect(w, r, path, http.StatusSeeOther)
}

func (service *Service) bindLaunchOrganization(ctx context.Context, request *authorizationRequest, id string) error {
	if !identity.ValidID(id, identity.OrganizationKind) {
		return identity.ErrIneligible
	}
	policy, err := service.loginPolicy(ctx, request)
	if err != nil {
		return err
	}
	if policy.registration.SubjectKind != "member" || policy.registration.OrganizationID != "" && policy.registration.OrganizationID != id {
		return identity.ErrIneligible
	}
	return service.selectLoginOrganization(ctx, request, policy, id)
}

func (service *Service) selectLoginOrganization(ctx context.Context, request *authorizationRequest, policy loginPolicy, value string) error {
	id, slug := parseLoginOrganization(value)
	var err error
	switch {
	case id != "":
		err = service.requireLoginOrganization(ctx, id)
	case slug != "":
		id, err = service.store.LoginOrganizationIDBySlug(ctx, slug)
	default:
		return identity.ErrInvalid
	}
	if err != nil {
		return err
	}
	if policy.activation != nil {
		activation, err := policy.activation(ctx, id)
		if err != nil {
			return err
		}
		request.EnablementID = activation
	}
	if err := request.selectAPIConsumer(ctx, service.store.Database(), id); err != nil {
		return err
	}
	request.ProviderOrganizationID = id
	return nil
}

func (service *Service) selectedLoginOrganization(w http.ResponseWriter, r *http.Request, request *authorizationRequest, policy loginPolicy) string {
	if r.PostForm.Get("action") == "choose-organization" && r.PostForm.Has("forget") {
		id := r.PostForm.Get("forget")
		ids := service.recentOrganizationIDs(r)
		service.writeRecentOrganizations(w, slices.DeleteFunc(ids, func(old string) bool { return old == id }))
		target := requestLoginURL(request)
		if request.ClientID == "" {
			target = "/login"
			if request.Fresh {
				target += "?reauth=1"
			}
		}
		http.Redirect(w, r, target+"#entry", http.StatusSeeOther)
		return ""
	}
	value := r.PostForm.Get("organization")
	if r.PostForm.Get("action") == "password" {
		name, suffix, qualified := splitPasswordLoginName(r.PostForm.Get("username"))
		if !qualified || name == "" || suffix == "" {
			service.renderLogin(w, r, request, policy, "Enter username@organization or choose an organization.")
			return ""
		}
		value = suffix
	}
	if err := service.selectLoginOrganization(r.Context(), request, policy, value); err != nil {
		if errors.Is(err, identity.ErrInvalid) || errors.Is(err, identity.ErrIneligible) || errors.Is(err, identity.ErrNotFound) {
			service.renderLogin(w, r, request, policy, "Enter a valid organization login name or ID.")
		} else {
			service.organizationFailure(w, err)
		}
		return ""
	}
	return request.ProviderOrganizationID
}

func (service *Service) login(w http.ResponseWriter, r *http.Request, pathOrganizationID string) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := r.Form.Get("request")
	if r.Method == http.MethodGet {
		p := service.browserProof(r)
		if len(p.slots) > 1 || len(p.inventories) == 0 && len(p.direct) > 0 {
			next, err := service.issueInventory(r, service.store.Database(), p, "", false)
			if err != nil {
				service.loginFailure(w, http.StatusServiceUnavailable, "Login temporarily unavailable")
				return
			}
			service.publishInventory(w, next)
		}
	}
	if r.Method == http.MethodGet && id == "" || r.Method == http.MethodPost && strings.HasPrefix(id, "direct.") {
		service.directLogin(w, r, pathOrganizationID)
		return
	}
	var request *authorizationRequest
	var err error
	if strings.HasPrefix(id, oidcLoginPrefix) {
		request, err = service.readLoginEntry(r.Context(), id)
	} else if strings.HasPrefix(id, samlLoginPrefix) {
		request, err = service.readSAMLLogin(r.Context(), id)
	} else {
		request, err = service.storage.loginRequestByID(r.Context(), id)
	}
	if err != nil {
		service.loginRecovery(w, http.StatusBadRequest, "/login")
		return
	}
	if strings.HasPrefix(id, oidcLoginPrefix) && request.entry == nil && r.PostForm.Get("action") == "continue" {
		service.loginRecovery(w, http.StatusBadRequest, "/login")
		return
	}
	service.loginTransaction(w, r, request, pathOrganizationID)
}

func validLoginSubmission(r *http.Request, issuer, csrf string) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && mediaType == "application/x-www-form-urlencoded" && r.Header.Get("Origin") == issuer && sameSecret(csrf, r.PostForm.Get("csrf"))
}

func (service *Service) loginTransaction(w http.ResponseWriter, r *http.Request, request *authorizationRequest, pathOrganizationID string) {
	if request.Complete {
		service.loginRecovery(w, http.StatusBadRequest, "/login")
		return
	}
	registered, err := service.loginPolicy(r.Context(), request)
	if err != nil {
		service.loginFailure(w, http.StatusBadRequest, "Invalid client")
		return
	}
	if pathOrganizationID != "" {
		selectedOrganizationID := loginOrganizationID(request, registered)
		if registered.registration.SubjectKind != "member" || selectedOrganizationID != "" && selectedOrganizationID != pathOrganizationID {
			service.loginFailure(w, http.StatusBadRequest, "Invalid organization selection")
			return
		}
		if request.ProviderOrganizationID == "" {
			if (r.Method != http.MethodGet && registered.registration.OrganizationID == "") || request.Verification != nil || request.phonePending() || request.externalPending() {
				service.loginFailure(w, http.StatusBadRequest, "Invalid organization selection")
				return
			}
			if err := service.selectLoginOrganization(r.Context(), request, registered, pathOrganizationID); err != nil {
				service.organizationFailure(w, err)
				return
			}
			if r.Method == http.MethodGet {
				// The incoming entry still represents the original unscoped
				// request. Seal the selected organization only into its forms.
				if request.entry != nil && registered.registration.OrganizationID == "" {
					request.chooserURL = organizationLoginURL("", request.GetID()) + "#entry"
					if r.URL.Query().Get("addAccount") == "1" {
						request.Fresh = true
					}
				}
				if err := service.saveLoginNavigation(r.Context(), request); err != nil {
					service.loginRecovery(w, http.StatusBadRequest, "/login")
					return
				}
			}
		} else if err := service.requireLoginOrganization(r.Context(), pathOrganizationID); err != nil {
			service.organizationFailure(w, err)
			return
		}
	} else if r.Method == http.MethodGet && request.ProviderOrganizationID != "" {
		http.Redirect(w, r, requestLoginURL(request), http.StatusSeeOther)
		return
	}
	message := ""
	if r.Method == http.MethodGet && registered.registration.SubjectKind == "member" && loginOrganizationID(request, registered) == "" && slices.Contains(request.prompts(), "none") && request.SAML == nil && identity.ValidID(request.Input.LoginHint, identity.MemberKind) {
		var organizationID string
		err := service.store.Database().QueryRow(r.Context(), "SELECT organization_id FROM members WHERE id=$1", identity.ParseKey[identity.Member](request.Input.LoginHint)).Scan(identity.ScanKey[identity.Organization](&organizationID))
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			service.loginFailure(w, http.StatusServiceUnavailable, "Login temporarily unavailable")
			return
		}
		if err == nil && service.selectLoginOrganization(r.Context(), request, registered, organizationID) != nil {
			service.loginError(w, r, request, "login_required")
			return
		}
	}
	if r.Method == http.MethodPost {
		if !validLoginSubmission(r, service.configuration.Issuer, request.CSRF) {
			service.loginRecovery(w, http.StatusForbidden, "/login")
			return
		}
		action := r.PostForm.Get("action")
		if action == "decline" && request.ClientID != "" {
			service.declineLogin(w, r, request)
			return
		}
		if action == "choose-sign-in" {
			service.chooseSignIn(w, r, request, registered)
			return
		}
		if request.entry != nil && request.SessionID != "" {
			shownSession := request.SessionID
			if !service.loadSession(r, request) || request.SessionID != shownSession {
				service.loginRecovery(w, http.StatusBadRequest, "/login")
				return
			}
		}
		if registered.registration.SubjectKind == "member" && loginOrganizationID(request, registered) == "" && action != "choose-organization" && action != "cancel" && action != "password" {
			service.loginFailure(w, http.StatusBadRequest, "Select an organization before continuing")
			return
		}
		if (action == "send" || action == "resend" || action == "verify") && !service.allowLoginMethod(w, r, request, registered, "phone", "") {
			return
		}
		switch action {
		case "password":
			service.passwordLogin(w, r, request, registered)
			return
		case "choose-organization":
			if request.Verification != nil || request.phonePending() || request.externalPending() ||
				registered.registration.SubjectKind != "member" || loginOrganizationID(request, registered) != "" {
				service.loginFailure(w, http.StatusBadRequest, "Invalid organization selection")
				return
			}
			organizationID := service.selectedLoginOrganization(w, r, request, registered)
			if organizationID == "" {
				return
			}
			if request.entry != nil {
				target := organizationLoginURL(organizationID, request.GetID())
				if r.PostForm.Get("addAccount") == "1" {
					target += "&addAccount=1"
				}
				http.Redirect(w, r, target, http.StatusSeeOther)
				return
			}
			if r.PostForm.Get("addAccount") == "1" {
				request.Fresh = true
			}
			if err := service.saveLoginNavigation(r.Context(), request); err != nil {
				service.loginRecovery(w, http.StatusBadRequest, "/login")
				return
			}
			http.Redirect(w, r, requestLoginURL(request), http.StatusSeeOther)
			return
		case "feishu":
			service.startFeishu(w, r, request, registered)
			return
		case "dingtalk":
			service.startDingTalk(w, r, request, registered)
			return
		case "send", "resend":
			if service.phone == nil || request.externalPending() {
				service.loginFailure(w, http.StatusBadRequest, "Phone verification unavailable")
				return
			}
			resend := action == "resend"
			if resend && (request.ChallengeID == "" || !request.phonePending() || r.PostForm.Get("phone") != request.PhoneNumber) {
				service.loginRecovery(w, http.StatusBadRequest, "/login")
				return
			}
			if request.phonePending() && !resend || request.Verification != nil {
				message = "Cancel the current verification before requesting another code."
				service.renderLogin(w, r, request, registered, message)
				return
			}
			phone, err := identity.NormalizePhone(r.PostForm.Get("phone"))
			if err != nil {
				service.rejectPhoneSend(r, service.loginEvent(r.Context(), request))
				message = "Enter a valid supported phone number."
				service.renderLogin(w, r, request, registered, message)
				return
			}
			// Reserve the attempt before provider I/O. Failed or uncertain delivery
			// stays pending until explicitly canceled.
			previous := request.ChallengeID
			request.PhoneNumber, request.Fresh, request.ChallengeID = phone, true, ""
			if err := service.storage.saveRequest(r.Context(), request); err != nil {
				service.loginRecovery(w, http.StatusBadRequest, "/login")
				return
			}
			challenge, err := service.startPhone(r, request.ID, phone, request.ClientID, service.loginEvent(r.Context(), request))
			if err != nil {
				if resend && errors.Is(err, identity.ErrRateLimited) {
					// Quota rejection occurs before the previous code is replaced.
					request.ChallengeID = previous
					message = "Please wait before requesting another code. The last code may still work."
					break
				}
				message = "Unable to send a code. Cancel verification before trying again."
				if errors.Is(err, identity.ErrRateLimited) {
					message = "Please wait before requesting another code. Cancel to start again."
				}
				service.renderLogin(w, r, request, registered, message)
				return
			}
			request.ChallengeID = challenge.ID
			request.smsRetrySeconds = int(challenge.RetryAfter.Seconds())
			message = "Code sent. Enter the latest code."
		case "verify":
			if service.phone == nil || request.externalPending() {
				service.loginFailure(w, http.StatusBadRequest, "Phone verification unavailable")
				return
			}
			if request.ChallengeID == "" || request.Verification != nil {
				message = "Request a verification code first."
				service.renderLogin(w, r, request, registered, message)
				return
			}
			if err := service.verifyPhoneLogin(w, r, request, r.PostForm.Get("code")); err != nil {
				if errors.Is(err, errAccountChanged) {
					service.loginFailure(w, http.StatusForbidden, errAccountChanged.Error())
				} else if errors.Is(err, identity.ErrPhoneChallenge) {
					service.renderLogin(w, r, request, registered, "Check the code or select Resend code.")
				} else {
					service.loginRecovery(w, http.StatusBadRequest, "/login")
				}
				return
			}
			service.renderLogin(w, r, request, registered, "")
			return
		case "cancel":
			request.DingTalk, request.Feishu = nil, nil
			request.Verification = nil
			request.ChallengeID = ""
			request.PhoneNumber = ""
			request.SessionID = ""
			if request.ClientID != "" {
				request.SelectedMemberID = ""
			}
			request.Fresh = true
			request.FactorID, request.MemberID, request.OrganizationID, request.BindingID = "", "", "", ""
			if registered.registration.OrganizationID == "" {
				if err := service.saveLoginNavigation(r.Context(), request); err != nil {
					service.loginRecovery(w, http.StatusBadRequest, "/login")
					return
				}
				http.Redirect(w, r, requestLoginURL(request), http.StatusSeeOther)
				return
			}
		case "continue":
			// A stored verification may have been signed out from another tab.
			// SAML rechecks the session under lock when issuing its assertion.
			if request.entry == nil && request.SAML == nil && request.SessionID != "" {
				sessions, err := service.browserSignIns(r)
				if err != nil {
					service.loginFailure(w, http.StatusServiceUnavailable, "Login temporarily unavailable")
					return
				}
				if !slices.ContainsFunc(sessions, func(s browserSignIn) bool { return s.id == request.SessionID }) {
					service.loginRecovery(w, http.StatusBadRequest, "/login")
					return
				}
			}
			if request.Verification == nil {
				message = "Verify your identity before continuing."
				service.renderLogin(w, r, request, registered, message)
				return
			}
			if registered.registration.SubjectKind == "member" {
				members, err := service.submittedMembers(r, request, registered)
				if err != nil {
					service.loginFailure(w, http.StatusServiceUnavailable, "Login temporarily unavailable")
					return
				}
				found := false
				for _, member := range members {
					if member.ID == r.PostForm.Get("member") {
						request.MemberID, request.OrganizationID = member.ID, member.OrganizationID
						found = true
						break
					}
				}
				if !found {
					service.renderLogin(w, r, request, registered, "Select an available Member identity.")
					return
				}
			} else if r.PostForm.Get("member") != "" {
				service.loginFailure(w, http.StatusBadRequest, "Invalid subject selection")
				return
			}
			requireConsent, err := service.consentNeeded(r.Context(), request, registered, request.MemberID, request.OrganizationID)
			if err != nil {
				service.loginFailure(w, 503, "Approval unavailable")
				return
			}
			if requireConsent && r.PostForm.Get("consent") != "yes" {
				message = "Approve the requested identity information before continuing."
				if len(request.APIAccess) > 0 {
					message = "Approve the requested API permissions before continuing."
				}
				service.renderLogin(w, r, request, registered, message)
				return
			}
			request.Approved = requireConsent
			if err := service.finish(w, r, request); err != nil {
				service.loginFailure(w, http.StatusForbidden, "Identity is no longer eligible. Start a new login.")
			}
			return
		default:
			http.Error(w, "Invalid login action", http.StatusBadRequest)
			return
		}
		if err := service.saveLoginNavigation(r.Context(), request); err != nil {
			service.loginRecovery(w, http.StatusBadRequest, "/login")
			return
		}
	} else if request.Verification == nil {
		if request.SessionID != "" {
			if !service.loadSession(r, request) {
				service.loginRecovery(w, http.StatusBadRequest, "/login")
				return
			}
		} else {
			options, err := service.signInOptions(r, request, registered)
			if err != nil {
				service.loginFailure(w, http.StatusServiceUnavailable, "Login temporarily unavailable")
				return
			}
			passive := slices.Contains(request.prompts(), "none")
			if passive && len(options) > 1 {
				service.loginError(w, r, request, "interaction_required")
				return
			}
			if len(options) == 1 && (passive || registered.registration.SubjectKind == "factor" || loginOrganizationID(request, registered) != "") {
				option := options[0]
				request.SessionID, request.SelectedMemberID = option.session.id, option.member.ID
				setVerification(request, option.session.verified)
			} else if len(options) == 0 && request.HintSubject == "" {
				// A verified account can lack a binding for this request. Preserve
				// the interaction error and account label without showing other Members.
				org := loginOrganizationID(request, registered)
				candidate := *request
				if (passive || org != "") && service.loadSession(r, &candidate) {
					if passive {
						service.loginError(w, r, request, "interaction_required")
						return
					}
					if candidate.FactorType != "password" || candidate.Verification.Factor.OrganizationID == org {
						*request = candidate
					}
				}
			} else if len(options) > 0 {
				service.renderLoginPage(w, r, request, registered, "", options)
				return
			}
		}
		if request.Verification != nil {
			if request.browserHeldSAML() {
				request.entryToken, err = service.sealSAMLLogin(request, request.Revision)
			} else {
				err = service.saveLoginNavigation(r.Context(), request)
			}
			if err != nil {
				service.loginRecovery(w, http.StatusBadRequest, "/login")
				return
			}
		}
	}
	if slices.Contains(request.prompts(), "none") {
		if request.Verification == nil {
			service.loginError(w, r, request, "login_required")
			return
		}
		if registered.registration.SubjectKind != "member" && !registered.registration.Preauthorized {
			service.loginError(w, r, request, "consent_required")
			return
		}
		if registered.registration.SubjectKind == "member" {
			members, err := service.members(r, request, registered)
			if err != nil || len(members) != 1 {
				service.loginError(w, r, request, "interaction_required")
				return
			}
			if registered.activation != nil && request.ProviderOrganizationID == "" {
				if err := service.selectLoginOrganization(r.Context(), request, registered, members[0].OrganizationID); err != nil {
					service.loginError(w, r, request, "login_required")
					return
				}
			}
			request.MemberID, request.OrganizationID = members[0].ID, members[0].OrganizationID
			if len(request.APIAccess) > 0 {
				if !service.prepareAPIConsent(w, r, request, members[0], &registered) {
					return
				}
			}
			if need, err := service.consentNeeded(r.Context(), request, registered, request.MemberID, request.OrganizationID); err != nil {
				service.loginError(w, r, request, "interaction_required")
				return
			} else if need {
				service.loginError(w, r, request, "consent_required")
				return
			}
		}
		if err := service.finish(w, r, request); err != nil {
			service.loginError(w, r, request, "login_required")
		}
		return
	}
	service.renderLogin(w, r, request, registered, message)
}
