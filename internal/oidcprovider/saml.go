package oidcprovider

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/authevent"
	"github.com/zhizhun-tech/memberid/internal/browserauth"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zhizhun-tech/memberid/internal/samlprovider"
)

func (service *Service) samlSSO(w http.ResponseWriter, r *http.Request, provider *samlprovider.Provider, organizationID string) {
	if provider == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "Method not allowed", 405)
		return
	}
	entityID, err := samlprovider.Inspect(r)
	if err != nil {
		http.Error(w, "Invalid SAML request", 400)
		return
	}
	sp, err := service.store.SAMLServiceProviderByEntityID(r.Context(), entityID)
	if err != nil || !sp.Enabled || sp.Retired {
		http.Error(w, "SAML service provider unavailable", 400)
		return
	}
	if err := sp.Validate(service.configuration.IssuerValidation.AllowLoopbackHTTP); err != nil {
		http.Error(w, "SAML service provider unavailable", 503)
		return
	}
	txn, status, err := provider.Parse(r, sp, service.now())
	if err != nil {
		service.samlEvent(r, nil, "saml.request", "rejected", "invalidRequest")
		http.Error(w, "Invalid SAML request", 400)
		return
	}
	// Order the request after any pending local disclosure or template
	// edit before it can present the organization-specific consent page.
	if err := service.store.Database().QueryRow(r.Context(), `SELECT nextval('authentication_order')
		FROM (SELECT id FROM saml_service_providers WHERE id=$1 FOR SHARE) locked`,
		identity.ParseKey[identity.SAMLServiceProvider](sp.ID)).Scan(&txn.AdmissionOrder); err != nil {
		http.Error(w, "SAML unavailable", http.StatusServiceUnavailable)
		return
	}
	browser, _ := r.Context().Value(browserKey{}).(string)
	newBrowser := len(browser) != 43
	if newBrowser {
		browser = config.RandomSecret()
	}
	request := &authorizationRequest{ID: newID(), grant: grant{InteractionID: newID(), ClientID: sp.ID}, Interaction: browserauth.Interaction{Revision: 1, BrowserHash: config.SecretHash(browser), CSRF: config.RandomSecret(), ProviderOrganizationID: sp.LoginOrganizationID()}, SAML: txn}
	if organizationID != "" {
		if err := service.bindLaunchOrganization(r.Context(), request, organizationID); err != nil {
			status, message := loginOrganizationFailure(err)
			http.Error(w, message, status)
			return
		}
	}
	request.entryToken, err = service.sealSAMLLogin(request, request.Revision)
	if err != nil {
		http.Error(w, "SAML unavailable", http.StatusServiceUnavailable)
		return
	}
	result, err := service.store.Database().Exec(r.Context(), `INSERT INTO authentication_requests
		(id,protocol,saml_service_provider_id,saml_request_id,data,expires_at)
		VALUES($1,'saml',$2,$3,'{}',$4) ON CONFLICT (saml_service_provider_id,saml_request_id) DO NOTHING`,
		identity.ParseRuntimeUUID(request.ID), identity.ParseKey[identity.SAMLServiceProvider](sp.ID), txn.RequestID, service.now().Add(10*time.Minute))
	if err != nil {
		service.samlEvent(r, request, "saml.request", "failed", "backendUnavailable")
		http.Error(w, "SAML unavailable", http.StatusServiceUnavailable)
		return
	}
	if result.RowsAffected() != 1 {
		service.samlEvent(r, request, "saml.request.reuse", "detected", "")
		http.Error(w, "SAML request already used", http.StatusBadRequest)
		return
	}
	// A losing first visit must not overwrite the winning browser binding.
	if newBrowser {
		service.cookie(w, "browser", browser, service.browserSSOLifetime)
	}
	service.samlEvent(r, request, "saml.request", "succeeded", "")
	if status != "" {
		if err := service.finishSAML(w, r, request, status); err != nil {
			http.Error(w, "SAML request could not complete", 400)
		}
		return
	}
	http.Redirect(w, r, requestLoginURL(request), http.StatusSeeOther)
}

func (service *Service) finishSAML(w http.ResponseWriter, r *http.Request, request *authorizationRequest, status string) error {
	if service.saml == nil || request.SAML == nil {
		return identity.ErrIneligible
	}
	r = samlprovider.WithNonce(r)
	authenticated := status == ""
	var observation *identity.DingTalkDirectoryObservation
	var observationErr error
	if status == "" {
		observation, observationErr = service.storage.observeDirectory(r.Context(), &request.grant)
	}
	use := browserUse{w: w, r: r}
	var body []byte
	var acs string
	replayed := false
	usernameDenied := false
	commitReady := false
	err := pgx.BeginFunc(r.Context(), service.store.Database(), func(tx pgx.Tx) error {
		// Session-before-request is also used by OIDC issuance and logout.
		now := service.now()
		auth := samlprovider.Authentication{}
		if status == "" {
			var verifiedData []byte
			if err := tx.QueryRow(r.Context(), "SELECT verification,least(expires_at,absolute_expires_at) FROM authentication_sessions WHERE id=$1 AND revoked_at IS NULL AND expires_at>$2 AND absolute_expires_at>$2 FOR UPDATE", identity.ParseRuntimeUUID(request.SessionID), now).Scan(&verifiedData, &auth.ExpiresAt); err != nil {
				return accountVerificationError(err)
			}
			var verification identity.Verification
			if json.Unmarshal(verifiedData, &verification) != nil || verification.Factor.ID != request.FactorID || !verification.AuthenticatedAt.Equal(request.AuthTime) {
				return identity.ErrIneligible
			}
			auth.AuthenticatedAt, auth.SessionID = request.AuthTime, request.SessionID
		}
		var revision int64
		var consumed *time.Time
		var requestExpiry time.Time
		if err := tx.QueryRow(r.Context(), "SELECT revision,consumed_at,expires_at FROM authentication_requests WHERE id=$1 AND protocol='saml' AND expires_at>$2 FOR UPDATE", identity.ParseRuntimeUUID(request.ID), now).Scan(&revision, &consumed, &requestExpiry); err != nil {
			return accountVerificationError(err)
		}
		if consumed != nil {
			replayed = true
			return identity.ErrConflict
		}
		if revision != request.Revision {
			return identity.ErrConflict
		}
		sp, err := identity.LockSAMLServiceProvider(r.Context(), tx, request.SAML.ServiceProviderID)
		if err != nil {
			return err
		}
		if !sp.Enabled || sp.Retired || sp.LoginRevision != request.SAML.Revision {
			return identity.ErrIneligible
		}
		acs = sp.ACSURL
		if status == "" {
			if request.OrganizationID == "" || request.OrganizationID != request.ProviderOrganizationID || request.MemberID == "" {
				return identity.ErrIneligible
			}
			if err := sp.CheckActivation(r.Context(), tx, request.OrganizationID, request.EnablementID); err != nil {
				return err
			}
			disclosure, err := sp.SAMLDisclosureForUse(r.Context(), tx, request.OrganizationID, request.SAML.AdmissionOrder)
			if err != nil {
				return err
			}
			sp.Attributes = disclosure.Attributes
			if request.Verification == nil || request.Verification.Factor.ID != request.FactorID {
				return identity.ErrIneligible
			}
			if err := checkAuthentication(r.Context(), tx, request, request.Verification.Factor); err != nil {
				return err
			}
			if observationErr != nil {
				return observationErr
			}
			if observation != nil {
				if err := observation.Validate(r.Context(), tx); err != nil {
					return err
				}
			}
			binding, err := identity.LockSAMLMemberEvidence(r.Context(), tx, request.OrganizationID, request.MemberID, request.FactorID)
			if err != nil {
				return err
			}
			if err := identity.CheckMemberSignIn(r.Context(), tx, request.MemberID, request.SessionID); err != nil {
				return err
			}
			if err := identity.CheckSAMLAdmission(r.Context(), tx, request.OrganizationID, sp.ID, request.MemberID, request.SAML.AdmissionOrder); err != nil {
				return err
			}
			if request.BindingID != "" && binding != request.BindingID {
				return identity.ErrIneligible
			}
			request.BindingID = binding
			if err := tx.QueryRow(r.Context(), "SELECT display_name, organization_id FROM members WHERE id=$1", identity.ParseKey[identity.Member](request.MemberID)).Scan(&auth.DisplayName, identity.ScanKey[identity.Organization](&auth.OrganizationID)); err != nil {
				return err
			}
			auth.Username, err = sp.SAMLUsername(r.Context(), tx, auth.OrganizationID, request.MemberID)
			if err != nil {
				return err
			}
			if !sp.AllowMissingUsername && auth.Username == "" {
				usernameDenied = true
				status = "RequestDenied"
			} else {
				auth.NameID, err = identity.SAMLNameID(r.Context(), tx, sp, request.OrganizationID, request.MemberID, request.SAML.AllowCreate)
				if errors.Is(err, identity.ErrNotFound) {
					status = "InvalidNameIDPolicy"
				} else if err != nil {
					return err
				}
			}
			if status == "" && slices.Contains(sp.Attributes, "Email") {
				auth.Email, err = identity.SAMLMemberEmail(r.Context(), tx, request.OrganizationID, request.MemberID)
				if err != nil {
					return err
				}
			}
			if status == "" {
				auth.Additional, err = disclosure.MappedAttributes(r.Context(), tx, auth.OrganizationID, request.MemberID, auth.DisplayName, auth.Email, auth.Username)
				if err != nil {
					return err
				}
			}
		}
		// External observations and row-lock waits must not freeze the validity
		// window. Recheck locked state against the signing time, including errors.
		now = service.now()
		if !requestExpiry.After(now) || authenticated && !auth.ExpiresAt.After(now) {
			return identity.ErrIneligible
		}
		if status == "" {
			if err := service.renewBrowserSignIn(r.Context(), tx, request, &use); err != nil {
				return err
			}
			if !use.expires.IsZero() {
				auth.ExpiresAt = use.expires
			}
		}
		if !usernameDenied || request.SAML.Passive {
			body, err = service.saml.Response(r, request.SAML, sp, auth, status, now)
			if err != nil {
				return err
			}
		}
		_, err = tx.Exec(r.Context(), "UPDATE authentication_requests SET consumed_at=$2,revision=revision+1,data=CASE WHEN data='{}'::jsonb THEN data ELSE jsonb_set(data,'{complete}','true'::jsonb) END WHERE id=$1", identity.ParseRuntimeUUID(request.ID), now)
		commitReady = err == nil
		return err
	})
	if err != nil {
		if replayed {
			service.samlEvent(r, request, "saml.request.reuse", "detected", "")
		} else {
			event := samlEventContext(r, request)
			event.Type = "saml.assertion.issue"
			// Keep identity denials distinct from provider/backend failures. Use
			// the shared commit classifier without translating through OIDC errors.
			event = operationResult(event, err, commitReady)
			if errors.Is(err, identity.ErrConflict) {
				event.Outcome, event.ReasonCode = "rejected", "ineligible"
			} else if errors.Is(err, identity.ErrProviderUnavailable) {
				event.ReasonCode = "providerUnavailable"
			}
			service.events.Offer(event)
		}
		return err
	}
	request.Complete = true
	if status == "" {
		use.commit(service)
		service.rememberOrganization(w, r, request)
		service.samlEvent(r, request, "saml.assertion.issue", "succeeded", "")
	} else if usernameDenied {
		service.samlEvent(r, request, "saml.assertion.issue", "rejected", "ineligible")
		if !request.SAML.Passive {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "This application requires a valid username. Contact your administrator to check your login username and the application's username mapping.", http.StatusForbidden)
			return nil
		}
	} else {
		service.samlEvent(r, request, "saml.assertion.issue", "rejected", "invalidRequest")
	}
	samlprovider.Write(w, r, acs, body)
	return nil
}

func (service *Service) samlEvent(r *http.Request, request *authorizationRequest, kind, outcome, reason string) {
	event := samlEventContext(r, request)
	event.Type, event.Outcome, event.ReasonCode = kind, outcome, reason
	if kind == "saml.assertion.issue" && outcome == "succeeded" && event.MemberID != "" {
		event.Actor = authevent.Actor{Kind: "member", ID: event.MemberID}
	}
	service.events.Offer(event)
}

func samlEventContext(r *http.Request, request *authorizationRequest) authevent.Event {
	event := authevent.Event{Purpose: "login", RequestID: authevent.FromContext(r.Context()).RequestID}
	if request != nil {
		event.InteractionID = request.InteractionID
		event.ClientID = request.ClientID
		event.OrganizationID = request.OrganizationID
		if request.SAML != nil {
			event.OrganizationID = request.ProviderOrganizationID
		}
		event.MemberID = request.MemberID
		event.FactorID = request.FactorID
		event.BindingID = request.BindingID
		event.SessionID = request.SessionID
		event.Method = request.Method
		if request.Verification != nil && (request.FactorType == "dingtalk" || request.FactorType == "feishu") {
			event.ProviderID = request.Verification.Factor.ProviderID
		}
	}
	return event
}
