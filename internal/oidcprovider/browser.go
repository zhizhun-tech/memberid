package oidcprovider

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/browserauth"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

type loginPolicy struct {
	usernameTemplates identity.SAMLUsernameTemplates
	registration      browserauth.Policy
	displayName       string
	activation        func(context.Context, string) (string, error)
}

func directLoginPolicy(organizationID string) loginPolicy {
	return loginPolicy{registration: browserauth.Policy{ID: "MemberID account", OrganizationID: organizationID, SubjectKind: "member", Preauthorized: true}, displayName: "MemberID account"}
}

func (service *Service) loginPolicy(ctx context.Context, request *authorizationRequest) (loginPolicy, error) {
	if request.ClientID == "" {
		return directLoginPolicy(request.ProviderOrganizationID), nil
	}
	if request.SAML != nil {
		if service.saml == nil {
			return loginPolicy{}, identity.ErrIneligible
		}
		sp, err := service.store.SAMLServiceProvider(ctx, request.SAML.ServiceProviderID)
		if err != nil {
			return loginPolicy{}, err
		}
		if !sp.Enabled || sp.Retired || sp.LoginRevision != request.SAML.Revision {
			return loginPolicy{}, identity.ErrIneligible
		}
		var activation func(context.Context, string) (string, error)
		if sp.Published {
			activation = func(ctx context.Context, org string) (string, error) {
				return sp.OrganizationActivation(ctx, service.store.Database(), org)
			}
		}
		if request.ProviderOrganizationID != "" {
			if err := sp.CheckActivation(ctx, service.store.Database(), request.ProviderOrganizationID, request.EnablementID); err != nil {
				return loginPolicy{}, err
			}
		}
		return loginPolicy{usernameTemplates: sp.UsernameTemplates, activation: activation, displayName: sp.DisplayName, registration: browserauth.Policy{ID: sp.ID, OrganizationID: sp.LoginOrganizationID(), SubjectKind: "member", Preauthorized: sp.Preauthorized, ReturnURI: sp.ACSURL, IdentityInformation: []string{"persistent identifier"}}}, nil
	}
	registered, err := service.storage.client(ctx, request.ClientID)
	if err != nil {
		return loginPolicy{}, err
	}
	if !request.permitsClient(registered) {
		return loginPolicy{}, identity.ErrIneligible
	}
	var activation func(context.Context, string) (string, error)
	if registered.localPolicy {
		activation = func(ctx context.Context, org string) (string, error) {
			return registered.organizationActivation(ctx, service.store.Database(), org)
		}
		if request.ProviderOrganizationID != "" {
			if err := registered.checkActivation(ctx, service.store.Database(), request.ProviderOrganizationID, request.EnablementID); err != nil {
				return loginPolicy{}, err
			}
		}
	}
	c := registered.registration
	consentScopes := slices.Clone(request.Scopes)
	userinfo := service.configuration.Issuer + identity.UserInfoPath
	includeUserInfo := request.ExplicitResources && slices.Contains(request.Audience, userinfo)
	if len(request.APIAccess) > 0 {
		var preauthorized bool
		consentScopes, preauthorized, err = request.apiConsent(ctx, service.store.Database(), request.ProviderOrganizationID)
		if err != nil {
			return loginPolicy{}, err
		}
		c.Preauthorized = preauthorized && (!includeUserInfo || c.Preauthorized)
		registered.displayName += " (" + c.ID + ")"
	}
	if includeUserInfo {
		consentScopes = append(consentScopes, "UserInfo ("+userinfo+")")
		if len(request.APIAccess) > 0 {
			for _, scope := range request.Scopes {
				if scope != "openid" && userInfoScope(scope) {
					consentScopes = append(consentScopes, scope)
				}
			}
		}
	}
	for i, scope := range consentScopes {
		switch scope {
		case "openid":
			consentScopes[i] = "openid (stable Member ID and organization ID)"
			if c.SubjectKind == "factor" {
				consentScopes[i] = "openid (sign-in method identifier)"
			}
		case "profile":
			consentScopes[i] = "profile (display name and stable Member ID as username)"
			if c.SubjectKind == "factor" {
				consentScopes[i] = "profile (no Member profile shared)"
			}
		case "phone":
			consentScopes[i] = "phone (verified number and verification status only when signing in by phone)"
		case "email":
			consentScopes[i] = "email (no email address or verification status shared)"
			if registered.localPolicy {
				consentScopes[i] = "email (managed address and verification status if available and allowed by your organization)"
			}
		case "groups":
			consentScopes[i] = "groups (your group memberships visible to this application, IDs only)"
		}
	}
	if i := slices.Index(consentScopes, identity.ManagementScope); c.ManagementAccess && i >= 0 {
		consentScopes[i] = "manage MemberID using your current management role (" + service.configuration.Issuer + identity.ManagementResourcePath + ")"
	}
	if i := slices.Index(consentScopes, organizationReadScope); i >= 0 {
		consentScopes[i] = "your organization's ID and display name"
		if request.ExplicitResources {
			consentScopes[i] += " (" + service.configuration.Issuer + currentOrganizationPath + ")"
		}
	}
	if i := slices.Index(consentScopes, c.EvidenceScope); request.ExplicitResources && i >= 0 {
		consentScopes[i] = "login verification details for " + c.EvidenceAudience
	}
	if i := slices.Index(consentScopes, "offline_access"); i >= 0 {
		consentScopes[i] = "offline_access (renew access while you are away)"
	} else if c.Refresh && c.CanRenew() {
		consentScopes = append(consentScopes, "includes offline access to these permissions while you are away")
	} else {
		consentScopes = append(consentScopes, "no access renewal")
	}
	if c.Refresh && c.CanRenew() && len(request.APIAccess) > 0 {
		consentScopes = append(consentScopes, "this application can also request these direct API permissions using valid credentials from earlier sign-ins, including on another device")
	}
	return loginPolicy{
		activation:   activation,
		registration: browserauth.Policy{ID: c.ID, OrganizationID: c.OrganizationID, SubjectKind: c.SubjectKind, Preauthorized: c.Preauthorized, ReturnURI: request.Input.RedirectURI, IdentityInformation: consentScopes},
		displayName:  registered.displayName,
	}, nil
}

func (request *authorizationRequest) prompts() []string {
	if request.SAML != nil {
		if request.SAML.Passive {
			return []string{"none"}
		}
		return nil
	}
	return request.Input.Prompt
}

// Recheck the protocol admission inside the transaction that establishes fresh
// authentication, including after external provider I/O.
func (service *Service) validateLoginPolicy(ctx context.Context, tx pgx.Tx, request *authorizationRequest, factor identity.Factor) error {
	if request.ClientID == "" {
		var status string
		if err := tx.QueryRow(ctx, "SELECT status FROM organizations WHERE id=$1", identity.ParseKey[identity.Organization](request.ProviderOrganizationID)).Scan(&status); err != nil {
			return err
		}
		if status != "enabled" {
			return identity.ErrIneligible
		}
		return nil
	}
	if request.SAML == nil {
		client, err := service.storage.registeredClient(identity.LockOIDCClient(ctx, tx, request.ClientID))
		if err != nil {
			return err
		}
		if client.localPolicy {
			if err := client.checkActivation(ctx, tx, request.ProviderOrganizationID, request.EnablementID); err != nil {
				return err
			}
			if err := checkAuthentication(ctx, tx, request, factor); err != nil {
				return err
			}
		}
		if !request.permitsClient(client) {
			return identity.ErrIneligible
		}
		return nil
	}
	sp, err := identity.LockSAMLServiceProvider(ctx, tx, request.SAML.ServiceProviderID)
	if err != nil {
		return err
	}
	if service.saml == nil || !sp.Enabled || sp.Retired || sp.LoginRevision != request.SAML.Revision {
		return identity.ErrIneligible
	}
	if err := sp.CheckActivation(ctx, tx, request.ProviderOrganizationID, request.EnablementID); err != nil {
		return err
	}
	return checkAuthentication(ctx, tx, request, factor)
}

// Store fresh verification and its session in the credential verification
// transaction. The request revision prevents a competing transition from
// creating a session for a canceled or already verified interaction.
func (service *Service) persistVerifiedSession(ctx context.Context, tx pgx.Tx, completed *authorizationRequest, verified identity.Verification, memberID, secret string) (time.Time, error) {
	if err := service.validateLoginPolicy(ctx, tx, completed, verified.Factor); err != nil {
		return time.Time{}, err
	}
	setVerification(completed, verified)
	now := service.now()
	if err := service.storage.advanceRequest(ctx, tx, completed); err != nil {
		return time.Time{}, err
	}
	session, err := json.Marshal(completed.Verification)
	if err != nil {
		return time.Time{}, err
	}
	expires := now.Add(service.browserSSOLifetime)
	_, err = tx.Exec(ctx, `INSERT INTO authentication_sessions(id,secret_hash,verification,expires_at,absolute_expires_at,account_member_id)
		VALUES($1,$2,$3,$4,'infinity',coalesce($5,(SELECT member_id FROM member_auth_factor_bindings
			WHERE organization_id=$6 AND authentication_factor_id=$7 AND status='active')))`,
		identity.ParseRuntimeUUID(completed.SessionID), config.SecretHash(secret), session, expires, identity.OptionalKey[identity.Member](memberID), identity.OptionalKey[identity.Organization](completed.ProviderOrganizationID), identity.ParseKey[identity.Factor](verified.Factor.ID))
	return expires, err
}
