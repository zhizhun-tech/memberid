package identity

import "log/slog"

type principalKind uint8

const (
	memberPrincipal principalKind = iota + 1
	operatorPrincipal
	accountPrincipal
	applicationPrincipal
	directoryApplicationPrincipal
)

// Principal identifies a server-authenticated caller, not a role or permission
// snapshot. Its zero value grants no access. It is never decoded from HTTP input.
type Principal struct {
	kind                                 principalKind
	impactConfirmation                   string
	reviewedImpact                       *AdministratorImpact
	memberID                             MemberID
	factorID                             FactorID
	bindingID                            BindingID
	applicationID                        ApplicationIdentityID
	clientID                             ApplicationID
	requestID                            string
	grantID, sessionID, tokenID          string
	consoleSessionHash, confirmationHash string
}

// Principal retains the authenticated identity reference. Authorization resolves
// current membership, grant, session, and assignments from server-side state.
func (actor ManagementActor) Principal() Principal {
	return ManagementPrincipal(actor.MemberID, actor.GrantID)
}

// ManagementPrincipal retains references from a console session or verified management access token.
// Construction grants no authority: operation services resolve current identity,
// grant/session validity, and administrator assignments at their check point.
func ManagementPrincipal(memberID, grantID string) Principal {
	p := Principal{kind: memberPrincipal, memberID: keyOf[Member](memberID), grantID: grantID}
	if !p.memberID.Valid() || grantID == "" {
		return Principal{}
	}
	return p
}

// ManagementBearerPrincipal binds an already verified Member grant to its
// calling OIDC client. The client never contributes an administrator role.
func ManagementBearerPrincipal(memberID, grantID, clientID string) Principal {
	p := ManagementPrincipal(memberID, grantID)
	p.clientID = keyOf[OIDCApplication](clientID)
	if !p.clientID.Valid() {
		return Principal{}
	}
	return p
}

// WithRequestID retains a correlation value for audit, never authorization.
func (p Principal) WithRequestID(id string) Principal {
	p.requestID = id
	return p
}

// ConsolePrincipal adds the local session and optional single-use confirmation
// to the original grant. Neither can replace its current authority.
func ConsolePrincipal(memberID, grantID, sessionHash, confirmationHash string) Principal {
	if sessionHash == "" {
		return Principal{}
	}
	p := ManagementPrincipal(memberID, grantID)
	p.consoleSessionHash, p.confirmationHash = sessionHash, confirmationHash
	return p
}

// AccountPrincipal retains references from an authenticated SSO session and its
// selected Member binding. Construction is not authentication: account handlers
// verify the cookie/request and authorization resolves current stored evidence.
// Account context never inherits the Member's administrator permissions.
func AccountPrincipal(sessionID, memberID, factorID, bindingID string) Principal {
	p := Principal{kind: accountPrincipal, memberID: keyOf[Member](memberID), sessionID: sessionID, factorID: keyOf[Factor](factorID), bindingID: keyOf[Binding](bindingID)}
	if sessionID == "" || !p.memberID.Valid() || !p.factorID.Valid() || !p.bindingID.Valid() {
		return Principal{}
	}
	return p
}

// OperatorPrincipal marks trusted in-process operator commands and provisioning.
// HTTP callers cannot select this identity through a request field or token claim.
func OperatorPrincipal() Principal {
	return Principal{kind: operatorPrincipal}
}

func applicationTokenPrincipal(id, tokenID, clientID string) Principal {
	p := Principal{kind: applicationPrincipal, applicationID: keyOf[ApplicationIdentity](id), tokenID: tokenID, clientID: keyOf[OIDCApplication](clientID)}
	if !p.applicationID.Valid() || !ValidUUID(tokenID) || !p.clientID.Valid() {
		return Principal{}
	}
	return p
}

func (principal Principal) management() bool {
	return principal.kind == memberPrincipal || principal.kind == applicationPrincipal
}

func (principal Principal) installation() bool {
	return principal.kind == operatorPrincipal
}

// LogValue exposes only the actor identifier in structured logs. Grant, session,
// binding, and token references remain internal to authorization.
func (principal Principal) LogValue() slog.Value {
	actor, _ := principal.auditID()
	return slog.StringValue(actor)
}

func (principal Principal) auditID() (string, error) {
	switch principal.kind {
	case memberPrincipal:
		if principal.memberID.Valid() && principal.grantID != "" {
			return principal.memberID.String(), nil
		}
	case accountPrincipal:
		if principal.memberID.Valid() && principal.sessionID != "" {
			return principal.memberID.String(), nil
		}
	case applicationPrincipal, directoryApplicationPrincipal:
		if principal.applicationID.Valid() && ValidUUID(principal.tokenID) {
			return principal.applicationID.String(), nil
		}
	case operatorPrincipal:
		return "installation-operator", nil
	}
	return "", ErrForbidden
}
