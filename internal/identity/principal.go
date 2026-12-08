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
	kind                             principalKind
	memberID, grantID                string
	sessionID, factorID, bindingID   string
	applicationID, tokenID, clientID string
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
	if !ValidID(memberID, MemberKind) || grantID == "" {
		return Principal{}
	}
	return Principal{kind: memberPrincipal, memberID: memberID, grantID: grantID}
}

// AccountPrincipal retains references from an authenticated SSO session and its
// selected Member binding. Construction is not authentication: account handlers
// verify the cookie/request and authorization resolves current stored evidence.
// Account context never inherits the Member's administrator permissions.
func AccountPrincipal(sessionID, memberID, factorID, bindingID string) Principal {
	if sessionID == "" || !ValidID(memberID, MemberKind) || !ValidID(factorID, FactorKind) || !ValidUUID(bindingID) {
		return Principal{}
	}
	return Principal{kind: accountPrincipal, memberID: memberID, sessionID: sessionID, factorID: factorID, bindingID: bindingID}
}

// OperatorPrincipal marks trusted in-process operator commands and provisioning.
// HTTP callers cannot select this identity through a request field or token claim.
func OperatorPrincipal() Principal {
	return Principal{kind: operatorPrincipal}
}

func applicationTokenPrincipal(id, tokenID, clientID string) Principal {
	if !ValidID(id, ApplicationIdentityKind) || !ValidUUID(tokenID) || !validOIDCClientID(clientID) {
		return Principal{}
	}
	return Principal{kind: applicationPrincipal, applicationID: id, tokenID: tokenID, clientID: clientID}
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
		if ValidID(principal.memberID, MemberKind) && principal.grantID != "" {
			return principal.memberID, nil
		}
	case accountPrincipal:
		if ValidID(principal.memberID, MemberKind) && principal.sessionID != "" {
			return principal.memberID, nil
		}
	case applicationPrincipal, directoryApplicationPrincipal:
		if ValidID(principal.applicationID, ApplicationIdentityKind) && ValidUUID(principal.tokenID) {
			return principal.applicationID, nil
		}
	case operatorPrincipal:
		return "installation-operator", nil
	}
	return "", ErrForbidden
}
