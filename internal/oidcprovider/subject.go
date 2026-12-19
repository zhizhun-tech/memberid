package oidcprovider

import (
	"encoding/json"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/identity"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

// The registration fixes the subject kind before the public ID is decoded.
// A Member's authentication factor is evidence, never a second subject.
func subjectKeys(kind, subject string) (*identity.MemberID, *identity.FactorID, error) {
	switch kind {
	case "member":
		if key := identity.ParseKey[identity.Member](subject); key.Valid() {
			return &key, nil, nil
		}
	case "factor":
		if key := identity.ParseKey[identity.Factor](subject); key.Valid() {
			return nil, &key, nil
		}
	}
	return nil, nil, identity.ErrInvalid
}

// Both callers use the OP's issuer and signature verification first. Its
// authorization callback supplies only sub, so also bind the verified hint
// to the requesting client and the ID Token profile used by this issuer.
func validHint(hint *oidc.IDTokenClaims, clientID string) bool {
	return clientID != "" && hint.AuthorizedParty == clientID && slices.Contains(hint.Audience, clientID) &&
		hint.Subject != "" && validTokenID(hint.SessionID) && hint.AccessTokenHash != ""
}

// Token snapshots can narrow scopes or audiences. Their identity references
// must agree with the parent grant, including the absence of a Member.
const grantBindingColumns = `g.id,g.client_id,g.session_id,g.member_id,g.organization_id,g.authentication_factor_id,g.binding_id,g.delegation_id`
const tokenGrantColumns = `t.id,t.data,` + grantBindingColumns

const accessTokenGrant = `SELECT ` + tokenGrantColumns + `
 FROM oidc_access_tokens t JOIN oidc_grants g ON g.id=t.grant_id
 JOIN authentication_sessions s ON s.id=g.session_id AND s.authentication_factor_id=g.authentication_factor_id
 WHERE t.id=$1 AND NOT EXISTS (SELECT 1 FROM management_application_tokens WHERE id=t.id)
 AND NOT EXISTS (SELECT 1 FROM oidc_refresh_tokens WHERE id=t.id)`

const refreshTokenGrant = `SELECT ` + tokenGrantColumns + `
 FROM oidc_refresh_tokens t JOIN oidc_grants g ON g.id=t.grant_id
 JOIN authentication_sessions s ON s.id=g.session_id AND s.authentication_factor_id=g.authentication_factor_id
 WHERE t.secret_hash=$1 AND NOT EXISTS (SELECT 1 FROM management_application_tokens WHERE id=t.id)
 AND NOT EXISTS (SELECT 1 FROM oidc_access_tokens WHERE id=t.id)`

func scanTokenGrant(row pgx.Row, token *grant) (string, error) {
	var id string
	var data []byte
	var parent grant
	var delegationID string
	if err := row.Scan(&id, &data, &parent.ID, identity.ScanKey[identity.OIDCApplication](&parent.ClientID),
		&parent.SessionID, identity.ScanOptionalKey[identity.Member](&parent.MemberID),
		identity.ScanOptionalKey[identity.Organization](&parent.OrganizationID), identity.ScanKey[identity.Factor](&parent.FactorID),
		identity.ScanOptionalKey[identity.Binding](&parent.BindingID),
		identity.ScanOptionalKey[identity.APIDelegation](&delegationID)); err != nil {
		return "", err
	}
	if json.Unmarshal(data, token) != nil || token.ID != parent.ID || token.ClientID != parent.ClientID ||
		token.SessionID != parent.SessionID || token.MemberID != parent.MemberID || token.OrganizationID != parent.OrganizationID ||
		token.FactorID != parent.FactorID || parent.BindingID != "" && token.BindingID != parent.BindingID {
		return "", oidc.ErrInvalidGrant()
	}
	if token.Delegation == nil {
		if token.Delegated || delegationID != "" {
			return "", oidc.ErrInvalidGrant()
		}
	} else if delegationID == "" || token.Delegation.ID != delegationID {
		return "", oidc.ErrInvalidGrant()
	}
	return id, nil
}
