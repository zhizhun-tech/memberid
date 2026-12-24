package oidcprovider

import (
	"bytes"
	"encoding/json"
	"slices"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

// Service is signed in addition to the source API in act. It is never
// inferred from the client, the spelling of a UUID or a Member's groups.
type apiServiceActor struct {
	Kind      string `json:"kind"`
	Subject   string `json:"sub"`
	BindingID string `json:"binding_id,omitempty"`
}

func (c *apiAccessClaims) validAPIActor(resource identity.APIResource, allowServices bool) bool {
	if c.TokenUse == continuingUse {
		if c.Actor == nil || c.Actor.Issuer != c.Issuer || c.Actor.Actor != nil || c.OriginalClientID != "" ||
			c.Presentation != "browser" && c.Presentation != "backend" {
			return false
		}
	} else if c.Presentation != "" {
		return false
	} else if c.Actor != nil {
		if c.Actor.Issuer != c.Issuer || c.Actor.Actor != nil || !identity.ValidID(c.Actor.Subject, identity.APIResourceKind) ||
			c.Actor.Subject == resource.ID || !identity.ValidID(c.OriginalClientID, identity.ApplicationKind) {
			return false
		}
	} else if c.OriginalClientID != "" {
		return false
	}
	if c.TokenUse == "access" {
		if c.Service != nil || !identity.ValidID(c.Subject, identity.MemberKind) {
			return false
		}
		if c.Actor != nil {
			return identity.ValidActorClients(c.ClientID, c.OriginalClientID)
		}
		return identity.ValidID(c.ClientID, identity.ApplicationKind)
	}
	actor := c.Service
	if !allowServices || actor == nil || !identity.ValidID(c.ClientID, identity.ApplicationKind) {
		return false
	}
	switch actor.Kind {
	case "applicationIdentity":
		if actor.BindingID != "" || !identity.ValidID(actor.Subject, identity.ApplicationIdentityKind) {
			return false
		}
	case "serviceAccount":
		if !identity.ParseKey[identity.ServiceAccount](actor.Subject).Valid() ||
			actor.BindingID != "" && !identity.ParseKey[identity.TrustBinding](actor.BindingID).Valid() {
			return false
		}
	default:
		return false
	}
	ids := []string{actor.Subject, c.OrganizationID, resource.ID, c.ClientID}
	if actor.BindingID != "" {
		ids = append(ids, actor.BindingID)
	}
	switch c.TokenUse {
	case continuingUse:
		if c.Actor.Subject != actor.Subject || !identity.ValidID(c.Subject, identity.MemberKind) {
			return false
		}
		ids = append(ids, c.Subject)
	case "service":
		if c.Actor != nil || c.Subject != actor.Subject {
			return false
		}
	case "delegated":
		if c.Actor == nil || !identity.ValidID(c.Subject, identity.MemberKind) {
			return false
		}
		ids = append(ids, c.Subject, c.Actor.Subject)
		// The initiating client may itself host the authorized actor.
		if c.OriginalClientID != c.ClientID {
			ids = append(ids, c.OriginalClientID)
		}
	default:
		return false
	}
	for i, id := range ids {
		if slices.Contains(ids[:i], id) {
			return false
		}
	}
	return true
}

func (c *apiAccessClaims) permits(resource identity.APIResource, scope string) bool {
	return slices.ContainsFunc(resource.Scopes, func(s identity.APIScope) bool {
		if c.TokenUse == "service" {
			return s.Name == scope && s.AllowsApplication()
		}
		return s.Name == scope && s.AllowsMember()
	})
}

// This is a closed issuer profile. Enforce exact field names before
// interpreting optional actor data. JSON null, aliases and duplicate keys
// cannot turn a service assertion into an ordinary Member token.
func apiClaimShape(raw json.RawMessage) bool {
	return exactObject(raw, []string{"iss", "aud", "sub", "client_id", "org_id", "iat", "jti", "nbf", "exp", "scope", "tokenUse", "act", "original_client_id", "service", "presentation"})
}

func exactObject(raw json.RawMessage, names []string) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	if delim, err := d.Token(); err != nil || delim != json.Delim('{') {
		return false
	}
	seen := make(map[string]bool, len(names))
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		var value json.RawMessage
		if err != nil || !ok || !slices.Contains(names, name) || seen[name] || d.Decode(&value) != nil || string(value) == "null" {
			return false
		}
		seen[name] = true
		switch name {
		case "act":
			if !exactObject(value, []string{"iss", "sub"}) {
				return false
			}
		case "service":
			if !exactObject(value, []string{"kind", "sub", "binding_id"}) {
				return false
			}
		case "original_client_id", "binding_id", "presentation":
			if string(value) == `""` {
				return false
			}
		}
	}
	_, err := d.Token()
	return err == nil
}
