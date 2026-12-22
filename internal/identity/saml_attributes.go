package identity

import (
	"net/url"
	"regexp"
	"strings"
)

// Registration keys describe sources. Only the signed Attribute uses the
// publisher's exact spelling. Local selections continue to use source keys.
var samlDefaultNames = map[string]string{
	"DisplayName":    "name",
	"Email":          "email",
	"Username":       "username",
	"OrganizationID": "org_id",
}

var samlShortName = regexp.MustCompile(`^[\pL_][\pL\pN\pM_.-]*$`)

func validSAMLOutputName(name string) bool {
	if !validText(name, 1024) {
		return false
	}
	if samlShortName.MatchString(name) {
		return true
	}
	u, err := url.Parse(name)
	if err != nil || !u.IsAbs() || strings.ContainsAny(name, " <>\\\"{}|^`") || strings.ContainsFunc(name, func(r rune) bool { return r > 127 }) {
		return false
	}
	if u.Scheme == "http" || u.Scheme == "https" {
		return u.Hostname() != ""
	}
	return u.Host != "" || u.Opaque != "" || u.Path != ""
}

func (sp SAMLServiceProvider) AttributeName(source string) string {
	if name, ok := sp.OutputNames[source]; ok {
		return name
	}
	return samlDefaultNames[source]
}

func (sp SAMLServiceProvider) validOutputNames() bool {
	for key, name := range sp.OutputNames {
		if _, ok := samlDefaultNames[key]; !ok || !validSAMLOutputName(name) {
			return false
		}
	}
	seen := map[string]bool{}
	for key := range samlDefaultNames {
		name := sp.AttributeName(key)
		if seen[name] {
			return false
		}
		seen[name] = true
	}
	for key, name := range sp.AdditionalOutputs {
		if !memberFieldKey.MatchString(key) || !validSAMLOutputName(name) || seen[name] {
			return false
		}
		seen[name] = true
	}
	return true
}
