package oidcprovider

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

type scimResource struct {
	location string
	fields   map[string]any
}

func (s *Service) scimResource(resourceType, schema, path string) scimResource {
	location := s.configuration.Issuer + identity.SCIMResourcePath + path
	return scimResource{location, map[string]any{"schemas": []string{schema}, "meta": map[string]string{"resourceType": resourceType, "location": location}}}
}

func scimList(start, total int, items []map[string]any) map[string]any {
	return map[string]any{"schemas": []string{scimListSchema}, "startIndex": start, "totalResults": total, "itemsPerPage": len(items), "Resources": items}
}

func (s *Service) projectedUser(m identity.DirectoryMember, q scimQuery) scimResource {
	user := s.scimResource("User", scimUserSchema, "/Users/"+m.MemberID)
	user.fields["id"] = m.MemberID
	if q.includes("userName") {
		user.fields["userName"] = m.MemberID
	}
	if q.includes("displayName") {
		user.fields["displayName"] = m.DisplayName
	}
	meta := user.fields["meta"].(map[string]string)
	for name := range meta {
		if !q.includes("meta." + name) {
			delete(meta, name)
		}
	}
	if len(meta) == 0 {
		delete(user.fields, "meta")
	}
	return user
}

func (s *Service) scimUser(r *http.Request, tx pgx.Tx, access identity.SCIMAccess, data []byte) (any, error) {
	q, invalid := parseSCIMQuery(r, data, false)
	if invalid != nil {
		return nil, invalid
	}
	m, err := identity.SCIMUser(r.Context(), tx, access, r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	return s.projectedUser(m, q), nil
}

func (s *Service) scimUsers(r *http.Request, tx pgx.Tx, access identity.SCIMAccess, data []byte) (any, error) {
	q, invalid := parseSCIMQuery(r, data, true)
	if invalid != nil {
		return nil, invalid
	}
	op, value, invalid := q.userComparison()
	if invalid != nil {
		return nil, invalid
	}
	members, total, err := identity.SCIMUsers(r.Context(), tx, access, op, value, q.start-1, q.count)
	if err != nil {
		return nil, err
	}
	items := make([]map[string]any, 0, len(members))
	for _, m := range members {
		items = append(items, s.projectedUser(m, q).fields)
	}
	return scimList(q.start, total, items), nil
}

const scimCore = "urn:ietf:params:scim:schemas:core:2.0:"

func (s *Service) scimDiscovery(r *http.Request, _ pgx.Tx, _ identity.SCIMAccess, _ []byte) (any, error) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, &scimError{400, "invalidSyntax"}
	}
	for name := range query {
		if strings.EqualFold(name, "filter") {
			return nil, &scimError{403, ""}
		}
	}
	switch strings.TrimPrefix(r.URL.Path, identity.SCIMResourcePath) {
	case "/ServiceProviderConfig":
		config := s.scimResource("ServiceProviderConfig", scimCore+"ServiceProviderConfig", "/ServiceProviderConfig")
		for _, key := range []string{"patch", "changePassword", "sort", "etag"} {
			config.fields[key] = map[string]bool{"supported": false}
		}
		config.fields["bulk"] = map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0}
		config.fields["filter"] = map[string]any{"supported": true, "maxResults": maxSCIMPage}
		config.fields["authenticationSchemes"] = []map[string]string{{
			"type": "oauthbearertoken", "name": "OAuth Bearer Token", "description": "An organization-bound access token for this directory.", "specUri": "https://www.rfc-editor.org/rfc/rfc6750",
		}}
		return config, nil
	case "/Schemas":
		return scimList(1, 1, []map[string]any{s.userSchema().fields}), nil
	case "/ResourceTypes":
		return scimList(1, 1, []map[string]any{s.userResourceType().fields}), nil
	}
	if r.PathValue("schemaId") == scimUserSchema {
		return s.userSchema(), nil
	}
	if r.PathValue("resourceTypeId") == "User" {
		return s.userResourceType(), nil
	}
	return nil, identity.ErrNotFound
}

func (s *Service) userResourceType() scimResource {
	item := s.scimResource("ResourceType", scimCore+"ResourceType", "/ResourceTypes/User")
	item.fields["id"] = "User"
	item.fields["name"] = "User"
	item.fields["endpoint"] = "/Users"
	item.fields["schema"] = scimUserSchema
	return item
}

func (s *Service) userSchema() scimResource {
	item := s.scimResource("Schema", scimCore+"Schema", "/Schemas/"+scimUserSchema)
	item.fields["id"] = scimUserSchema
	item.fields["name"] = "User"
	item.fields["attributes"] = []map[string]any{
		{"name": "id", "type": "string", "multiValued": false, "required": true, "caseExact": true, "mutability": "readOnly", "returned": "always", "uniqueness": "global"},
		{"name": "userName", "type": "string", "multiValued": false, "required": true, "caseExact": false, "mutability": "readOnly", "returned": "default", "uniqueness": "server"},
		{"name": "displayName", "type": "string", "multiValued": false, "required": false, "caseExact": false, "mutability": "readOnly", "returned": "default", "uniqueness": "none"},
	}
	return item
}
