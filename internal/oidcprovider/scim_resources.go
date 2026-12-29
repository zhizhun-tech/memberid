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

type scimType struct {
	name, schema, endpoint string
}

var (
	scimUserType       = scimType{"User", scimUserSchema, "/Users"}
	scimGroupType      = scimType{"Group", scimGroupSchema, "/Groups"}
	scimEnrollmentType = scimType{"EnrolledOrganization", scimEnrollmentSchema, "/EnrolledOrganizations"}
)

func (s *Service) projected(typ scimType, id, displayName string, q scimQuery) scimResource {
	item := s.scimResource(typ.name, typ.schema, typ.endpoint+"/"+id)
	item.fields["id"] = id
	if typ.schema == scimUserSchema && q.includes("userName") {
		item.fields["userName"] = id
	}
	if q.includes("displayName") {
		item.fields["displayName"] = displayName
	}
	meta := item.fields["meta"].(map[string]string)
	for name := range meta {
		if !q.includes("meta." + name) {
			delete(meta, name)
		}
	}
	if len(meta) == 0 {
		delete(item.fields, "meta")
	}
	return item
}

func (s *Service) scimUser(r *http.Request, tx pgx.Tx, access identity.SCIMAccess, body scimPayload) (any, error) {
	q, invalid := parseSCIMQuery(r, body.data, scimUserSchema, false)
	if invalid != nil {
		return nil, invalid
	}
	m, err := identity.SCIMUser(r.Context(), tx, access, r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	return s.projected(scimUserType, m.MemberID, m.DisplayName, q), nil
}

func (s *Service) scimUsers(r *http.Request, tx pgx.Tx, access identity.SCIMAccess, body scimPayload) (any, error) {
	q, invalid := parseSCIMQuery(r, body.data, scimUserSchema, true)
	if invalid != nil {
		return nil, invalid
	}
	filter, invalid := q.comparison()
	if invalid != nil {
		return nil, invalid
	}
	members, total, err := identity.SCIMUsers(r.Context(), tx, access, filter, q.start-1, q.count)
	if err != nil {
		return nil, err
	}
	items := make([]map[string]any, 0, len(members))
	for _, m := range members {
		items = append(items, s.projected(scimUserType, m.MemberID, m.DisplayName, q).fields)
	}
	return scimList(q.start, total, items), nil
}

func (s *Service) scimGroup(r *http.Request, tx pgx.Tx, access identity.SCIMAccess, body scimPayload) (any, error) {
	q, invalid := parseSCIMQuery(r, body.data, scimGroupSchema, false)
	if invalid != nil {
		return nil, invalid
	}
	g, err := identity.SCIMGroup(r.Context(), tx, access, r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	return s.projected(scimGroupType, g.ID, g.DisplayName, q), nil
}

func (s *Service) scimGroups(r *http.Request, tx pgx.Tx, access identity.SCIMAccess, body scimPayload) (any, error) {
	q, invalid := parseSCIMQuery(r, body.data, scimGroupSchema, true)
	if invalid != nil {
		return nil, invalid
	}
	filter, invalid := q.comparison()
	if invalid != nil {
		return nil, invalid
	}
	groups, total, err := identity.SCIMGroups(r.Context(), tx, access, filter, q.start-1, q.count)
	if err != nil {
		return nil, err
	}
	items := make([]map[string]any, 0, len(groups))
	for _, g := range groups {
		items = append(items, s.projected(scimGroupType, g.ID, g.DisplayName, q).fields)
	}
	return scimList(q.start, total, items), nil
}

func (s *Service) projectedEnrollment(org identity.EnrolledOrganization, q scimQuery) scimResource {
	item := s.projected(scimEnrollmentType, org.OrganizationID, org.DisplayName, q)
	if q.includes("relationship") {
		item.fields["relationship"] = org.Relationship
	}
	return item
}

func (s *Service) scimEnrolledOrganization(r *http.Request, tx pgx.Tx, access identity.SCIMAccess, body scimPayload) (any, error) {
	q, invalid := parseSCIMQuery(r, body.data, scimEnrollmentSchema, false)
	if invalid != nil {
		return nil, invalid
	}
	org, err := identity.SCIMEnrolledOrganization(r.Context(), tx, access, r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	return s.projectedEnrollment(org, q), nil
}

func (s *Service) scimEnrolledOrganizations(r *http.Request, tx pgx.Tx, access identity.SCIMAccess, body scimPayload) (any, error) {
	q, invalid := parseSCIMQuery(r, body.data, scimEnrollmentSchema, true)
	if invalid != nil {
		return nil, invalid
	}
	filter, invalid := q.comparison()
	if invalid != nil {
		return nil, invalid
	}
	orgs, total, err := identity.SCIMEnrolledOrganizations(r.Context(), tx, access, filter, q.start-1, q.count)
	if err != nil {
		return nil, err
	}
	items := make([]map[string]any, 0, len(orgs))
	for _, org := range orgs {
		items = append(items, s.projectedEnrollment(org, q).fields)
	}
	return scimList(q.start, total, items), nil
}

const scimCore = "urn:ietf:params:scim:schemas:core:2.0:"

func (s *Service) scimDiscovery(r *http.Request, _ pgx.Tx, _ identity.SCIMAccess, _ scimPayload) (any, error) {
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
	}
	var items []map[string]any
	for _, typ := range []scimType{scimUserType, scimGroupType, scimEnrollmentType} {
		switch {
		case r.URL.Path == identity.SCIMResourcePath+"/Schemas":
			items = append(items, s.scimSchema(typ).fields)
		case r.URL.Path == identity.SCIMResourcePath+"/ResourceTypes":
			items = append(items, s.scimResourceType(typ).fields)
		case r.PathValue("schemaId") == typ.schema:
			return s.scimSchema(typ), nil
		case r.PathValue("resourceTypeId") == typ.name:
			return s.scimResourceType(typ), nil
		}
	}
	if items != nil {
		return scimList(1, len(items), items), nil
	}
	return nil, identity.ErrNotFound
}

func (s *Service) scimResourceType(typ scimType) scimResource {
	item := s.scimResource("ResourceType", scimCore+"ResourceType", "/ResourceTypes/"+typ.name)
	item.fields["id"] = typ.name
	item.fields["name"] = typ.name
	item.fields["endpoint"] = typ.endpoint
	item.fields["schema"] = typ.schema
	return item
}

func (s *Service) scimSchema(typ scimType) scimResource {
	item := s.scimResource("Schema", scimCore+"Schema", "/Schemas/"+url.PathEscape(typ.schema))
	item.fields["id"] = typ.schema
	item.fields["name"] = typ.name
	attributes := []map[string]any{
		{"name": "id", "type": "string", "multiValued": false, "required": true, "caseExact": true, "mutability": "readOnly", "returned": "always", "uniqueness": "global"},
	}
	if typ.schema == scimUserSchema {
		attributes = append(attributes, map[string]any{"name": "userName", "type": "string", "multiValued": false, "required": true, "caseExact": false, "mutability": "readOnly", "returned": "default", "uniqueness": "server"})
	}
	attributes = append(attributes, map[string]any{"name": "displayName", "type": "string", "multiValued": false, "required": typ.schema != scimUserSchema, "caseExact": false, "mutability": "readOnly", "returned": "default", "uniqueness": "none"})
	if typ.schema == scimEnrollmentSchema {
		attributes = append(attributes, map[string]any{"name": "relationship", "type": "string", "multiValued": false, "required": true, "caseExact": true, "mutability": "readOnly", "returned": "default", "uniqueness": "none", "canonicalValues": []string{"owner", "consumer"}})
	}
	item.fields["attributes"] = attributes
	return item
}
