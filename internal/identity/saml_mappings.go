package identity

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"unicode"

	"github.com/jackc/pgx/v5"
)

// Output is the publisher's stable slot, independent of the wire name.
// Sources are built-in keys or UUIDs of this organization's field definitions.
type SAMLMapping struct {
	Output    string `json:"output"`
	Operation string `json:"operation"`
	Source    string `json:"source,omitempty"`
	Second    string `json:"second,omitempty"`
	Argument  string `json:"argument,omitempty"`
}

const localMappings = `(SELECT coalesce(jsonb_agg(jsonb_build_object(
 'output',m.output,'operation',m.operation,'source',coalesce(m.field_id::text,m.source),
 'second',coalesce(m.second_field_id::text,m.second_source),'argument',m.argument)
 ORDER BY m.output),'[]'::jsonb) FROM saml_attribute_mappings m
 WHERE m.service_provider_id=e.service_provider_id AND m.organization_id=e.organization_id)`

func (m SAMLMapping) valid() bool {
	switch m.Operation {
	case "constant":
		return m.Source == "" && m.Second == "" && validText(m.Argument, 1024)
	case "copy", "upper", "lower":
		return m.Source != "" && m.Second == "" && m.Argument == ""
	case "join":
		return m.Source != "" && m.Second != "" && len(m.Argument) <= 256 && strings.IndexFunc(m.Argument, unicode.IsControl) == -1
	case "emailPrefix":
		return m.Source == "Email" && m.Second == "" && m.Argument == ""
	}
	return false
}

func (sp SAMLServiceProvider) checkMappings(ctx context.Context, tx pgx.Tx, org string, rules []SAMLMapping) error {
	slices.SortFunc(rules, func(a, b SAMLMapping) int { return cmp.Compare(a.Output, b.Output) })
	fields := map[string]bool{}
	for i, m := range rules {
		if sp.AdditionalOutputs[m.Output] == "" || i > 0 && rules[i-1].Output == m.Output || !m.valid() {
			return ErrInvalid
		}
		for _, source := range []string{m.Source, m.Second} {
			switch source {
			case "", "DisplayName", "Email", "OrganizationID", "Username", "employeeId", "department", "jobTitle", "employeeHireDate":
				continue
			}
			if fields[source] {
				continue
			}
			id := ParseKey[MemberField](source)
			if !id.Valid() {
				return ErrInvalid
			}
			var ok bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM member_fields WHERE id=$1 AND organization_id=$2 AND field_key IS NOT NULL)`, id, ParseKey[Organization](org)).Scan(&ok); err != nil {
				return err
			}
			if !ok {
				return ErrInvalid
			}
			fields[source] = true
		}
	}
	return nil
}

func mappingSource(name string) (string, *resourceKey[MemberField]) {
	if id := ParseKey[MemberField](name); id.Valid() {
		return "", &id
	}
	return name, nil
}

func (sp SAMLServiceProvider) replaceMappings(ctx context.Context, tx pgx.Tx, org string, rules []SAMLMapping) error {
	id, owner := ParseKey[SAMLServiceProvider](sp.ID), ParseKey[Organization](org)
	if _, err := tx.Exec(ctx, `DELETE FROM saml_attribute_mappings WHERE service_provider_id=$1 AND organization_id=$2`, id, owner); err != nil {
		return err
	}
	for _, m := range rules {
		source, field := mappingSource(m.Source)
		second, other := mappingSource(m.Second)
		if _, err := tx.Exec(ctx, `INSERT INTO saml_attribute_mappings
   (service_provider_id,organization_id,output,operation,source,field_id,second_source,second_field_id,argument)
   VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, id, owner, m.Output, m.Operation, source, field, second, other, m.Argument); err != nil {
			return err
		}
	}
	return nil
}

func (sp SAMLServiceProvider) removeObsoleteMappings(ctx context.Context, tx pgx.Tx, old SAMLServiceProvider) error {
	removed := []string{}
	for key := range old.AdditionalOutputs {
		if _, ok := sp.AdditionalOutputs[key]; !ok {
			removed = append(removed, key)
		}
	}
	if len(removed) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `WITH dropped AS (
  DELETE FROM saml_attribute_mappings WHERE service_provider_id=$1 AND output=ANY($2::text[]) RETURNING organization_id
 ) UPDATE saml_application_enablements SET disclosure_revision=nextval('authentication_order')
 WHERE service_provider_id=$1 AND organization_id IN (SELECT organization_id FROM dropped)`, ParseKey[SAMLServiceProvider](sp.ID), removed)
	return err
}

// The management lock protects the reviewed dependency set. Serialize with
// signing in provider order, then advance only affected local editors.
func (f MemberField) detachMappings(ctx context.Context, tx pgx.Tx, org OrganizationID) error {
	var last string
	for _, m := range f.Mappings {
		if m.ApplicationID == last {
			continue
		}
		if err := tx.QueryRow(ctx, `SELECT id FROM saml_service_providers WHERE id=$1 FOR UPDATE`, ParseKey[SAMLServiceProvider](m.ApplicationID)).Scan(ScanKey[SAMLServiceProvider](&last)); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `WITH dropped AS (
  DELETE FROM saml_attribute_mappings WHERE organization_id=$1 AND (field_id=$2 OR second_field_id=$2) RETURNING service_provider_id
 ) UPDATE saml_application_enablements SET disclosure_revision=nextval('authentication_order')
 WHERE organization_id=$1 AND service_provider_id IN(SELECT service_provider_id FROM dropped)`, org, ParseKey[MemberField](f.ID))
	return err
}

func auditedMappings(rules []SAMLMapping) []SAMLMapping {
	safe := slices.Clone(rules)
	for i, m := range safe {
		if m.Operation == "constant" {
			safe[i].Argument = "[redacted]"
		}
	}
	return safe
}

// Evaluate with the same standard values used for the assertion. A missing
// input suppresses the complete result, including both sides of a join.
func (m SAMLMapping) evaluate(values map[string]string) string {
	if m.Operation == "constant" {
		return m.Argument
	}
	value := values[m.Source]
	if value == "" {
		return ""
	}
	switch m.Operation {
	case "copy":
		return value
	case "upper":
		return strings.ToUpper(value)
	case "lower":
		return strings.ToLower(value)
	case "emailPrefix":
		if at := strings.LastIndexByte(value, '@'); at > 0 {
			return value[:at]
		}
	case "join":
		if other := values[m.Second]; other != "" {
			return value + m.Argument + other
		}
	}
	return ""
}

// The consent page describes the actual inputs, independent of names chosen
// by the publisher. Standard sources already appear in the ordinary prompt.
func (d SAMLDisclosure) AdditionalSources(ctx context.Context, db queryer, org string, username bool) ([]string, error) {
	var result []string
	shown := map[string]bool{}
	allowed := func(k string) bool {
		if k == "Username" {
			return username
		}
		return !slices.Contains(defaultSAMLAttributes(), k) || slices.Contains(d.Attributes, k)
	}
	for _, m := range d.Mappings {
		if !allowed(m.Source) || !allowed(m.Second) {
			continue
		}
		for _, source := range []string{m.Source, m.Second} {
			if source == "" || samlDefaultNames[source] != "" || shown[source] {
				continue
			}
			shown[source] = true
			label := source
			if id := ParseKey[MemberField](source); id.Valid() {
				if err := db.QueryRow(ctx, `SELECT label||' ('||field_key||')' FROM member_fields WHERE id=$1 AND organization_id=$2 AND field_key IS NOT NULL`, id, ParseKey[Organization](org)).Scan(&label); err != nil {
					return nil, storageError(err)
				}
			}
			result = append(result, label)
		}
	}
	return result, nil
}

// Resolve only sources selected for this enrollment. The caller holds the
// provider and Member locks until the signed response has been constructed.
func (d SAMLDisclosure) MappedAttributes(ctx context.Context, tx pgx.Tx, org, member, displayName, email, username string) (map[string]string, error) {
	if len(d.Mappings) == 0 {
		return nil, nil
	}
	inputs := map[string]string{"Username": username}
	for _, key := range d.Attributes {
		switch key {
		case "DisplayName":
			inputs[key] = displayName
		case "Email":
			inputs[key] = email
		case "OrganizationID":
			inputs[key] = org
		}
	}
	var work bool
	var fields []string
	for _, m := range d.Mappings {
		for _, source := range []string{m.Source, m.Second} {
			switch source {
			case "employeeId", "department", "jobTitle", "employeeHireDate":
				work = true
			default:
				if ParseKey[MemberField](source).Valid() {
					fields = append(fields, source)
				}
			}
		}
	}
	if work {
		w, err := readWorkProfile(ctx, tx, org, member)
		if err != nil {
			return nil, err
		}
		inputs["employeeId"], inputs["department"], inputs["jobTitle"], inputs["employeeHireDate"] = w.EmployeeID, w.Department, w.JobTitle, w.EmployeeHireDate
	}
	if len(fields) > 0 {
		rows, err := tx.Query(ctx, `SELECT field_id,value FROM member_field_values
   WHERE organization_id=$1 AND member_id=$2 AND field_id=ANY($3::uuid[])`, ParseKey[Organization](org), ParseKey[Member](member), ParseKeys[MemberField](fields))
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var id, value string
			if err := rows.Scan(ScanKey[MemberField](&id), &value); err != nil {
				return nil, err
			}
			inputs[id] = value
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	out := map[string]string{}
	for _, m := range d.Mappings {
		if value := m.evaluate(inputs); value != "" {
			out[m.Output] = value
		}
	}
	return out, nil
}
