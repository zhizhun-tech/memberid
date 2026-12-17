package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
)

type SAMLUsernameOrganization struct {
	OrganizationID string `json:"organizationId"`
	DisplayName    string `json:"displayName"`
}

type SAMLUsernameTemplates map[string]string

// Reject ambiguous or null rules instead of accepting the last occurrence.
func (templates *SAMLUsernameTemplates) UnmarshalJSON(data []byte) error {
	d := json.NewDecoder(bytes.NewReader(data))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return ErrInvalid
	}
	result := SAMLUsernameTemplates{}
	for d.More() {
		key, err := d.Token()
		id, ok := key.(string)
		if err != nil || !ok {
			return ErrInvalid
		}
		if _, exists := result[id]; exists {
			return ErrInvalid
		}
		value, err := d.Token()
		template, ok := value.(string)
		if err != nil || !ok {
			return ErrInvalid
		}
		result[id] = template
	}
	*templates = result
	return nil
}

const usernamePlaceholder = "{username}"

var samlUsernameTemplate = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)?\{username\}[A-Za-z0-9._-]*$`)

func (templates SAMLUsernameTemplates) valid() bool {
	for id, template := range templates {
		if !ValidID(id, OrganizationKind) || template != "" && (len(template) > 63+len(usernamePlaceholder) || !samlUsernameTemplate.MatchString(template)) {
			return false
		}
	}
	return true
}

// Called with the registration locked. An approval alone never permits a rule.
// Retain unaffected activations when the owner removes another organization.
func (sp *SAMLServiceProvider) prepareUsernameTemplates(ctx context.Context, tx pgx.Tx, current SAMLServiceProvider) error {
	sp.UsernameTemplates = maps.Clone(sp.UsernameTemplates)
	consumers := []string{}
	for id, template := range sp.UsernameTemplates {
		if template == "" || sp.Retired {
			delete(sp.UsernameTemplates, id)
			continue
		}
		if id == sp.OrganizationID {
			continue
		}
		if !sp.allowsConsumer(id) {
			if current.UsernameTemplates[id] != template {
				return ErrInvalid
			}
			delete(sp.UsernameTemplates, id)
			continue
		}
		consumers = append(consumers, id)
	}
	if len(consumers) == 0 {
		return nil
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM saml_application_enablements
 WHERE service_provider_id=$1 AND organization_id =ANY($2::uuid[])`, ParseKey[SAMLServiceProvider](sp.ID), ParseKeys[Organization](consumers)).Scan(&count); err != nil {
		return err
	}
	if count != len(consumers) {
		return ErrInvalid
	}
	return nil
}

func (sp SAMLServiceProvider) replaceUsernameTemplates(ctx context.Context, tx pgx.Tx, key resourceKey[SAMLServiceProvider]) error {
	if _, err := tx.Exec(ctx, "DELETE FROM saml_username_templates WHERE service_provider_id=$1", key); err != nil {
		return err
	}
	if len(sp.UsernameTemplates) == 0 {
		return nil
	}
	var organizations []OrganizationID
	var templates []string
	for id, template := range sp.UsernameTemplates {
		organizations = append(organizations, keyOf[Organization](id))
		templates = append(templates, template)
	}
	_, err := tx.Exec(ctx, `INSERT INTO saml_username_templates(service_provider_id,organization_id,template)
 SELECT $1,org,template FROM unnest($2::uuid[],$3::text[]) AS rules(org,template)`, key, organizations, templates)
	return err
}

// SAMLUsername reads the local name independently of the sign-in factor and
// password issuance. The caller has already locked the authenticated Member.
func (sp SAMLServiceProvider) SAMLUsername(ctx context.Context, tx pgx.Tx, organizationID, memberID string) (string, error) {
	template := sp.UsernameTemplates[organizationID]
	if template == "" {
		return "", nil
	}
	var username string
	err := tx.QueryRow(ctx, "SELECT f.subject"+memberLoginBinding+" FOR SHARE OF b,f", ParseKey[Organization](organizationID), ParseKey[Member](memberID)).Scan(&username)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	value, _ := resolveSAMLUsername(template, username)
	return value, nil
}

// Both issuance and the management check use the same template and output constraints.
func resolveSAMLUsername(template, username string) (string, string) {
	if template == "" {
		return "", "missingMapping"
	}
	if !samlUsernameTemplate.MatchString(template) {
		return "", "invalidMapping"
	}
	if username == "" {
		return "", "missingUsername"
	}
	if !passwordUsername.MatchString(username) {
		return "", "invalidUsername"
	}
	value := strings.Replace(template, usernamePlaceholder, username, 1)
	if len(value) > 64 {
		return "", "invalidResult"
	}
	return value, ""
}
