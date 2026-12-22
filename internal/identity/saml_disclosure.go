package identity

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"
)

func defaultSAMLAttributes() []string {
	return []string{"DisplayName", "Email", "OrganizationID"}
}

func validSAMLAttributes(attributes []string) bool {
	for i, name := range attributes {
		if !slices.Contains(defaultSAMLAttributes(), name) || slices.Contains(attributes[:i], name) {
			return false
		}
	}
	return true
}

type SAMLDisclosure struct {
	Mappings   []SAMLMapping `json:"mappings,omitempty"`
	Attributes []string      `json:"attributes"`
	Revision   int64         `json:"revision"`
}

type SAMLUseChange struct {
	Mappings         []SAMLMapping `json:"mappings,omitzero"`
	Enabled          *bool         `json:"enabled"`
	Attributes       []string      `json:"attributes"`
	ExpectedRevision int64         `json:"expectedRevision"`
}

// SAMLDisclosureForUse resolves the selected organization's settings. The
// order bound also applies to passive requests and sealed browser entries.
func (sp SAMLServiceProvider) SAMLDisclosureForUse(ctx context.Context, db queryer, org string, order int64) (SAMLDisclosure, error) {
	var d SAMLDisclosure
	var floor int64
	if err := db.QueryRow(ctx, `SELECT attributes, disclosure_revision, disclosure_floor,`+localMappings+` FROM saml_application_enablements e
		WHERE service_provider_id=$1 AND organization_id=$2`, keyOf[SAMLServiceProvider](sp.ID), keyOf[Organization](org)).Scan(&d.Attributes, &d.Revision, &floor, &d.Mappings); err != nil {
		return d, storageError(err)
	}
	if order < floor {
		return d, ErrIneligible
	}
	return d, nil
}

func (sp SAMLServiceProvider) updateDisclosure(ctx context.Context, tx pgx.Tx, p Principal, org string, change SAMLUseChange) error {
	var before SAMLDisclosure
	id, owner := keyOf[SAMLServiceProvider](sp.ID), keyOf[Organization](org)
	if err := tx.QueryRow(ctx, `SELECT attributes,disclosure_revision,`+localMappings+` FROM saml_application_enablements e
		WHERE service_provider_id=$1 AND organization_id=$2`, id, owner).Scan(&before.Attributes, &before.Revision, &before.Mappings); err != nil {
		return storageError(err)
	}
	if before.Revision != change.ExpectedRevision {
		return ErrConflict
	}
	if change.Mappings == nil {
		change.Mappings = before.Mappings
	}
	changed := !slices.Equal(before.Mappings, change.Mappings)
	if !changed && slices.Equal(before.Attributes, change.Attributes) {
		return nil
	}
	var changedOutputs []string
	if changed {
		previous := make(map[string]SAMLMapping, len(before.Mappings))
		for _, m := range before.Mappings {
			previous[m.Output] = m
		}
		for _, m := range change.Mappings {
			if previous[m.Output] != m {
				changedOutputs = append(changedOutputs, m.Output)
			}
		}
		if err := sp.replaceMappings(ctx, tx, org, change.Mappings); err != nil {
			return err
		}
	}
	// Narrowing can take effect immediately. Never issue additional fields
	// on a request begun before the new disclosure was approved.
	var revision int64
	if err := tx.QueryRow(ctx, `UPDATE saml_application_enablements SET attributes=$3,
		disclosure_revision=nextval('authentication_order'),
		disclosure_floor=CASE WHEN attributes @> $3 AND NOT $4 THEN disclosure_floor ELSE nextval('authentication_order') END
		WHERE service_provider_id=$1 AND organization_id=$2 RETURNING disclosure_revision`, id, owner, change.Attributes, len(changedOutputs) > 0).Scan(&revision); err != nil {
		return err
	}
	return managementEvent(ctx, tx, p, org, "", "saml.serviceProvider.disclosure.update",
		map[string]any{"id": sp.ID, "displayName": sp.DisplayName, "attributes": change.Attributes, "revision": revision, "mappings": auditedMappings(change.Mappings), "addedOrChangedOutputs": changedOutputs},
		map[string]any{"attributes": before.Attributes, "revision": before.Revision, "mappings": auditedMappings(before.Mappings)})
}
