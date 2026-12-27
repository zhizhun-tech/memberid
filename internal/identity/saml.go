package identity

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/authorization"
)

// SAMLServiceProvider is organization-owned protocol admission, not application authorization.
type SAMLServiceProvider struct {
	LoginRevision           int64                      `json:"-"`
	ID                      string                     `json:"id"`
	DisplayName             string                     `json:"displayName"`
	EntityID                string                     `json:"entityId"`
	OrganizationID          string                     `json:"organizationId"`
	ACSURL                  string                     `json:"acsUrl"`
	NameIDFormat            string                     `json:"nameIdFormat"`
	Enabled                 bool                       `json:"enabled"`
	AllowUnsignedRequests   bool                       `json:"allowUnsignedRequests"`
	SigningCertificates     []string                   `json:"signingCertificates"`
	EnrollmentMode          string                     `json:"enrollmentMode"`
	ApprovedOrganizationIDs []string                   `json:"approvedOrganizationIds,omitempty"`
	Published               bool                       `json:"published,omitempty"`
	Preauthorized           bool                       `json:"preauthorized"`
	AllowMissingUsername    bool                       `json:"allowMissingUsername"`
	UsernameTemplates       SAMLUsernameTemplates      `json:"usernameTemplates,omitempty"`
	UsernameOrganizations   []SAMLUsernameOrganization `json:"usernameOrganizations,omitempty"`
	Attributes              []string                   `json:"attributes"`
	OutputNames             map[string]string          `json:"outputNames,omitempty"`
	AdditionalOutputs       map[string]string          `json:"additionalOutputs,omitempty"`
	Revision                int64                      `json:"revision"`
	Retired                 bool                       `json:"retired"`
}

func (sp SAMLServiceProvider) Validate(loopback bool) error {
	if sp.NameIDFormat != "" && sp.NameIDFormat != "persistent" && sp.NameIDFormat != "unspecified" {
		return ErrInvalid
	}
	if !validSAMLServiceProviderID(sp.ID) || !ValidID(sp.OrganizationID, OrganizationKind) || sp.DisplayName != "" && !validText(sp.DisplayName, 128) {
		return ErrInvalid
	}
	entity, err := url.Parse(sp.EntityID)
	if err != nil || len(sp.EntityID) > 1024 || !entity.IsAbs() || entity.Fragment != "" || entity.User != nil || strings.ContainsAny(sp.EntityID, "\r\n\t ") {
		return ErrInvalid
	}
	acs, err := url.Parse(sp.ACSURL)
	if err != nil || acs.Hostname() == "" || acs.User != nil || acs.Fragment != "" || len(sp.ACSURL) > 2048 || strings.ContainsAny(sp.ACSURL, "*#\\\r\n\t ") || strings.ContainsAny(acs.Host, "\"'<>;") || acs.Scheme != "https" && !(loopback && acs.Scheme == "http" && acs.Hostname() == "127.0.0.1") {
		return ErrInvalid
	}
	if len(sp.SigningCertificates) > 4 || !sp.AllowUnsignedRequests && len(sp.SigningCertificates) == 0 {
		return ErrInvalid
	}
	if !sp.UsernameTemplates.valid() {
		return ErrInvalid
	}
	if !validSAMLAttributes(sp.Attributes) || !sp.validOutputNames() {
		return ErrInvalid
	}
	for _, encoded := range sp.SigningCertificates {
		if len(encoded) > 32<<10 {
			return ErrInvalid
		}
		block, rest := pem.Decode([]byte(encoded))
		if block == nil || block.Type != "CERTIFICATE" || strings.TrimSpace(string(rest)) != "" {
			return ErrInvalid
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return ErrInvalid
		}
		key, ok := cert.PublicKey.(*rsa.PublicKey)
		if !ok || key.N.BitLen() < 2048 || cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
			return ErrInvalid
		}
	}
	return nil
}

func validSAMLServiceProviderID(id string) bool {
	return ValidID(id, ApplicationKind)
}

// Only the management query supplies the current username organization list.
const selectSAMLProvider = "SELECT data,NULL::record[]" + samlProviderColumns
const samlSharedColumns = `,s.id,s.organization_id,s.entity_id,revision,retired_at IS NOT NULL,login_revision,
 ARRAY(SELECT a.organization_id FROM saml_organization_approvals a WHERE a.service_provider_id=s.id ORDER BY a.organization_id),
 ARRAY(SELECT ROW(t.organization_id,t.template) FROM saml_username_templates t WHERE t.service_provider_id=s.id)`
const samlProviderColumns = samlSharedColumns + `,
 (SELECT e.attributes FROM saml_application_enablements e WHERE e.service_provider_id=s.id AND e.organization_id=s.organization_id)
 FROM saml_service_providers s`

func readSAMLProvider(row pgx.Row) (SAMLServiceProvider, error) {
	var sp SAMLServiceProvider
	var data []byte
	var revision int64
	var retired bool
	var approvals []OrganizationID
	var organizations []struct {
		ID          OrganizationID
		DisplayName string
	}
	var templates []struct {
		ID       OrganizationID
		Template string
	}
	var id, owner, entity string
	if err := row.Scan(&data, &organizations, ScanKey[SAMLServiceProvider](&id), ScanKey[Organization](&owner), &entity,
		&revision, &retired, &sp.LoginRevision, &approvals, &templates, &sp.Attributes); err != nil {
		return sp, storageError(err)
	}
	if err := json.Unmarshal(data, &sp); err != nil {
		return sp, err
	}
	sp.ID, sp.OrganizationID, sp.EntityID = id, owner, entity
	sp.Revision, sp.Retired = revision, retired
	sp.ApprovedOrganizationIDs = publicKeys(approvals)
	if len(templates) > 0 {
		sp.UsernameTemplates = make(SAMLUsernameTemplates, len(templates))
		for _, t := range templates {
			sp.UsernameTemplates[t.ID.String()] = t.Template
		}
	}
	sp.UsernameOrganizations = nil
	for _, org := range organizations {
		sp.UsernameOrganizations = append(sp.UsernameOrganizations, SAMLUsernameOrganization{OrganizationID: org.ID.String(), DisplayName: org.DisplayName})
	}
	sp.normalizeEnrollment()
	return sp, nil
}

func (store *Store) SAMLServiceProvider(ctx context.Context, id string) (SAMLServiceProvider, error) {
	return readSAMLProvider(store.pool.QueryRow(ctx, selectSAMLProvider+" WHERE id=$1", ParseKey[SAMLServiceProvider](id)))
}

func (store *Store) SAMLServiceProviderByEntityID(ctx context.Context, entityID string) (SAMLServiceProvider, error) {
	return readSAMLProvider(store.pool.QueryRow(ctx, selectSAMLProvider+" WHERE entity_id=$1", entityID))
}

// LockSAMLServiceProvider serializes issuance with registration policy changes.
func LockSAMLServiceProvider(ctx context.Context, tx pgx.Tx, id string) (SAMLServiceProvider, error) {
	key := ParseKey[SAMLServiceProvider](id)
	// Read the associated rows from a fresh snapshot after waiting for edits.
	if err := tx.QueryRow(ctx, "SELECT id FROM saml_service_providers WHERE id=$1 FOR SHARE", key).Scan(&key); err != nil {
		return SAMLServiceProvider{}, storageError(err)
	}
	return readSAMLProvider(tx.QueryRow(ctx, selectSAMLProvider+" WHERE id=$1", key))
}

func (store *Store) SAMLServiceProviders(ctx context.Context) ([]SAMLServiceProvider, error) {
	rows, err := store.pool.Query(ctx, selectSAMLProvider+" ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []SAMLServiceProvider{}
	for rows.Next() {
		sp, err := readSAMLProvider(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, sp)
	}
	return result, rows.Err()
}

// PutSAMLServiceProvider is the installation entry point. Console callers use
// ManagementService, which retains Member authority instead of impersonating an operator.
func (store *Store) PutSAMLServiceProvider(ctx context.Context, principal Principal, sp SAMLServiceProvider, loopback bool) (SAMLServiceProvider, error) {
	if !principal.installation() {
		return SAMLServiceProvider{}, ErrForbidden
	}
	return store.putSAMLServiceProvider(ctx, principal, sp, loopback)
}

func (store *Store) putSAMLServiceProvider(ctx context.Context, principal Principal, sp SAMLServiceProvider, loopback bool) (SAMLServiceProvider, error) {
	var key resourceKey[SAMLServiceProvider]
	if sp.Revision == 0 {
		if sp.ID != "" {
			return SAMLServiceProvider{}, ErrInvalid
		}
		var err error
		key, err = newResourceKey[SAMLServiceProvider]()
		if err != nil {
			return SAMLServiceProvider{}, err
		}
		sp.ID = key.String()
	} else {
		key = ParseKey[SAMLServiceProvider](sp.ID)
	}
	if err := sp.validateEnrollment(); err != nil {
		return SAMLServiceProvider{}, err
	}
	// A partial replacement can reuse a default name that the publisher
	// previously moved. Check such outputs against the locked registration.
	input := sp
	if sp.Revision > 0 && sp.OutputNames == nil {
		input.AdditionalOutputs = nil
	}
	if err := input.Validate(loopback); err != nil || sp.Revision < 0 {
		return SAMLServiceProvider{}, ErrInvalid
	}
	if sp.NameIDFormat == "" {
		sp.NameIDFormat = "persistent"
	}
	return store.mutateSAMLServiceProvider(ctx, principal, sp.OrganizationID, key, sp.Revision, &sp)
}

func (store *Store) mutateSAMLServiceProvider(ctx context.Context, principal Principal, organizationID string, key resourceKey[SAMLServiceProvider], revision int64, update *SAMLServiceProvider) (SAMLServiceProvider, error) {
	var result SAMLServiceProvider
	if !ValidID(organizationID, OrganizationKind) || !key.Valid() || revision < 0 || update == nil && revision == 0 {
		return result, ErrInvalid
	}
	id := key.String()
	err := pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		requirements := []authorization.Requirement{samlServiceProviderResource.require(actionUpdate, organizationID, id), samlServiceProviderResource.require(actionStatusUpdate, organizationID, id)}
		if update == nil || update.Retired {
			requirements = []authorization.Requirement{samlServiceProviderResource.require(actionDelete, organizationID, id)}
		} else if revision == 0 {
			requirements = []authorization.Requirement{samlServiceProvidersResource.require(actionCreate, organizationID)}
		}
		if err := authorizeAll(ctx, tx, principal, requirements...); err != nil {
			return err
		}
		current, err := readSAMLProvider(tx.QueryRow(ctx, selectSAMLProvider+" WHERE id=$1 FOR UPDATE", key))
		var previous map[string]any
		if errors.Is(err, ErrNotFound) {
			if revision != 0 || update == nil || update.Retired {
				return ErrConflict
			}
		} else if err != nil {
			return err
		} else {
			if current.OrganizationID != organizationID {
				return ErrNotFound
			}
			if current.Retired || current.Revision != revision || update != nil && current.EntityID != update.EntityID {
				return ErrConflict
			}
			if update != nil && current.NameIDFormat != update.NameIDFormat {
				var allocated bool
				if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM saml_name_ids WHERE service_provider_id=$1)", key).Scan(&allocated); err != nil {
					return err
				}
				if allocated {
					return ErrConflict
				}
			}
			data, err := json.Marshal(current)
			if err != nil {
				return err
			}
			if err := json.Unmarshal(data, &previous); err != nil {
				return err
			}
		}
		sp := current
		if update != nil {
			sp = *update
			// Legacy full replacements cannot express a selected list. Never let
			// an older editor silently open or erase a restricted registration.
			if current.EnrollmentMode == SAMLSelected && sp.EnrollmentMode == "" {
				return ErrConflict
			}
			sp.normalizeEnrollment()
		} else {
			sp.Retired = true
		}
		sp.Revision = revision + 1
		if sp.Retired {
			sp.Enabled = false
			sp.EnrollmentMode, sp.Published, sp.ApprovedOrganizationIDs = SAMLOwnerOnly, false, nil
		}
		if sp.Published && !current.Published && !sp.Enabled {
			return ErrConflict
		}
		sp.UsernameOrganizations = nil
		if err := sp.prepareUsernameTemplates(ctx, tx, current); err != nil {
			return err
		}
		if sp.OutputNames == nil {
			sp.OutputNames = current.OutputNames
		} else {
			sp.OutputNames = maps.Clone(sp.OutputNames)
			maps.DeleteFunc(sp.OutputNames, func(k, name string) bool { return name == samlDefaultNames[k] })
		}
		if sp.AdditionalOutputs == nil {
			sp.AdditionalOutputs = current.AdditionalOutputs
		}
		// Check the effective combination, including names omitted on edit.
		if !sp.validOutputNames() {
			return ErrInvalid
		}
		sp.Attributes = slices.Clone(sp.Attributes)
		slices.Sort(sp.Attributes)
		if revision == 0 {
			if sp.Attributes == nil {
				sp.Attributes = defaultSAMLAttributes()
			}
		} else {
			// A registration editor cannot overwrite a local disclosure,
			// even when it submits a snapshot from an older client.
			if sp.Attributes != nil && !slices.Equal(sp.Attributes, current.Attributes) {
				return ErrConflict
			}
			sp.Attributes = current.Attributes
		}
		sp.LoginRevision = sp.Revision
		if current.Revision > 0 && sp.sameLoginPolicy(current) {
			sp.LoginRevision = current.LoginRevision
			approved := slices.Clone(sp.ApprovedOrganizationIDs)
			slices.Sort(approved)
			if sp.DisplayName == current.DisplayName && sp.EnrollmentMode == current.EnrollmentMode && maps.Equal(sp.OutputNames, current.OutputNames) &&
				maps.Equal(sp.AdditionalOutputs, current.AdditionalOutputs) && slices.Equal(approved, current.ApprovedOrganizationIDs) && maps.Equal(sp.UsernameTemplates, current.UsernameTemplates) {
				result = current
				return nil
			}
		}
		// The association table is the only stored copy of the active list.
		registration := sp
		registration.ApprovedOrganizationIDs = nil
		registration.UsernameTemplates = nil
		data, err := json.Marshal(registration)
		if err != nil {
			return err
		}
		var retired *time.Time
		if sp.Retired {
			now := time.Now().UTC()
			retired = &now
		}
		_, err = tx.Exec(ctx, `INSERT INTO saml_service_providers(id,entity_id,organization_id,revision,data,retired_at,login_revision)
 VALUES($1,$2,$3,$4,$5::jsonb-'id'-'organizationId'-'entityId'-'attributes',$6,$7)
 ON CONFLICT(id) DO UPDATE SET revision=EXCLUDED.revision,data=EXCLUDED.data,retired_at=EXCLUDED.retired_at,login_revision=EXCLUDED.login_revision`, key, sp.EntityID, keyOf[Organization](sp.OrganizationID), sp.Revision, data, retired, sp.LoginRevision)
		if err != nil {
			return storageError(err)
		}
		if err := sp.replaceApprovals(ctx, tx, key); err != nil {
			return storageError(err)
		}
		if !maps.Equal(sp.AdditionalOutputs, current.AdditionalOutputs) {
			if err := sp.removeObsoleteMappings(ctx, tx, current); err != nil {
				return err
			}
		}
		if revision == 0 {
			if _, err := tx.Exec(ctx, `INSERT INTO saml_application_enablements(service_provider_id,organization_id,attributes)
				VALUES($1,$2,$3)`, key, keyOf[Organization](organizationID), sp.Attributes); err != nil {
				return err
			}
		}
		if !maps.Equal(current.UsernameTemplates, sp.UsernameTemplates) {
			changed := []string{}
			for org, template := range current.UsernameTemplates {
				if sp.UsernameTemplates[org] != template {
					changed = append(changed, org)
				}
			}
			for org := range sp.UsernameTemplates {
				if current.UsernameTemplates[org] == "" {
					changed = append(changed, org)
				}
			}
			if _, err := tx.Exec(ctx, `UPDATE saml_application_enablements
				SET disclosure_floor=nextval('authentication_order')
				WHERE service_provider_id=$1 AND organization_id=ANY($2::uuid[])`, key, ParseKeys[Organization](changed)); err != nil {
				return err
			}
		}
		// Only an existing registration can lose an enrollment.
		if current.Revision > 0 {
			if _, err := tx.Exec(ctx, `DELETE FROM member_admissions a WHERE client_id=$1 AND NOT EXISTS
 (SELECT FROM admission_uses u WHERE u.client_id=a.client_id AND u.organization_id=a.organization_id)`, key); err != nil {
				return err
			}
		}
		if err := sp.replaceUsernameTemplates(ctx, tx, key); err != nil {
			return storageError(err)
		}
		if err := managementEvent(ctx, tx, principal, sp.OrganizationID, "", "saml.serviceProvider.configure", sp, previous); err != nil {
			return err
		}
		result = sp
		return nil
	})
	if err != nil {
		return SAMLServiceProvider{}, err
	}
	return result, nil
}

// SAMLNameID reuses a permanent mapping or allocates an opaque random value.
// The caller must hold LockSAMLServiceProvider before allocation. This serializes
// issuance with format changes and operator provisioning, including absent rows.
// Retired registrations retain their mappings permanently.
func SAMLNameID(ctx context.Context, tx pgx.Tx, sp SAMLServiceProvider, organizationID, memberID string, allowCreate bool) (string, error) {
	var value string
	err := tx.QueryRow(ctx, `SELECT n.value FROM saml_name_ids n JOIN members m ON m.id=n.member_id
 WHERE n.service_provider_id=$1 AND m.id=$2 AND m.organization_id=$3`, keyOf[SAMLServiceProvider](sp.ID), keyOf[Member](memberID), keyOf[Organization](organizationID)).Scan(&value)
	if err == nil {
		return value, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	if !allowCreate {
		return "", ErrNotFound
	}
	return insertGeneratedNameID(ctx, tx, sp.ID, organizationID, memberID, "protocol")
}

func insertGeneratedNameID(ctx context.Context, tx pgx.Tx, serviceProviderID, organizationID, memberID, actor string) (string, error) {
	var value string
	err := tx.QueryRow(ctx, `INSERT INTO saml_name_ids(service_provider_id,member_id,value,created_by)
 SELECT $1,id,$3,$5 FROM members WHERE id=$2 AND organization_id=$4
 ON CONFLICT(service_provider_id,member_id) DO UPDATE SET value=saml_name_ids.value RETURNING value`, ParseKey[SAMLServiceProvider](serviceProviderID), ParseKey[Member](memberID), rand.Text(), ParseKey[Organization](organizationID), actor).Scan(&value)
	return value, storageError(err)
}

// LockSAMLMemberEvidence prevents a concurrent local eligibility mutation from
// committing between the final check and assertion issuance.
func LockSAMLMemberEvidence(ctx context.Context, tx pgx.Tx, organizationID, memberID, factorID string) (string, error) {
	// Order departure and issuance before reading the authoritative binding.
	// Its employment state can come from another sign-in method.
	if _, err := tx.Exec(ctx, "SELECT id FROM organizations WHERE id=$1 FOR SHARE", ParseKey[Organization](organizationID)); err != nil {
		return "", err
	}
	var binding string
	err := tx.QueryRow(ctx, "SELECT b.id::text"+eligibleBindings+" AND b.organization_id=$1 AND m.id=$2 AND f.id=$3 FOR SHARE OF b,m,f", ParseKey[Organization](organizationID), ParseKey[Member](memberID), ParseKey[Factor](factorID)).Scan(&binding)
	if err != nil {
		return "", storageError(err)
	}
	var factorType, providerID string
	if err := tx.QueryRow(ctx, "SELECT type,COALESCE(provider_id::text,'') FROM authentication_factors WHERE id=$1", ParseKey[Factor](factorID)).Scan(&factorType, &providerID); err != nil {
		return "", err
	}
	if slices.Contains([]string{"dingtalk", "feishu"}, factorType) {
		table := "dingtalk_applications"
		if factorType == "feishu" {
			table = "feishu_applications"
		}
		var enabled bool
		if err := tx.QueryRow(ctx, "SELECT enabled AND authorization_status='active' FROM "+table+" WHERE organization_id=$1 AND provider_id=$2 FOR SHARE", keyOf[Organization](organizationID), providerID).Scan(&enabled); err != nil {
			return "", storageError(err)
		}
		if !enabled {
			return "", ErrIneligible
		}
	}
	return binding, nil
}
