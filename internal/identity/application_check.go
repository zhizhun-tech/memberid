package identity

import (
	"context"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

type ApplicationCheck struct {
	Application   AdmissionEntry                  `json:"application"`
	Organization  AdmissionEntry                  `json:"organization"`
	CheckedAt     time.Time                       `json:"checkedAt"`
	Owner         bool                            `json:"owner"`
	Enabled       bool                            `json:"enabled"`
	Allowed       bool                            `json:"allowed"`
	Admission     string                          `json:"admission"`
	Methods       []string                        `json:"methods"`
	Blockers      []string                        `json:"blockers"`
	Uncertain     []string                        `json:"uncertain"`
	Username      string                          `json:"username,omitempty"`
	ConsentPolicy string                          `json:"consentPolicy,omitempty"`
	Permissions   *Page[ApplicationPermissionSet] `json:"permissions,omitempty"`
}

// Only owner and enrolled interactive registrations appear in admission_uses.
// Project the presence of protocol settings, never another organization's
// destinations, templates, provider identities or Member list.
const applicationConfiguration = `SELECT transaction_timestamp(),o.display_name,o.status='enabled',
 u.protocol,u.display_name,u.enabled,u.allowed,coalesce(c.owner_organization_id,s.organization_id)=$1,
 CASE WHEN a.selected IS NOT TRUE THEN 'all'
 WHEN EXISTS(SELECT FROM admission_paths WHERE organization_id=$1 AND client_id=$2) THEN 'selected' ELSE 'empty' END,
 CASE WHEN s.id IS NULL THEN ''
 WHEN (s.data->>'allowMissingUsername')::boolean THEN 'optional'
 WHEN t.template IS NULL OR t.template='' THEN 'missing' ELSE 'required' END,
 CASE WHEN u.protocol='oidc' THEN coalesce(c.registration->'redirect_uris'->>0,'')<>''
 ELSE s.entity_id<>'' AND coalesce(s.data->>'acsUrl','')<>'' END,
 CASE WHEN u.protocol='oidc' THEN o.api_consent_policy ELSE '' END
 FROM admission_uses u JOIN organizations o ON o.id=u.organization_id
 LEFT JOIN oidc_clients c ON c.client_id=u.client_id
 LEFT JOIN saml_service_providers s ON s.id=u.client_id
 LEFT JOIN saml_username_templates t ON t.service_provider_id=s.id AND t.organization_id=$1
 LEFT JOIN member_admissions a ON a.organization_id=$1 AND a.client_id=u.client_id
 WHERE u.organization_id=$1 AND u.client_id=$2`

func (s *ManagementService) CheckApplication(ctx context.Context, principal Principal, org, client, after string) (ApplicationCheck, error) {
	if principal.kind != memberPrincipal {
		return ApplicationCheck{}, ErrForbidden
	}
	if !ValidID(org, OrganizationKind) || !ValidID(client, ApplicationKind) || after != "" && !ValidID(after, APIResourceKind) {
		return ApplicationCheck{}, ErrInvalid
	}
	v := ApplicationCheck{Methods: []string{}, Blockers: []string{}, Uncertain: []string{}}
	v.Application.ID = client
	v.Organization.ID = org
	err := pgx.BeginTxFunc(ctx, s.store.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		if err := authorizeAll(ctx, tx, principal, providersResource.require(actionList, org),
			membersResource.require(actionList, org), groupsResource.require(actionList, org),
			organizationOIDCClientsResource.require(actionList, org), samlServiceProvidersResource.require(actionList, org)); err != nil {
			return err
		}
		var active, registered bool
		err := tx.QueryRow(ctx, applicationConfiguration, org, client).Scan(
			&v.CheckedAt, &v.Organization.DisplayName, &active, &v.Application.Protocol, &v.Application.DisplayName,
			&v.Enabled, &v.Allowed, &v.Owner, &v.Admission, &v.Username, &registered, &v.ConsentPolicy)
		if err != nil {
			return storageError(err)
		}
		saml := v.Application.Protocol == "saml"
		if saml && after != "" {
			return ErrInvalid
		}
		if !active {
			v.Blockers = append(v.Blockers, "organizationDisabled")
		}
		if !v.Enabled {
			v.Blockers = append(v.Blockers, "applicationDisabled")
		}
		if !v.Allowed {
			v.Blockers = append(v.Blockers, "organizationPolicy")
		}
		if !registered {
			v.Blockers = append(v.Blockers, "missingRegistration")
		}
		if v.Admission == "empty" {
			v.Blockers = append(v.Blockers, "emptyAdmission")
		}
		if v.Username == "missing" {
			v.Blockers = append(v.Blockers, "missingMapping")
		}
		policy, _, _, err := readAuthenticationPolicy(ctx, tx, saml, org, client, false)
		if err != nil {
			return err
		}
		if err := v.checkMethods(ctx, tx, policy); err != nil {
			return err
		}
		v.Uncertain = append(v.Uncertain, "memberEligibility", "liveIntegration")
		if saml {
			return nil
		}
		// Local sign-in policy remains reviewable when API approval
		// details are unavailable to the consuming organization.
		if !v.Allowed || !active {
			v.Uncertain = append(v.Uncertain, "apiApprovals")
			return nil
		}
		v.Permissions = &Page[ApplicationPermissionSet]{Items: []ApplicationPermissionSet{}}
		return readApplicationPermissions(ctx, tx, principal, org, client, after, v.Permissions)
	})
	if err != nil {
		return ApplicationCheck{}, err
	}
	return v, nil
}

func (v *ApplicationCheck) checkMethods(ctx context.Context, tx pgx.Tx, policy AuthenticationPolicy) error {
	var dingTalk, feishu []string
	err := tx.QueryRow(ctx, `SELECT
 ARRAY(SELECT provider_id FROM dingtalk_applications WHERE organization_id=$1 AND enabled AND authorization_status='active'),
 ARRAY(SELECT provider_id FROM feishu_applications WHERE organization_id=$1 AND enabled AND authorization_status='active')`, v.Organization.ID).Scan(&dingTalk, &feishu)
	if err != nil {
		return storageError(err)
	}
	for _, method := range allMethods() {
		ids := []string{""}
		switch method {
		case "dingtalk":
			ids = dingTalk
		case "feishu":
			ids = feishu
		}
		if slices.ContainsFunc(ids, func(id string) bool { return policy.Allows(method, id) }) {
			v.Methods = append(v.Methods, method)
			if method == "phone" {
				v.Uncertain = append(v.Uncertain, "smsDelivery")
			}
			if method == "dingtalk" || method == "feishu" {
				v.Uncertain = append(v.Uncertain, method)
			}
		}
	}
	if len(v.Methods) == 0 {
		v.Blockers = append(v.Blockers, "noMethod")
	}
	return nil
}
