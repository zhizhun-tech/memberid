package identity

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type SignInFilter struct {
	Query, Result, After, ApplicationID string
	IncludeAccess                       bool
	ResourceAfter                       string
}
type SignInCheck struct {
	Member      AdmissionEntry           `json:"member"`
	Application AdmissionEntry           `json:"application"`
	CheckedAt   time.Time                `json:"checkedAt"`
	Result      string                   `json:"result"`
	Blockers    []string                 `json:"blockers"`
	Uncertain   []string                 `json:"uncertain"`
	Owner       bool                     `json:"owner"`
	Admission   AdmissionMatch           `json:"admission"`
	Methods     []SignInMethod           `json:"methods"`
	Username    string                   `json:"username,omitempty"`
	Optional    bool                     `json:"optional,omitempty"`
	Access      *MemberApplicationAccess `json:"access,omitempty"`
}
type SignInMethod struct {
	Method      string     `json:"method"`
	ProviderID  string     `json:"providerId,omitempty"`
	DisplayName string     `json:"displayName,omitempty"`
	Authority   bool       `json:"authority"`
	ConfirmedAt *time.Time `json:"confirmedAt,omitempty"`
	Reasons     []string   `json:"reasons"`
}
type signInMember struct {
	entry                       AdmissionEntry
	checked                     time.Time
	disabled, blocked, departed bool
	username                    string
	methods                     []SignInMethod
}
type signInApplication struct {
	entry                             AdmissionEntry
	enabled, allowed, owner, optional bool
	template                          string
	admission                         AdmissionMatch
	policy                            AuthenticationPolicy
}

func readSignInMember(ctx context.Context, tx pgx.Tx, org, member string) (signInMember, error) {
	var m signInMember
	m.entry.ID = member
	err := tx.QueryRow(ctx, `SELECT m.display_name,transaction_timestamp(),o.status<>'enabled',m.manual_block,m.external_departure,
 coalesce((SELECT f.subject`+memberLoginBinding+`),'') FROM members m JOIN organizations o ON o.id=m.organization_id
 WHERE m.organization_id=$1 AND m.id=$2`, org, member).Scan(&m.entry.DisplayName, &m.checked, &m.disabled, &m.blocked, &m.departed, &m.username)
	if err != nil {
		return m, storageError(err)
	}
	rows, err := tx.Query(ctx, `SELECT f.type,coalesce(f.provider_id::text,''),coalesce(c.display_name,''),coalesce(m.authority_binding_id=b.id,false),
 b.employment_confirmed_at,b.status='active',f.status='active',b.employment_departed,
 coalesce(c.enabled,false),coalesce(c.authorization_status='active',false),coalesce(fm.waiting,''),
 employment_current(b.employment_confirmed_at,transaction_timestamp()),pc.authentication_factor_id IS NOT NULL
 FROM member_auth_factor_bindings b JOIN members m ON m.id=b.member_id
 JOIN authentication_factors f ON f.id=b.authentication_factor_id
 LEFT JOIN lifecycle_connections c ON c.provider_id=b.provider_id AND c.organization_id=b.organization_id
 LEFT JOIN feishu_memberships fm ON fm.binding_id=b.id
 LEFT JOIN password_credentials pc ON pc.authentication_factor_id=f.id AND f.organization_id=b.organization_id
 WHERE b.organization_id=$1 AND b.member_id=$2 ORDER BY f.type,b.id`, org, member)
	if err != nil {
		return m, err
	}
	defer rows.Close()
	for rows.Next() {
		var v SignInMethod
		var active, enabled, departed, source, authorized, current, password bool
		var waiting string
		if err := rows.Scan(&v.Method, &v.ProviderID, &v.DisplayName, &v.Authority, &v.ConfirmedAt, &active, &enabled, &departed, &source, &authorized, &waiting, &current, &password); err != nil {
			return m, err
		}
		if !active {
			v.Reasons = append(v.Reasons, "revoked")
		}
		if !enabled {
			v.Reasons = append(v.Reasons, "factorDisabled")
		}
		if v.Method == "password" && !password {
			v.Reasons = append(v.Reasons, "missingPassword")
		}
		if v.ProviderID != "" {
			if !source {
				v.Reasons = append(v.Reasons, "sourceDisabled")
			} else if !authorized {
				v.Reasons = append(v.Reasons, "sourceUnauthorized")
			}
			switch {
			case departed:
				v.Reasons = append(v.Reasons, "departed")
			case waiting != "":
				v.Reasons = append(v.Reasons, waiting)
			case v.ConfirmedAt == nil:
				v.Reasons = append(v.Reasons, "unverified")
			case !current && v.Authority:
				v.Reasons = append(v.Reasons, "expired")
			}
		}
		m.methods = append(m.methods, v)
	}
	return m, rows.Err()
}

func evaluateSignIn(m signInMember, a signInApplication) SignInCheck {
	r := SignInCheck{Member: m.entry, Application: a.entry, CheckedAt: m.checked, Owner: a.owner, Admission: a.admission,
		Blockers: []string{}, Uncertain: []string{}, Methods: []SignInMethod{}}
	if m.disabled {
		r.Blockers = append(r.Blockers, "organizationDisabled")
	}
	if m.blocked {
		r.Blockers = append(r.Blockers, "manualBlock")
	}
	if m.departed {
		r.Blockers = append(r.Blockers, "memberDeparted")
	}
	if !a.enabled {
		r.Blockers = append(r.Blockers, "applicationDisabled")
	}
	if !a.allowed {
		r.Blockers = append(r.Blockers, "organizationPolicy")
	}
	if a.admission.Mode == "selected" && !a.admission.Direct && len(a.admission.Groups) == 0 {
		r.Blockers = append(r.Blockers, "notAdmitted")
	}
	if a.entry.Protocol == "saml" {
		_, reason := resolveSAMLUsername(a.template, m.username)
		r.Username = reason
		r.Optional = a.optional
		if reason == "" {
			r.Username = "mapped"
		} else if !a.optional {
			r.Blockers = append(r.Blockers, reason)
		}
	}
	possible, usable := false, false
	for _, method := range m.methods {
		v := method
		v.Reasons = append([]string{}, method.Reasons...)
		known, unknown := false, false
		for _, reason := range method.Reasons {
			if reason == "unverified" {
				unknown = true
				if method.Authority {
					r.Uncertain = append(r.Uncertain, "employmentUnknown")
				}
			} else {
				known = true
				// A connection's sign-in authorization only affects its own method.
				if method.Authority && reason != "sourceUnauthorized" {
					r.Blockers = append(r.Blockers, reason)
				}
			}
		}
		if !a.policy.Allows(v.Method, v.ProviderID) {
			known = true
			v.Reasons = append(v.Reasons, "disallowed")
		}
		if !known {
			possible = true
			if !unknown {
				usable = true
			}
		}
		r.Methods = append(r.Methods, v)
	}
	if !possible {
		r.Blockers = append(r.Blockers, "noMethod")
	} else if !usable {
		r.Uncertain = append(r.Uncertain, "methodUnknown")
	}
	switch {
	case len(r.Blockers) > 0:
		r.Result = "blocked"
	case len(r.Uncertain) > 0:
		r.Result = "undetermined"
	default:
		r.Result = "clear"
	}
	return r
}

// The admission view restricts results to interactive owner and enrolled uses.
// Read just this organization's policy, template and admission paths. Stream
// matches in UUID order so filtering needs no extra queries or stored results.
const signInUses = `SELECT u.client_id::text,u.protocol,u.display_name,u.enabled,u.allowed,
 coalesce(c.owner_organization_id,s.organization_id)=$1,coalesce((s.data->>'allowMissingUsername')::boolean,false),coalesce(t.template,''),
 CASE WHEN a.selected THEN 'selected' ELSE 'all' END,
 EXISTS(SELECT FROM admission_members am WHERE am.organization_id=$1 AND am.client_id=u.client_id AND am.member_id=$2),
 coalesce((SELECT jsonb_agg(jsonb_build_object('id',g.id,'displayName',g.display_name) ORDER BY g.id)
 FROM admission_paths p JOIN member_groups g ON g.organization_id=p.organization_id AND g.id=p.group_id
 WHERE p.organization_id=$1 AND p.client_id=u.client_id AND p.member_id=$2),'[]'),
 coalesce(c.authentication_policy,s.authentication_policy)->'publisherMethods',
 CASE WHEN c.owner_organization_id=$1 THEN c.authentication_policy WHEN s.organization_id=$1 THEN s.authentication_policy
 WHEN u.protocol='oidc' THEN oe.authentication_policy ELSE se.authentication_policy END
 FROM admission_uses u
 LEFT JOIN oidc_clients c ON c.client_id=u.client_id
 LEFT JOIN saml_service_providers s ON s.id=u.client_id
 LEFT JOIN oidc_application_enablements oe ON oe.client_id=c.client_id AND oe.organization_id=$1
 LEFT JOIN saml_application_enablements se ON se.service_provider_id=s.id AND se.organization_id=$1
 LEFT JOIN saml_username_templates t ON t.service_provider_id=s.id AND t.organization_id=$1
 LEFT JOIN member_admissions a ON a.organization_id=$1 AND a.client_id=u.client_id
 WHERE u.organization_id=$1 AND ($3::uuid IS NULL OR u.client_id>$3) AND ($4::uuid IS NULL OR u.client_id=$4)
 AND (strpos(lower(u.display_name),lower($5))>0 OR u.client_id::text=$5)
 ORDER BY u.client_id`

func (s *ManagementService) SignInChecks(ctx context.Context, p Principal, org, member string, f SignInFilter) (Page[SignInCheck], error) {
	page := Page[SignInCheck]{Items: []SignInCheck{}}
	if !p.management() {
		return page, ErrForbidden
	}
	if f.IncludeAccess && p.kind != memberPrincipal {
		return page, ErrForbidden
	}
	if f.IncludeAccess && f.ApplicationID == "" || f.ResourceAfter != "" && (!f.IncludeAccess || !ParseKey[APIResource](f.ResourceAfter).Valid()) {
		return page, ErrInvalid
	}
	if !ValidID(org, OrganizationKind) || !ValidID(member, MemberKind) || f.Query != "" && !validText(f.Query, 128) || f.After != "" && !ValidID(f.After, ApplicationKind) || f.ApplicationID != "" && !ValidID(f.ApplicationID, ApplicationKind) {
		return page, ErrInvalid
	}
	switch f.Result {
	case "", "clear", "blocked", "undetermined":
	default:
		return page, ErrInvalid
	}
	err := pgx.BeginTxFunc(ctx, s.store.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		if err := authorizeAll(ctx, tx, p, memberResource.require(actionGet, org, member), memberLifecycleResource.require(actionGet, org, member), bindingsResource.require(actionList, org, member), providersResource.require(actionList, org), groupsResource.require(actionList, org), organizationOIDCClientsResource.require(actionList, org), samlServiceProvidersResource.require(actionList, org)); err != nil {
			return err
		}
		m, err := readSignInMember(ctx, tx, org, member)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, signInUses, org, member, OptionalKey[OIDCApplication](f.After), OptionalKey[OIDCApplication](f.ApplicationID), strings.TrimSpace(f.Query))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a signInApplication
			var published []string
			var local *AuthenticationPolicy
			if err := rows.Scan(&a.entry.ID, &a.entry.Protocol, &a.entry.DisplayName, &a.enabled, &a.allowed, &a.owner, &a.optional, &a.template, &a.admission.Mode, &a.admission.Direct, &a.admission.Groups, &published, &local); err != nil {
				return err
			}
			a.policy = effectiveAuthentication(local, published)
			check := evaluateSignIn(m, a)
			if f.Result != "" && check.Result != f.Result {
				continue
			}
			if len(page.Items) == 20 {
				page.NextAfter = page.Items[len(page.Items)-1].Application.ID
				break
			}
			page.Items = append(page.Items, check)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if f.IncludeAccess && len(page.Items) == 1 && page.Items[0].Application.Protocol == "oidc" {
			page.Items[0].Access, err = memberApplicationAccess(ctx, tx, p, org, member, f.ApplicationID, f.ResourceAfter)
			return err
		}
		return nil
	})
	if err != nil {
		return Page[SignInCheck]{}, err
	}
	return page, nil
}
