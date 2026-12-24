package identity

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

type ServiceRoute struct {
	ClientID     string              `json:"clientId"`
	ClientName   string              `json:"clientName"`
	ControllerID string              `json:"controllerId"`
	BindingID    string              `json:"bindingId,omitempty"`
	Enabled      bool                `json:"enabled"`
	Credential   string              `json:"credential"`
	Permissions  []ServicePermission `json:"permissions"`
}

type ServiceIssuance struct {
	ID                 string     `json:"id"`
	ClientID           string     `json:"clientId"`
	BindingID          string     `json:"bindingId,omitempty"`
	ResourceID         string     `json:"resourceId"`
	Permissions        []string   `json:"permissions"`
	MemberID           string     `json:"memberId,omitempty"`
	InitiatingClientID string     `json:"initiatingClientId,omitempty"`
	SourceID           string     `json:"sourceId,omitempty"`
	DelegationID       string     `json:"delegationId,omitempty"`
	PolicyID           string     `json:"policyId,omitempty"`
	Presentation       string     `json:"presentation,omitempty"`
	KeyID              string     `json:"keyId,omitempty"`
	DecisionIDs        []string   `json:"decisionIds,omitempty"`
	IssuedAt           time.Time  `json:"issuedAt"`
	ExpiresAt          time.Time  `json:"expiresAt"`
	RevokedAt          *time.Time `json:"revokedAt,omitempty"`
}

type ServiceActivity struct {
	OrganizationID string            `json:"organizationId"`
	SubjectID      string            `json:"subjectId"`
	Kind           string            `json:"kind"`
	DisplayName    string            `json:"displayName"`
	Status         string            `json:"status"`
	Routes         []ServiceRoute    `json:"routes"`
	Recent         []ServiceIssuance `json:"recent"`
	Review         string            `json:"review"`
}

// Scope both the subject lookup and all associated activity to the consumer.
// A registration controller cannot enumerate its customers through this read.
func (s *ManagementService) ServiceActivity(ctx context.Context, p Principal, org, id string) (ServiceActivity, error) {
	var r ServiceActivity
	if p.kind != memberPrincipal {
		return r, ErrForbidden
	}
	err := pgx.BeginTxFunc(ctx, s.store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := authorizeAll(ctx, tx, p, serviceAccessResource.require(actionGet, org, id)); err != nil {
			return err
		}
		var err error
		r, err = readServiceImpact(ctx, tx, org, id)
		if err != nil {
			return err
		}
		// Issuance is historical evidence. Only introspection decides current access.
		return tx.QueryRow(ctx, `SELECT coalesce(jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
 'id',id,'clientId',client_id,'bindingId',binding_id,'resourceId',resource_id,'permissions',permissions,
 'memberId',member_id,'initiatingClientId',initiating_client_id,'sourceId',source_id,'delegationId',delegation_id,
 'policyId',continuing_policy_id,'presentation',decisions->>'presentation','keyId',key_id,'decisionIds',decisions->'grants',
 'issuedAt',issued_at,'expiresAt',expires_at,'revokedAt',revoked_at)) ORDER BY issued_at DESC,id),'[]')
 FROM (SELECT * FROM service_tokens WHERE organization_id=$1 AND actor_id=$2 ORDER BY issued_at DESC,id LIMIT 20) t`,
			ParseKey[Organization](org), ParseRuntimeUUID(id)).Scan(&r.Recent)
	})
	return r, err
}

func checkServiceImpact(ctx context.Context, tx pgx.Tx, org, id string, expected *string) error {
	if expected == nil {
		return nil
	}
	current, err := readServiceImpact(ctx, tx, org, id)
	if err != nil {
		return err
	}
	if current.Review != *expected {
		return ErrConflict
	}
	return nil
}

func readServiceImpact(ctx context.Context, tx pgx.Tx, org, id string) (ServiceActivity, error) {
	r := ServiceActivity{OrganizationID: org, SubjectID: id}
	owner, subject := ParseKey[Organization](org), ParseRuntimeUUID(id)
	if !subject.Valid {
		return r, ErrInvalid
	}
	var generation string
	err := tx.QueryRow(ctx, `WITH subject AS (
 SELECT 'serviceAccount' AS kind, display_name,status,revision FROM service_accounts WHERE organization_id=$1 AND id=$2
 UNION ALL SELECT 'applicationIdentity',c.display_name,CASE WHEN i.service_enabled THEN 'active' ELSE 'disabled' END,i.service_revision
 FROM management_application_identities i JOIN oidc_clients c ON c.client_id=i.client_id WHERE i.organization_id=$1 AND i.id=$2
 ), paths AS (
 SELECT a.client_id,a.display_name AS name,a.organization_id AS controller,NULL::uuid AS binding,
 a.status='active' AND a.client_status='active' AS enabled,a.client_revision AS version,true AS direct
 FROM service_accounts a WHERE a.organization_id=$1 AND a.id=$2 AND a.client_id IS NOT NULL
 UNION ALL
 SELECT c.client_id,c.display_name,c.owner_organization_id,b.id,
 coalesce(b.trusted,i.service_enabled) AND c.enabled AND o.status='enabled' AND (c.published OR o.id=$1)
 AND c.registration @> '{"clientCredentials":true}',coalesce(b.revision,i.service_revision),false
 FROM management_application_identities i JOIN oidc_clients c ON c.client_id=i.client_id
 JOIN organizations o ON o.id=c.owner_organization_id
 LEFT JOIN service_trust_bindings b ON b.identity_id=i.id AND b.account_id=$2
 WHERE i.organization_id=$1 AND (i.id=$2 OR b.id IS NOT NULL)
 ), routes AS (
 SELECT p.*,CASE WHEN EXISTS(SELECT FROM service_keys k WHERE k.client_id=p.client_id AND `+activeServiceKey+`) THEN 'key'
 WHEN EXISTS(SELECT FROM service_keys k WHERE k.client_id=p.client_id) THEN 'expired'
 WHEN direct THEN 'missing' ELSE 'secret' END AS credential FROM paths p
 )
 SELECT s.kind,s.display_name,s.status,
 jsonb_build_array(s.revision,o.lifecycle_revision,(SELECT jsonb_agg(version ORDER BY client_id) FROM routes))::text,
 coalesce((SELECT jsonb_agg(jsonb_build_object('clientId',client_id,'clientName',name,'controllerId',controller,
 'bindingId',binding,'enabled',enabled AND o.status='enabled' AND s.status='active','credential',credential)
 ORDER BY client_id) FROM routes),'[]') FROM subject s CROSS JOIN organizations o WHERE o.id=$1`,
		owner, subject).Scan(&r.Kind, &r.DisplayName, &r.Status, &generation, &r.Routes)
	if err != nil {
		return r, storageError(err)
	}
	var changes []string
	for i, p := range r.Routes {
		permissions, version, err := serviceAccessImpact(ctx, tx, org, p.ClientID, id)
		if err != nil {
			return r, err
		}
		changes = append(changes, version)
		r.Routes[i].Permissions = permissions
	}
	r.Review = reviewKey("service impact", r, generation, changes)
	return r, nil
}
