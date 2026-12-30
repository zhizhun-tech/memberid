package identity

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
)

// Compare only releases of the observed identity. Provider calls take place
// outside write transactions, so use database ordering across service clocks.
func directoryObservation(ctx context.Context, db queryer) (int64, error) {
	var order int64
	err := db.QueryRow(ctx, "SELECT nextval('authentication_order')").Scan(&order)
	return order, err
}

// Check again under the organization lock shared with binding revocation.
func checkDirectoryRelease(ctx context.Context, tx pgx.Tx, provider, subject string, order int64) error {
	var released bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM authentication_factors
 WHERE provider_id=$1 AND subject=$2 AND released_order >= $3)`, provider, subject, order).Scan(&released); err != nil {
		return err
	}
	if released {
		return ErrStaleVerification
	}
	return nil
}

type directoryBinding struct {
	actor  Principal
	member string
	result Binding
}

// BindDirectoryEmployee reuses an administrator's ordinary search
// selection. A selection identifies the employee but grants no access.
func (s *ManagementService) BindDirectoryEmployee(ctx context.Context, p Principal, org, member, kind, provider, selection string) (Binding, error) {
	if !p.management() {
		return Binding{}, ErrForbidden
	}
	if !ValidID(member, MemberKind) || !ValidID(org, OrganizationKind) || !validProviderID(provider) || selection == "" {
		return Binding{}, ErrInvalid
	}
	if err := authorizeAll(ctx, s.store.pool, p, directoryBindingsResource.require(actionCreate, org, member)); err != nil {
		return Binding{}, err
	}
	if _, err := s.MemberRecord(ctx, p, org, member); err != nil {
		return Binding{}, err
	}
	target := directoryBinding{actor: p, member: member}
	action := employeeAction{bind: &target}
	var err error
	switch kind {
	case "dingtalk":
		_, err = s.provisionSelectedEmployee(ctx, p, org, provider, selection, action)
	case "feishu":
		_, err = s.provisionFeishu(ctx, p, org, provider, selection, action)
	default:
		return Binding{}, ErrInvalid
	}
	if errors.Is(err, ErrStaleVerification) || errors.Is(err, errEmployeeChanged) {
		return Binding{}, ErrConflict
	}
	if err != nil {
		return Binding{}, err
	}
	return target.result, nil
}

// The provider has verified the selected employee and rechecked the source
// under the organization lock. A strict insert never transfers an active binding.
// The new binding is secondary, including when its Member has departed.
func (d *directoryBinding) attach(ctx context.Context, tx pgx.Tx, org, kind, provider, subject string, observed time.Time, employee *dingtalk.Member) error {
	if err := authorizeAll(ctx, tx, d.actor, directoryBindingsResource.require(actionCreate, org, d.member)); err != nil {
		return err
	}
	factor, err := ensureFactor(ctx, tx, kind, provider, subject)
	if err != nil {
		return err
	}
	b, err := insertBinding(ctx, tx, ParseKey[Organization](org), ParseKey[Member](d.member), factor)
	if err != nil {
		return err
	}
	if employee != nil {
		err = insertDingTalkIdentity(ctx, tx, d.member, org, provider, *employee, observed)
	} else {
		_, err = tx.Exec(ctx, `INSERT INTO feishu_memberships(binding_id,checked_at) VALUES($1,$2)`, b.ID, observed)
	}
	if err != nil {
		return storageError(err)
	}
	if err = writeEmployment(ctx, tx, b.ID, observed, false); err != nil {
		return err
	}
	d.result = b
	return managementEvent(ctx, tx, d.actor, org, d.member, "binding.create", map[string]string{"bindingId": b.ID, "providerId": provider}, nil)
}

// ManagementBinding exposes source identity metadata, never provider secrets,
// password verifiers, or a shared phone factor's contact value.
type ManagementBinding struct {
	Binding
	ProviderID       string `json:"providerId,omitempty"`
	ProviderName     string `json:"providerName,omitempty"`
	ClientID         string `json:"clientId,omitempty"`
	TenantID         string `json:"tenantId,omitempty"`
	ExternalSubject  string `json:"externalSubject,omitempty"`
	ExternalMemberID string `json:"externalMemberId,omitempty"`
}

func (store *Store) managementBindings(ctx context.Context, organizationID, memberID string) ([]ManagementBinding, error) {
	rows, err := store.pool.Query(ctx, `SELECT b.id::text,b.member_id,b.organization_id,b.authentication_factor_id,b.factor_type,b.status,b.created_at,b.revoked_at,
 CASE WHEN f.type IN ('feishu','dingtalk') THEN f.provider_id::text ELSE '' END,
 COALESCE(fa.display_name,da.display_name,''),COALESCE(fa.client_id,da.client_id,''),COALESCE(fa.tenant_key,da.corp_id,''),
 CASE WHEN f.type IN ('feishu','dingtalk') THEN f.subject ELSE '' END,COALESCE(di.external_member_id,'')
 FROM member_auth_factor_bindings b JOIN authentication_factors f ON f.id=b.authentication_factor_id
 LEFT JOIN feishu_applications fa ON f.type='feishu' AND fa.provider_id=f.provider_id AND fa.organization_id=b.organization_id
 LEFT JOIN dingtalk_applications da ON f.type='dingtalk' AND da.provider_id=f.provider_id AND da.organization_id=b.organization_id
 LEFT JOIN dingtalk_identities di ON b.status='active' AND f.type='dingtalk' AND di.member_id=b.member_id AND di.organization_id=b.organization_id AND di.provider_id=f.provider_id AND di.union_id=f.subject
 WHERE b.organization_id=$1 AND b.member_id=$2 AND (b.factor_type<>'password' OR EXISTS(SELECT 1 FROM password_credentials c WHERE c.authentication_factor_id=b.authentication_factor_id)) ORDER BY b.factor_type,f.provider_id,b.id`, ParseKey[Organization](organizationID), ParseKey[Member](memberID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []ManagementBinding{}
	for rows.Next() {
		var item ManagementBinding
		if err := rows.Scan(&item.ID, ScanKey[Member](&item.MemberID), ScanKey[Organization](&item.OrganizationID), ScanKey[Factor](&item.FactorID), &item.FactorType, &item.Status, &item.CreatedAt, &item.RevokedAt, &item.ProviderID, &item.ProviderName, &item.ClientID, &item.TenantID, &item.ExternalSubject, &item.ExternalMemberID); err != nil {
			return nil, err
		}
		item.CreatedAt = item.CreatedAt.UTC()
		items = append(items, item)
	}
	return items, rows.Err()
}
