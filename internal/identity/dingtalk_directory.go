package identity

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/directory"
)

type DingTalkDirectoryProvider interface {
	VerifyMember(context.Context, string, string, string, dingtalk.Subject, *directory.Fields) (dingtalk.Member, error)
}

type DingTalkDirectory struct {
	// Webhook selects HTTPS instead of Stream before starting any worker.
	Webhook      bool
	background   *directoryBudget
	events       *directoryBudget
	applications *DingTalkApplications
	provider     DingTalkDirectoryProvider
	now          func() time.Time
}

func NewDingTalkDirectory(applications *DingTalkApplications, provider DingTalkDirectoryProvider) (*DingTalkDirectory, error) {
	if applications == nil || provider == nil {
		return nil, ErrInvalid
	}
	return &DingTalkDirectory{applications: applications, provider: provider, now: time.Now, events: newDirectoryBudget(dingTalkPolicy)}, nil
}

type directorySnapshot struct {
	directoryEligibility
	confirmedAt                               time.Time
	employmentRevision, authorizationRevision int64
	departed, pending                         bool
}

// A background result can only apply to the same identity and uninterrupted eligibility.
type directoryEligibility struct {
	organizationRevision, memberRevision, applicationRevision, lastRevocationRevision                         int64
	authorizationStatus, providerID, bindingID, factorID, factorProviderID, factorStatus, unionID, employeeID string
	authoritative, manualBlocked, externalDeparture                                                           bool
}

func readDirectorySnapshot(ctx context.Context, database queryer, organizationID, memberID string) (directorySnapshot, error) {
	var value directorySnapshot
	var confirmedAt *time.Time
	err := database.QueryRow(ctx, `SELECT coalesce(b.employment_revision,0),coalesce(b.employment_departed,false),coalesce(i.pending_directory_check,false),o.lifecycle_revision,m.eligibility_revision,
 COALESCE(a.revision,0),COALESCE(a.authorization_revision,0),COALESCE(a.last_revocation_revision,0),COALESCE(CASE WHEN a.enabled THEN a.authorization_status ELSE 'disabled' END,''),COALESCE(a.provider_id::text,''),
 COALESCE(b.id::text,''),f.id,COALESCE(f.provider_id::text,''),COALESCE(f.status,''),COALESCE(i.union_id,''),COALESCE(i.external_member_id,''),coalesce(m.authority_binding_id=b.id,false),m.manual_block,m.external_departure,b.employment_confirmed_at
 FROM members m JOIN organizations o ON o.id=m.organization_id
 LEFT JOIN member_auth_factor_bindings b ON b.member_id=m.id AND b.factor_type='dingtalk' AND b.status='active'
 LEFT JOIN authentication_factors f ON f.id=b.authentication_factor_id
 LEFT JOIN dingtalk_applications a ON a.organization_id=o.id AND a.provider_id=f.provider_id
 LEFT JOIN dingtalk_identities i ON i.member_id=m.id AND i.organization_id=o.id AND i.provider_id=a.provider_id
 WHERE m.id=$1 AND o.id=$2 AND o.status='enabled'`, ParseKey[Member](memberID), ParseKey[Organization](organizationID)).Scan(
		&value.employmentRevision, &value.departed, &value.pending, &value.organizationRevision, &value.memberRevision, &value.applicationRevision, &value.authorizationRevision, &value.lastRevocationRevision, &value.authorizationStatus, &value.providerID,
		&value.bindingID, ScanOptionalKey[Factor](&value.factorID), &value.factorProviderID, &value.factorStatus, &value.unionID, &value.employeeID, &value.authoritative, &value.manualBlocked, &value.externalDeparture, &confirmedAt)
	if confirmedAt != nil {
		value.confirmedAt = confirmedAt.UTC()
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return value, ErrIneligible
	}
	return value, err
}
