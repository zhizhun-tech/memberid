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
	VerifyMember(context.Context, string, string, string, string, *directory.Username) (dingtalk.Member, error)
}

type DingTalkDirectory struct {
	background   *directoryBudget
	applications *DingTalkApplications
	provider     DingTalkDirectoryProvider
	now          func() time.Time
}

func NewDingTalkDirectory(applications *DingTalkApplications, provider DingTalkDirectoryProvider) (*DingTalkDirectory, error) {
	if applications == nil || provider == nil {
		return nil, ErrInvalid
	}
	return &DingTalkDirectory{applications: applications, provider: provider, now: time.Now}, nil
}

type directorySnapshot struct {
	directoryEligibility
	employmentRevision, authorizationRevision int64
}

// Observations order writes. Issuance depends on the identity and its uninterrupted eligibility.
type directoryEligibility struct {
	organizationRevision, memberRevision, applicationRevision, lastRevocationRevision                         int64
	authorizationStatus, providerID, bindingID, factorID, factorProviderID, factorStatus, unionID, employeeID string
	authoritative, manualBlocked, externalDeparture                                                           bool
}

func readDirectorySnapshot(ctx context.Context, database queryer, organizationID, memberID string) (directorySnapshot, error) {
	var value directorySnapshot
	err := database.QueryRow(ctx, `SELECT coalesce(b.employment_revision,0),o.lifecycle_revision,m.eligibility_revision,
 COALESCE(a.revision,0),COALESCE(a.authorization_revision,0),COALESCE(a.last_revocation_revision,0),COALESCE(CASE WHEN a.enabled THEN a.authorization_status ELSE 'disabled' END,''),COALESCE(a.provider_id::text,''),
 COALESCE(b.id::text,''),f.id,COALESCE(f.provider_id::text,''),COALESCE(f.status,''),COALESCE(i.union_id,''),COALESCE(i.external_member_id,''),coalesce(m.authority_binding_id=b.id,false),m.manual_block,m.external_departure
 FROM members m JOIN organizations o ON o.id=m.organization_id
 LEFT JOIN member_auth_factor_bindings b ON b.member_id=m.id AND b.factor_type='dingtalk' AND b.status='active'
 LEFT JOIN authentication_factors f ON f.id=b.authentication_factor_id
 LEFT JOIN dingtalk_applications a ON a.organization_id=o.id AND a.provider_id=f.provider_id
 LEFT JOIN dingtalk_identities i ON i.member_id=m.id AND i.organization_id=o.id AND i.provider_id=a.provider_id
 WHERE m.id=$1 AND o.id=$2 AND o.status='enabled'`, ParseKey[Member](memberID), ParseKey[Organization](organizationID)).Scan(
		&value.employmentRevision, &value.organizationRevision, &value.memberRevision, &value.applicationRevision, &value.authorizationRevision, &value.lastRevocationRevision, &value.authorizationStatus, &value.providerID,
		&value.bindingID, ScanOptionalKey[Factor](&value.factorID), &value.factorProviderID, &value.factorStatus, &value.unionID, &value.employeeID, &value.authoritative, &value.manualBlocked, &value.externalDeparture)
	if errors.Is(err, pgx.ErrNoRows) {
		return value, ErrIneligible
	}
	return value, err
}

// DingTalkDirectoryObservation is short-lived local evidence, not a serializable credential.
// Validate must run in the transaction that issues the tokens it protects.
type DingTalkDirectoryObservation struct {
	directory                *DingTalkDirectory
	organizationID, memberID string
	factorType               string
	eligibility              directoryEligibility
	observedAt               time.Time
}

// Observe performs provider I/O before the token transaction. An outage
// preserves stored evidence. Final issuance still checks its age.
func (directory *DingTalkDirectory) Observe(ctx context.Context, organizationID, memberID, factorType string) (*DingTalkDirectoryObservation, error) {
	if !ValidID(organizationID, OrganizationKind) || !ValidID(memberID, MemberKind) || !validFactorType(factorType) {
		return nil, ErrInvalid
	}
	snapshot, err := readDirectorySnapshot(ctx, directory.applications.store.pool, organizationID, memberID)
	if err != nil {
		return nil, err
	}
	if snapshot.manualBlocked || snapshot.externalDeparture {
		return nil, ErrIneligible
	}
	observation := &DingTalkDirectoryObservation{directory, organizationID, memberID, factorType, snapshot.directoryEligibility, directory.now()}
	if !snapshot.authoritative && factorType != "dingtalk" {
		return observation, nil
	}
	if snapshot.authorizationStatus == "revoked" || snapshot.authorizationStatus == "disabled" {
		if factorType == "dingtalk" {
			return nil, ErrIneligible
		}
		return observation, nil
	}
	if snapshot.bindingID == "" || snapshot.unionID == "" && snapshot.employeeID == "" {
		if factorType == "dingtalk" {
			return nil, ErrIneligible
		}
		return observation, nil
	}
	if snapshot.authorizationStatus != "active" || snapshot.providerID != snapshot.factorProviderID || snapshot.unionID == "" || snapshot.employeeID == "" {
		return nil, ErrIneligible
	}
	app, err := directory.applications.loadSource(ctx, organizationID, snapshot.providerID)
	if errors.Is(err, ErrProviderConfiguration) && factorType == "phone" {
		return observation, nil
	}
	if err != nil {
		return nil, err
	}
	if app.Revision != snapshot.applicationRevision || app.lastRevocationRevision != snapshot.lastRevocationRevision || app.ProviderID != snapshot.providerID {
		return nil, ErrConflict
	}
	timeout, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	member, err := directory.provider.VerifyMember(timeout, app.CorpID, app.ClientID, app.Secret, snapshot.unionID, nil)
	if errors.Is(err, dingtalk.ErrAuthorizationDenied) {
		if _, err := directory.applications.recordAuthorization(ctx, app.DingTalkApplication, snapshot.organizationRevision, "revoked"); err != nil {
			return nil, err
		}
		if factorType == "dingtalk" {
			return nil, ErrIneligible
		}
		observation.observedAt = directory.now()
		return observation, nil
	}
	if errors.Is(err, dingtalk.ErrNotMember) {
		if err := directory.persistObservation(ctx, app, memberID, snapshot, member, true); err != nil {
			return nil, err
		}
		return nil, ErrIneligible
	}
	if errors.Is(err, dingtalk.ErrIdentityConflict) {
		return nil, ErrIneligible
	}
	if err != nil {
		if snapshot.authoritative {
			return observation, nil
		}
		return nil, ErrProviderUnavailable
	}
	if member.UnionID != snapshot.unionID || member.UserID != snapshot.employeeID {
		return nil, ErrConflict
	}
	if err := directory.persistObservation(ctx, app, memberID, snapshot, member, false); err != nil {
		return nil, err
	}
	observation.observedAt = directory.now()
	return observation, nil
}

func (observation *DingTalkDirectoryObservation) Validate(ctx context.Context, database queryer) error {
	if observation == nil || observation.directory == nil || observation.observedAt.After(observation.directory.now()) || !observation.observedAt.Add(time.Minute).After(observation.directory.now()) {
		return ErrIneligible
	}
	// Event acceptance takes the same organization's exclusive lock. Keep this
	// shared lock until the caller commits token issuance, so departure and
	// issuance have a definite order even after snapshot validation.
	var organizationID string
	if err := database.QueryRow(ctx, "SELECT id FROM organizations WHERE id=$1 FOR SHARE", keyOf[Organization](observation.organizationID)).Scan(ScanKey[Organization](&organizationID)); err != nil {
		return storageError(err)
	}
	current, err := readDirectorySnapshot(ctx, database, observation.organizationID, observation.memberID)
	if err != nil {
		return err
	}
	if current.manualBlocked || current.externalDeparture {
		return ErrIneligible
	}
	if (current.authorizationStatus == "revoked" || current.authorizationStatus == "disabled") && observation.factorType != "dingtalk" &&
		current.organizationRevision == observation.eligibility.organizationRevision &&
		current.memberRevision == observation.eligibility.memberRevision {
		return nil
	}
	if current.directoryEligibility != observation.eligibility {
		return ErrConflict
	}
	return nil
}
