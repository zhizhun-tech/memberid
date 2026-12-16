package identity

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

var (
	ErrSelfRevocation = fmt.Errorf("%w: administrators cannot revoke their own assignment", ErrForbidden)
	ErrImpactRequired = errors.New("review administrator access before confirming")
)

type AdministratorStatus struct {
	Available int      `json:"available"`
	Recovery  string   `json:"recovery"`
	Warnings  []string `json:"warnings"`
}

func recovery(platform bool) string {
	if platform {
		return "installation_operator"
	}
	return "platform_administrator"
}

const statusJoin = ` CROSS JOIN LATERAL (
 SELECT count(DISTINCT m.id) AS available, COALESCE(bool_or(f.type='password' AND m.authority_binding_id IS NULL),false) AS local_password,
 count(DISTINCT coalesce((SELECT ab.provider_id FROM member_auth_factor_bindings ab WHERE ab.id=m.authority_binding_id), f.provider_id))=1
 AND bool_and(m.authority_binding_id IS NOT NULL OR f.type IN ('dingtalk','feishu')) AS shared_provider` + eligibleBindings + `
 AND m.organization_id=organizations.id AND EXISTS(SELECT 1 FROM administrators a WHERE a.member_id=m.id)
 ) availability `

// AdministratorStatus is an advisory snapshot of distinct Members with usable bindings.
// A password works without an external provider or SMS service.
func (store *Store) AdministratorStatus(ctx context.Context, p Principal, org string) (AdministratorStatus, error) {
	if !p.installation() {
		return AdministratorStatus{}, ErrForbidden
	}
	if !ValidID(org, OrganizationKind) {
		return AdministratorStatus{}, ErrInvalid
	}
	var count int
	var password, shared bool
	err := store.pool.QueryRow(ctx, "SELECT available,local_password,shared_provider FROM organizations"+statusJoin+"WHERE id=$1", ParseKey[Organization](org)).Scan(&count, &password, &shared)
	if err != nil {
		return AdministratorStatus{}, storageError(err)
	}
	return administratorWarnings(org == store.systemOrganizationID, count, password, shared), nil
}

func (store *Store) readManagementOrganization(row pgx.Row, extra ...any) (Organization, error) {
	var count int
	var password, shared bool
	org, err := readOrganization(row, append([]any{&count, &password, &shared}, extra...)...)
	if err != nil {
		return org, err
	}
	status := administratorWarnings(org.ID == store.systemOrganizationID, count, password, shared)
	org.AdministratorStatus = &status
	return org, nil
}

func administratorWarnings(platform bool, count int, password, shared bool) AdministratorStatus {
	status := AdministratorStatus{Available: count, Recovery: recovery(platform)}
	status.Warnings = []string{}
	if status.Available == 0 {
		status.Warnings = append(status.Warnings, "no_administrator")
	} else if platform {
		if status.Available == 1 {
			status.Warnings = append(status.Warnings, "one_platform_administrator")
		}
		if shared {
			status.Warnings = append(status.Warnings, "shared_provider")
		}
		if !password {
			status.Warnings = append(status.Warnings, "no_local_password")
		}
	}
	return status
}

type AdministratorImpact struct {
	AffectedMembers         int    `json:"affectedMembers"`
	ManagedMembers          int    `json:"managedMembers,omitempty"`
	LosesOwnAccess          bool   `json:"losesOwnAccess"`
	LosesLastAdministrator  bool   `json:"losesLastAdministrator"`
	RemainingAdministrators int    `json:"remainingAdministrators"`
	Recovery                string `json:"recovery"`
	Confirmation            string `json:"confirmation,omitempty"`
}

func (i *AdministratorImpact) Error() string {
	data, _ := json.Marshal(i)
	return fmt.Sprintf("%s: %s (repeat with --confirm-impact %s)", ErrImpactRequired, data, i.Confirmation)
}
func (i *AdministratorImpact) Unwrap() error { return ErrImpactRequired }

// WithImpactConfirmation carries a concurrency check, never authority. Callers
// still need the same current permissions and recent authentication.
func (p Principal) WithImpactConfirmation(value string) Principal {
	p.impactConfirmation = value
	return p
}

type accessLoss struct {
	Action                   string
	Member, Factor, Provider string
	Revision                 int64
	Affected                 int
	Evidence                 string
}

// Compute the impact from eligible bindings, including the caller's current
// grant even when they can sign in again with another method. Fingerprint
// identities as well as counts so equal-size substitutions require review.
func (p Principal) accessImpact(ctx context.Context, db queryer, org string, loss accessLoss) (AdministratorImpact, error) {
	var before int
	var platform bool
	var bindings string
	i := AdministratorImpact{AffectedMembers: loss.Affected}
	authorityLoss := ""
	if currentFormat != source52 {
		authorityLoss = ` OR EXISTS (SELECT FROM member_auth_factor_bindings ab WHERE ab.id=m.authority_binding_id AND ab.provider_id=$4)`
	}
	err := db.QueryRow(ctx, `WITH admins AS (
 SELECT m.id,b.id AS binding, m.eligibility_revision,
 (SELECT extract(epoch FROM a.created_at) FROM administrators a WHERE a.member_id=m.id) AS assigned,
 CASE WHEN $2::uuid IS NOT NULL THEN m.id=$2 AND ($3::uuid IS NULL OR f.id=$3)
 WHEN $4::uuid IS NOT NULL THEN f.provider_id IS NOT DISTINCT FROM $4`+authorityLoss+`
 ELSE true END AS lost`+availableAdministratorBindings()+`
 ) SELECT count(DISTINCT id),count(DISTINCT id) FILTER (WHERE NOT lost),
 EXISTS(SELECT 1 FROM admins JOIN oidc_grants g ON g.binding_id=admins.binding WHERE lost AND g.id=$5),
 $1=system_organization_id(),
 coalesce(string_agg(binding::text || '/' || eligibility_revision || '/' || assigned,',' ORDER BY binding),'') FROM admins`,
		ParseKey[Organization](org), OptionalKey[Member](loss.Member), OptionalKey[Factor](loss.Factor), OptionalKey[Provider](loss.Provider), ParseRuntimeUUID(p.grantID)).
		Scan(&before, &i.RemainingAdministrators, &i.LosesOwnAccess, &platform, &bindings)
	if err != nil {
		return i, err
	}
	i.LosesLastAdministrator = before > 0 && i.RemainingAdministrators == 0
	i.Recovery = recovery(platform)
	actor, err := p.auditID()
	if err != nil {
		return i, err
	}
	data, err := json.Marshal([]any{actor, org, loss, i, bindings})
	if err != nil {
		return i, err
	}
	i.Confirmation = fmt.Sprintf("%x", sha256.Sum256(data))
	return i, nil
}

func (p *Principal) confirmImpact(i AdministratorImpact, bulk bool) error {
	if !bulk && !i.LosesOwnAccess && !i.LosesLastAdministrator && p.impactConfirmation == "" {
		return nil
	}
	if i.Confirmation != p.impactConfirmation {
		return &i
	}
	i.Confirmation = ""
	p.reviewedImpact = &i
	return nil
}

func (p *Principal) reviewMemberLoss(ctx context.Context, tx pgx.Tx, org string, loss accessLoss) error {
	loss.Affected = 1
	impact, err := p.accessImpact(ctx, tx, org, loss)
	if err != nil {
		return err
	}
	return p.confirmImpact(impact, false)
}
