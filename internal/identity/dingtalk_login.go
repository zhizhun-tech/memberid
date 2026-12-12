package identity

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
)

type DingTalkLoginProvider interface {
	Login(context.Context, string, string, string, string) (dingtalk.Member, error)
}

// DingTalkLoginContext binds an attempt to current policy revisions; it is not authentication evidence.
type DingTalkLoginContext struct {
	OrganizationID        string `json:"organizationId"`
	ProviderID            string `json:"providerId"`
	ApplicationRevision   int64  `json:"applicationRevision"`
	AuthorizationRevision int64  `json:"authorizationRevision"`
	OrganizationRevision  int64  `json:"organizationRevision"`
}

func (app DingTalkApplication) LoginContext() DingTalkLoginContext {
	return DingTalkLoginContext{app.OrganizationID, app.ProviderID, app.Revision, app.AuthorizationRevision, app.organizationRevision}
}

type DingTalkVerifier struct {
	applications *DingTalkApplications
	provider     DingTalkLoginProvider
	now          func() time.Time
}

// DingTalkLoginProof can only be produced after a successful provider exchange.
// It is local evidence, cannot be serialized into a login credential, and expires after five minutes.
type DingTalkLoginProof struct {
	verifier        *DingTalkVerifier
	application     DingTalkApplication
	member          dingtalk.Member
	authenticatedAt time.Time
}

func NewDingTalkVerifier(applications *DingTalkApplications, provider DingTalkLoginProvider) (*DingTalkVerifier, error) {
	if applications == nil || provider == nil {
		return nil, ErrInvalid
	}
	return &DingTalkVerifier{applications, provider, time.Now}, nil
}

func (verifier *DingTalkVerifier) Application(ctx context.Context, organizationID string) (DingTalkApplication, error) {
	return verifier.ApplicationSource(ctx, organizationID, "")
}

func (verifier *DingTalkVerifier) ApplicationSource(ctx context.Context, organizationID, providerID string) (DingTalkApplication, error) {
	organization, err := verifier.applications.store.Organization(ctx, ParseKey[Organization](organizationID))
	if err != nil {
		return DingTalkApplication{}, err
	}
	if organization.Status != "enabled" {
		return DingTalkApplication{}, ErrIneligible
	}
	app, err := verifier.applications.InspectSource(ctx, organizationID, providerID)
	if err != nil {
		return DingTalkApplication{}, err
	}
	if !app.Enabled || app.AuthorizationStatus != "active" {
		return DingTalkApplication{}, ErrIneligible
	}
	app.organizationRevision = organization.lifecycleRevision
	return app, nil
}

func (verifier *DingTalkVerifier) Verify(ctx context.Context, login DingTalkLoginContext, code string) (DingTalkLoginProof, error) {
	if !validProviderID(login.ProviderID) {
		return DingTalkLoginProof{}, ErrInvalid
	}
	app, err := verifier.applications.loadSource(ctx, login.OrganizationID, login.ProviderID)
	if err != nil {
		return DingTalkLoginProof{}, err
	}
	if app.Revision != login.ApplicationRevision || app.AuthorizationRevision != login.AuthorizationRevision {
		return DingTalkLoginProof{}, ErrConflict
	}
	organization, err := verifier.applications.store.Organization(ctx, ParseKey[Organization](login.OrganizationID))
	if err != nil {
		return DingTalkLoginProof{}, err
	}
	if organization.Status != "enabled" || organization.lifecycleRevision != login.OrganizationRevision || !app.Enabled || app.AuthorizationStatus != "active" {
		return DingTalkLoginProof{}, ErrIneligible
	}
	timeout, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	member, err := verifier.provider.Login(timeout, app.CorpID, app.ClientID, app.Secret, code)
	if errors.Is(err, dingtalk.ErrAuthorizationDenied) {
		if _, recordErr := verifier.applications.recordAuthorization(ctx, app.DingTalkApplication, organization.lifecycleRevision, "revoked"); recordErr != nil {
			return DingTalkLoginProof{}, recordErr
		}
		return DingTalkLoginProof{}, ErrIneligible
	}
	if err != nil || !validText(member.UnionID, 512) || !validText(member.UserID, 512) {
		return DingTalkLoginProof{}, ErrProviderUnavailable
	}
	app.organizationRevision = organization.lifecycleRevision
	return DingTalkLoginProof{verifier, app.DingTalkApplication, member, verifier.now().UTC().Truncate(time.Second)}, nil
}

// Admit participates in the caller's authentication transaction, so Member admission and session creation commit together.
// Caller cancellation or a superseded authorization request must roll this transaction back.
func (verifier *DingTalkVerifier) Admit(ctx context.Context, tx pgx.Tx, proof DingTalkLoginProof) (MemberAdmission, error) {
	return verifier.admit(ctx, tx, proof, nil)
}

type dingTalkLinkTarget struct{ memberID, factorID, bindingID string }

// Link attaches freshly verified DingTalk evidence to an existing eligible Member.
// The caller must authenticate the source session and commit this operation with
// its single-use account transaction. It never merges or replaces identities.
func (verifier *DingTalkVerifier) Link(ctx context.Context, tx pgx.Tx, principal Principal, proof DingTalkLoginProof, memberID string) (MemberAdmission, error) {
	if principal.kind != accountPrincipal {
		return MemberAdmission{}, ErrForbidden
	}
	if !ValidID(memberID, MemberKind) {
		return MemberAdmission{}, ErrInvalid
	}
	if err := authorizeAll(ctx, tx, principal, bindingsResource.require(actionCreate, proof.application.OrganizationID, memberID)); err != nil {
		return MemberAdmission{}, err
	}
	return verifier.admit(ctx, tx, proof, &dingTalkLinkTarget{memberID, principal.factorID.String(), principal.bindingID.String()})
}

func (verifier *DingTalkVerifier) admit(ctx context.Context, tx pgx.Tx, proof DingTalkLoginProof, target *dingTalkLinkTarget) (MemberAdmission, error) {
	if proof.verifier != verifier || proof.authenticatedAt.IsZero() || proof.authenticatedAt.After(verifier.now()) || !proof.authenticatedAt.Add(5*time.Minute).After(verifier.now()) {
		return MemberAdmission{}, ErrIneligible
	}
	result, err := verifier.applications.resolveEmployee(ctx, tx, proof.application, proof.member, proof.authenticatedAt, target, nil)
	if err != nil {
		return MemberAdmission{}, err
	}
	return MemberAdmission{
		Verification:   Verification{Factor: result.factor, AuthenticatedAt: proof.authenticatedAt, Method: "dingtalk", ProviderName: verifiedProviderName(proof.member.DisplayName)},
		OrganizationID: proof.application.OrganizationID, MemberID: result.memberID, BindingID: result.bindingID,
	}, nil
}

type resolvedEmployee struct {
	memberID, bindingID string
	factor              Factor
	created             bool
}

// Both first login and directory provisioning serialize on the same organization and source.
// Directory evidence never yields a Verification or consumes a system admission approval.
func (applications *DingTalkApplications) resolveEmployee(ctx context.Context, tx pgx.Tx, app DingTalkApplication, employee dingtalk.Member, observedAt time.Time, target *dingTalkLinkTarget, check *provisioningCheck) (resolvedEmployee, error) {
	directoryOnly := check != nil
	organization, err := readOrganization(tx.QueryRow(ctx, "SELECT "+organizationColumns+" FROM organizations WHERE id=$1 FOR UPDATE", keyOf[Organization](app.OrganizationID)))
	if err != nil {
		return resolvedEmployee{}, err
	}
	if organization.Status != "enabled" || organization.lifecycleRevision != app.organizationRevision {
		return resolvedEmployee{}, ErrIneligible
	}
	current, _, err := readApplication(tx.QueryRow(ctx, "SELECT "+applicationColumns+" FROM dingtalk_applications WHERE organization_id=$1 AND provider_id=$2 FOR UPDATE", keyOf[Organization](app.OrganizationID), app.ProviderID))
	if err != nil {
		return resolvedEmployee{}, err
	}
	if current.Revision != app.Revision || current.lastRevocationRevision != app.lastRevocationRevision ||
		!current.Enabled || current.AuthorizationStatus != "active" || current.ProviderID != app.ProviderID ||
		current.CorpID != app.CorpID || current.ClientID != app.ClientID {
		return resolvedEmployee{}, ErrConflict
	}
	if directoryOnly {
		if err := check.validate(ctx, tx, app.ProviderID); err != nil {
			return resolvedEmployee{}, err
		}
	} else if current.AuthorizationRevision != app.AuthorizationRevision || current.directoryRevision != app.directoryRevision {
		// Login proofs still require both exact observations.
		return resolvedEmployee{}, ErrConflict
	}
	rows, err := tx.Query(ctx, "SELECT member_id,union_id,external_member_id FROM dingtalk_identities WHERE provider_id=$1 AND (union_id=$2 OR external_member_id=$3) FOR UPDATE", app.ProviderID, employee.UnionID, employee.UserID)
	if err != nil {
		return resolvedEmployee{}, err
	}
	var memberID, unionID, storedEmployeeID string
	count := 0
	for rows.Next() {
		count++
		if err = rows.Scan(ScanKey[Member](&memberID), &unionID, &storedEmployeeID); err != nil {
			break
		}
	}
	rows.Close()
	if err != nil {
		return resolvedEmployee{}, err
	}
	if rows.Err() != nil {
		return resolvedEmployee{}, rows.Err()
	}
	if count > 1 || count == 1 && (unionID != employee.UnionID || directoryOnly && storedEmployeeID != employee.UserID) {
		return resolvedEmployee{}, ErrConflict
	}
	if target != nil {
		if memberID != "" && memberID != target.memberID {
			return resolvedEmployee{}, ErrConflict
		}
		// Lock the source factor before target factor/binding/member locks. Operator
		// factor updates and binding revocation cannot race a successful link.
		var id string
		if err := tx.QueryRow(ctx, "SELECT id FROM authentication_factors WHERE id=$1 AND status='active' FOR SHARE", keyOf[Factor](target.factorID)).Scan(ScanKey[Factor](&id)); err != nil {
			return resolvedEmployee{}, linkEligibilityError(err)
		}
		if err := tx.QueryRow(ctx, "SELECT id::text FROM member_auth_factor_bindings WHERE id=$1 AND member_id=$2 AND organization_id=$3 AND authentication_factor_id=$4 AND status='active' FOR SHARE", target.bindingID, ParseKey[Member](target.memberID), ParseKey[Organization](app.OrganizationID), ParseKey[Factor](target.factorID)).Scan(&id); err != nil {
			return resolvedEmployee{}, linkEligibilityError(err)
		}
	}
	factor, err := ensureFactor(ctx, tx, "dingtalk", app.ProviderID, employee.UnionID)
	if err != nil {
		return resolvedEmployee{}, err
	}
	bound, err := readBinding(tx.QueryRow(ctx, "SELECT "+bindingColumns+" FROM member_auth_factor_bindings WHERE organization_id=$1 AND authentication_factor_id=$2 FOR UPDATE", keyOf[Organization](app.OrganizationID), keyOf[Factor](factor.ID)))
	if err != nil && !errors.Is(err, ErrNotFound) {
		return resolvedEmployee{}, err
	}
	if err == nil {
		if bound.Status != "active" || memberID != "" && memberID != bound.MemberID {
			return resolvedEmployee{}, ErrConflict
		}
		memberID = bound.MemberID
	}
	if target != nil {
		if memberID != "" && memberID != target.memberID {
			return resolvedEmployee{}, ErrConflict
		}
		memberID = target.memberID
	}
	if memberID == "" && app.OrganizationID == applications.store.systemOrganizationID {
		if directoryOnly {
			return resolvedEmployee{}, ErrForbidden
		}
		// Only an operator-selected existing Member can enter the system organization.
		// Consume approval atomically with verified binding and session creation.
		if err := tx.QueryRow(ctx, "DELETE FROM system_dingtalk_admissions WHERE provider_id=$1 AND union_id=$2 AND expires_at>clock_timestamp() RETURNING member_id", app.ProviderID, employee.UnionID).Scan(ScanKey[Member](&memberID)); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return resolvedEmployee{}, ErrIneligible
			}
			return resolvedEmployee{}, err
		}
	}
	created := memberID == ""
	if memberID == "" {
		if app.OrganizationID == applications.store.systemOrganizationID {
			return resolvedEmployee{}, ErrIneligible
		}
		if !directoryOnly && !current.AutoCreateMembers {
			return resolvedEmployee{}, ErrMemberCreationDisabled
		}
		memberID, err = NewID(MemberKind)
		if err != nil {
			return resolvedEmployee{}, err
		}
		name := employee.DisplayName
		if !validText(name, 128) {
			name = "Member"
		}
		if _, err := tx.Exec(ctx, "INSERT INTO members(id,organization_id,display_name) VALUES($1,$2,$3)", keyOf[Member](memberID), keyOf[Organization](app.OrganizationID), name); err != nil {
			return resolvedEmployee{}, storageError(err)
		}
	} else {
		member, err := readMember(tx.QueryRow(ctx, "SELECT "+memberColumns+" FROM members WHERE id=$1 AND organization_id=$2 FOR UPDATE", keyOf[Member](memberID), keyOf[Organization](app.OrganizationID)))
		if err != nil {
			return resolvedEmployee{}, err
		}
		if target != nil {
			bindingID, err := MemberEvidence(ctx, tx, target.factorID, memberID, app.OrganizationID)
			if err != nil {
				return resolvedEmployee{}, linkEligibilityError(err)
			}
			if bindingID != target.bindingID {
				return resolvedEmployee{}, ErrIneligible
			}
		}
		for _, source := range member.BlockSources {
			if source == "manual" || directoryOnly {
				return resolvedEmployee{}, ErrIneligible
			}
		}
		if !directoryOnly {
			if _, err := tx.Exec(ctx, "UPDATE members SET external_departure=false,eligibility_revision=eligibility_revision+1,updated_at=CASE WHEN external_departure THEN clock_timestamp() ELSE updated_at END WHERE id=$1", keyOf[Member](memberID)); err != nil {
				return resolvedEmployee{}, err
			}
		}
	}
	bindingID, err := newResourceKey[Binding]()
	if err != nil {
		return resolvedEmployee{}, err
	}
	if _, err := tx.Exec(ctx, "INSERT INTO member_auth_factor_bindings(id,member_id,organization_id,authentication_factor_id,factor_type,provider_id) VALUES($5,$1,$2,$3,'dingtalk',$4) ON CONFLICT DO NOTHING", keyOf[Member](memberID), keyOf[Organization](app.OrganizationID), keyOf[Factor](factor.ID), app.ProviderID, bindingID); err != nil {
		return resolvedEmployee{}, storageError(err)
	}
	bound, err = readBinding(tx.QueryRow(ctx, "SELECT "+bindingColumns+" FROM member_auth_factor_bindings WHERE member_id=$1 AND factor_type='dingtalk' AND NOT source_deleted", keyOf[Member](memberID)))
	if err != nil {
		return resolvedEmployee{}, err
	}
	if bound.OrganizationID != app.OrganizationID || bound.FactorID != factor.ID || bound.Status != "active" {
		return resolvedEmployee{}, ErrConflict
	}
	var departments []byte
	if employee.DepartmentIDs != nil {
		departments, err = json.Marshal(employee.DepartmentIDs)
		if err != nil {
			return resolvedEmployee{}, err
		}
	}
	if count == 0 {
		_, err = tx.Exec(ctx, "INSERT INTO dingtalk_identities(member_id,organization_id,provider_id,union_id,external_member_id,department_ids,verified_at) VALUES($1,$2,$3,$4,$5,$6,$7)", keyOf[Member](memberID), keyOf[Organization](app.OrganizationID), app.ProviderID, employee.UnionID, employee.UserID, departments, observedAt)
	} else if !directoryOnly {
		_, err = tx.Exec(ctx, "UPDATE dingtalk_identities SET external_member_id=$2,department_ids=COALESCE($3::jsonb,department_ids),verified_at=$4 WHERE member_id=$1", keyOf[Member](memberID), employee.UserID, departments, observedAt)
	}
	if err != nil {
		return resolvedEmployee{}, storageError(err)
	}
	if _, err := MemberEvidence(ctx, tx, factor.ID, memberID, app.OrganizationID); err != nil {
		return resolvedEmployee{}, err
	}
	return resolvedEmployee{memberID, bound.ID, factor, created}, nil
}
