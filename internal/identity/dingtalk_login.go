package identity

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
	"github.com/zhizhun-tech/memberid/internal/directory"
)

type DingTalkLoginProvider interface {
	Login(context.Context, string, string, string, string, *directory.Username) (dingtalk.Member, error)
}

// DingTalkLoginContext binds an attempt to current policy revisions; it is not authentication evidence.
type DingTalkLoginContext struct {
	OrganizationID         string `json:"organizationId"`
	ProviderID             string `json:"providerId"`
	ApplicationRevision    int64  `json:"applicationRevision"`
	AuthorizationRevision  int64  `json:"authorizationRevision"`
	LastRevocationRevision int64  `json:"lastRevocationRevision"`
	OrganizationRevision   int64  `json:"organizationRevision"`
}

func (app DingTalkApplication) LoginContext() DingTalkLoginContext {
	return DingTalkLoginContext{
		OrganizationID: app.OrganizationID, ProviderID: app.ProviderID, ApplicationRevision: app.Revision,
		AuthorizationRevision: app.AuthorizationRevision, LastRevocationRevision: app.lastRevocationRevision,
		OrganizationRevision: app.organizationRevision,
	}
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
	username        string
	startedAt       time.Time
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
	startedAt := verifier.now()
	app, err := verifier.applications.loadSource(ctx, login.OrganizationID, login.ProviderID)
	if err != nil {
		return DingTalkLoginProof{}, err
	}
	// Older attempts lack the revocation revision. An exact observation match
	// still proves continuity even if the source had been revoked before login.
	if app.Revision != login.ApplicationRevision ||
		(app.lastRevocationRevision != login.LastRevocationRevision && app.AuthorizationRevision != login.AuthorizationRevision) {
		return DingTalkLoginProof{}, ErrStaleVerification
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
	field := directory.Username{Source: app.UsernameSource}
	member, err := verifier.provider.Login(timeout, app.CorpID, app.ClientID, app.Secret, code, &field)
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
	// Keep subsecond precision for ordering directory evidence. The public
	// authentication time and proof deadline retain whole-second precision.
	return DingTalkLoginProof{
		verifier: verifier, application: app.DingTalkApplication, member: member,
		username: field.Value, startedAt: startedAt, authenticatedAt: verifier.now().UTC(),
	}, nil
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

func (proof DingTalkLoginProof) validAt(now time.Time) bool {
	// The guard covers six minutes from an interruption. Bound the whole
	// exchange, including time spent waiting for admission locks, to that window.
	return !proof.authenticatedAt.IsZero() && !proof.authenticatedAt.After(now) &&
		proof.authenticatedAt.Truncate(time.Second).Add(5*time.Minute).After(now) && proof.startedAt.Add(dingTalkGuardLifetime).After(now)
}

func (verifier *DingTalkVerifier) admit(ctx context.Context, tx pgx.Tx, proof DingTalkLoginProof, target *dingTalkLinkTarget) (MemberAdmission, error) {
	if proof.verifier != verifier || !proof.validAt(verifier.now()) {
		return MemberAdmission{}, ErrIneligible
	}
	result, err := verifier.applications.resolveEmployee(ctx, tx, proof.application, proof.member, proof.username, proof.authenticatedAt, target, nil)
	if err != nil {
		return MemberAdmission{}, err
	}
	if !proof.validAt(verifier.now()) {
		return MemberAdmission{}, ErrIneligible
	}
	return MemberAdmission{
		UsernameIssue:  result.username.Reason,
		Verification:   Verification{Factor: result.factor, AuthenticatedAt: proof.authenticatedAt.Truncate(time.Second), Method: "dingtalk", ProviderName: verifiedProviderName(proof.member.DisplayName)},
		OrganizationID: proof.application.OrganizationID, MemberID: result.memberID, BindingID: result.bindingID,
	}, nil
}

type resolvedEmployee struct {
	memberID, bindingID string
	factor              Factor
	created             bool
	username            UsernamePreview
}

// Both first login and directory provisioning serialize on the same organization and source.
// Directory evidence never yields a Verification or consumes a system admission approval.
func (applications *DingTalkApplications) resolveEmployee(ctx context.Context, tx pgx.Tx, app DingTalkApplication, employee dingtalk.Member, username string, observedAt time.Time, target *dingTalkLinkTarget, check *provisioningCheck) (resolvedEmployee, error) {
	directoryOnly := check != nil
	organization, err := readOrganization(tx.QueryRow(ctx, "SELECT "+organizationColumns()+" FROM organizations WHERE id=$1 FOR UPDATE", keyOf[Organization](app.OrganizationID)))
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
		return resolvedEmployee{}, ErrStaleVerification
	}
	if directoryOnly {
		if err := check.validate(ctx, tx, app.ProviderID); err != nil {
			return resolvedEmployee{}, err
		}
	}
	// A later confirmation of this identity can supply the employment and
	// department evidence. A departure clears employment_confirmed_at.
	rows, err := tx.Query(ctx, `SELECT i.member_id,i.union_id,i.external_member_id,
 i.verified_at>$4 AND EXISTS(SELECT FROM member_auth_factor_bindings b
 WHERE b.member_id=i.member_id AND b.provider_id=i.provider_id AND b.status='active' AND b.employment_confirmed_at>$4)
 FROM dingtalk_identities i WHERE i.provider_id=$1 AND (i.union_id=$2 OR i.external_member_id=$3) FOR UPDATE OF i`,
		app.ProviderID, employee.UnionID, employee.UserID, observedAt)
	if err != nil {
		return resolvedEmployee{}, err
	}
	var memberID, unionID, storedEmployeeID string
	var newerConfirmation bool
	count := 0
	for rows.Next() {
		count++
		if err = rows.Scan(ScanKey[Member](&memberID), &unionID, &storedEmployeeID, &newerConfirmation); err != nil {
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
	if !directoryOnly && current.directoryRevision != app.directoryRevision {
		// A stable UnionID can be presented with a new employee ID. Check both
		// IDs while the organization and source locks exclude new departures.
		var interrupted bool
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM dingtalk_provisioning_guards
 WHERE provider_id=$1 AND external_member_id IN ($2,$3) AND departure_revision>$4)`,
			app.ProviderID, employee.UserID, storedEmployeeID, app.directoryRevision).Scan(&interrupted)
		if err != nil {
			return resolvedEmployee{}, err
		}
		if interrupted {
			return resolvedEmployee{}, ErrStaleVerification
		}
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
	var review *batchDecision
	if check != nil {
		review = check.review
	}
	if review != nil && review.MemberID != memberID {
		return resolvedEmployee{}, ErrReviewChanged
	}
	var assigned UsernamePreview
	created := memberID == ""
	if memberID == "" {
		if app.OrganizationID == applications.store.systemOrganizationID {
			return resolvedEmployee{}, ErrIneligible
		}
		if !directoryOnly && !current.AutoCreateMembers {
			return resolvedEmployee{}, ErrMemberCreationDisabled
		}
		name := employee.DisplayName
		if !validText(name, 128) {
			name = "Member"
		}
		createdMember, err := insertMember(ctx, tx, ParseKey[Organization](app.OrganizationID), name)
		if err != nil {
			return resolvedEmployee{}, err
		}
		memberID = createdMember.ID
		assigned, err = review.assign(ctx, tx, current.Provider(), app.OrganizationID, memberID, username)
		if err != nil {
			return resolvedEmployee{}, err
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
	}
	bound, _, err = ensureBinding(ctx, tx, ParseKey[Organization](app.OrganizationID), ParseKey[Member](memberID), factor)
	if err != nil {
		return resolvedEmployee{}, err
	}
	var departments []byte
	if employee.DepartmentIDs != nil {
		departments, err = json.Marshal(employee.DepartmentIDs)
		if err != nil {
			return resolvedEmployee{}, err
		}
	}
	recordConfirmation := created || !directoryOnly && !newerConfirmation
	if count == 0 {
		_, err = tx.Exec(ctx, "INSERT INTO dingtalk_identities(member_id,organization_id,provider_id,union_id,external_member_id,department_ids,verified_at) VALUES($1,$2,$3,$4,$5,$6,$7)", keyOf[Member](memberID), keyOf[Organization](app.OrganizationID), app.ProviderID, employee.UnionID, employee.UserID, departments, observedAt)
	} else if recordConfirmation {
		if storedEmployeeID != employee.UserID {
			// A fresh sign-in can change the ID after a departure. Keep the
			// interruption visible to older proofs for the same UnionID.
			_, err = tx.Exec(ctx, `INSERT INTO dingtalk_provisioning_guards AS g(provider_id,external_member_id,departure_revision,expires_at)
 SELECT provider_id,$3,departure_revision,expires_at FROM dingtalk_provisioning_guards
 WHERE provider_id=$1 AND external_member_id=$2 AND departure_revision>0 AND expires_at>clock_timestamp()
 ON CONFLICT (provider_id,external_member_id) DO UPDATE SET
 departure_revision=greatest(g.departure_revision,excluded.departure_revision),
 expires_at=greatest(g.expires_at,excluded.expires_at)`, app.ProviderID, storedEmployeeID, employee.UserID)
			if err != nil {
				return resolvedEmployee{}, err
			}
		}
		_, err = tx.Exec(ctx, "UPDATE dingtalk_identities SET external_member_id=$2,department_ids=COALESCE($3::jsonb,department_ids),verified_at=$4 WHERE member_id=$1", keyOf[Member](memberID), employee.UserID, departments, observedAt)
	}
	if err != nil {
		return resolvedEmployee{}, storageError(err)
	}
	if recordConfirmation {
		if err = recordEmployment(ctx, tx, bound.ID, observedAt, false, created); err != nil {
			return resolvedEmployee{}, err
		}
	}
	if _, err := MemberEvidence(ctx, tx, factor.ID, memberID, app.OrganizationID); err != nil {
		return resolvedEmployee{}, err
	}
	return resolvedEmployee{memberID, bound.ID, factor, created, assigned}, nil
}
