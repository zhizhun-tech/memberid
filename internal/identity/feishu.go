package identity

import (
	"context"
	"crypto/cipher"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/directory"
	"github.com/zhizhun-tech/memberid/internal/feishu"
)

type FeishuProvider interface {
	CheckAuthorization(context.Context, string, string) error
	Membership(context.Context, string, string, string, *directory.Fields) (bool, error)
	Login(context.Context, string, string, string, string, string) (feishu.Profile, error)
}

type FeishuApplications struct {
	Webhook    bool
	background *directoryBudget
	store      *Store
	cipher     cipher.AEAD
	provider   FeishuProvider
}

func NewFeishuApplications(store *Store, key []byte, provider FeishuProvider) (*FeishuApplications, error) {
	if store == nil || provider == nil {
		return nil, ErrInvalid
	}
	encrypted, err := providerCipher(key)
	if err != nil {
		return nil, err
	}
	return &FeishuApplications{store: store, cipher: encrypted, provider: provider}, nil
}

type feishuApplication struct {
	Provider
	organizationID        string
	authorizationRevision int64
	ciphertext            []byte
}

const feishuColumns = "provider_id,display_name,tenant_key,client_id,enabled,authorization_status,revision,created_at,organization_id,authorization_revision,secret_ciphertext,auto_create_members,auto_reactivate_members,username_source,reject_missing_username"

func readFeishu(row pgx.Row) (feishuApplication, error) {
	app := feishuApplication{Provider: Provider{Type: "feishu"}}
	err := row.Scan(&app.ID, &app.DisplayName, &app.TenantID, &app.ClientID, &app.Enabled, &app.AuthorizationStatus, &app.Revision, &app.CreatedAt, ScanKey[Organization](&app.organizationID), &app.authorizationRevision, &app.ciphertext, &app.AutoCreateMembers, &app.AutoReactivateMembers, &app.UsernameSource, &app.RejectMissingUsername)
	app.CreatedAt = app.CreatedAt.UTC()
	return app, storageError(err)
}

func feishuAAD(app feishuApplication) ([]byte, error) {
	return credentialAAD("feishu", ParseKey[Organization](app.organizationID), ParseKey[Provider](app.ID), app.TenantID, app.ClientID, app.Revision)
}

func (apps *FeishuApplications) secret(app feishuApplication) (string, error) {
	aad, err := feishuAAD(app)
	if err != nil {
		return "", err
	}
	secret, err := apps.cipher.Open(nil, nil, app.ciphertext, aad)
	if err != nil {
		return "", ErrProviderConfiguration
	}
	return string(secret), nil
}

func (apps *FeishuApplications) lookup(ctx context.Context, db queryer, organizationID, providerID string) (feishuApplication, error) {
	if !ValidID(organizationID, OrganizationKind) || !validProviderID(providerID) {
		return feishuApplication{}, ErrInvalid
	}
	return readFeishu(db.QueryRow(ctx, "SELECT "+providerReadColumns(feishuColumns)+" FROM feishu_applications WHERE organization_id=$1 AND provider_id=$2", keyOf[Organization](organizationID), providerID))
}

func (apps *FeishuApplications) configure(ctx context.Context, principal Principal, organizationID, providerID string, input ProviderInput) (Provider, error) {
	if !principal.management() {
		return Provider{}, ErrForbidden
	}
	if !validProviderInput(organizationID, providerID, input, true) || organizationID == apps.store.systemOrganizationID ||
		!feishu.ValidApplication(input.TenantID, input.ClientID) || input.ClientSecret != "" && !feishu.ValidSecret(input.ClientSecret) {
		return Provider{}, ErrInvalid
	}
	organization, err := apps.store.Organization(ctx, ParseKey[Organization](organizationID))
	if err != nil {
		return Provider{}, err
	}
	if organization.Status != "enabled" {
		return Provider{}, ErrIneligible
	}
	var allocated ProviderID
	current := feishuApplication{organizationID: organizationID}
	if providerID != "" {
		current, err = apps.lookup(ctx, apps.store.pool, organizationID, providerID)
		if err != nil {
			return Provider{}, err
		}
		if current.Revision != input.ExpectedRevision || current.ClientID != input.ClientID || current.TenantID != input.TenantID {
			return Provider{}, ErrConflict
		}
	} else if input.ExpectedRevision != 0 || input.ClientSecret == "" {
		return Provider{}, ErrInvalid
	} else {
		allocated, err = newResourceKey[Provider]()
		if err != nil {
			return Provider{}, err
		}
		current.Provider = Provider{ID: allocated.String(), Type: "feishu", TenantID: input.TenantID, ClientID: input.ClientID}
	}

	candidate := current
	candidate.DisplayName, candidate.Enabled = input.DisplayName, *input.Enabled
	if input.AutoCreateMembers != nil {
		candidate.AutoCreateMembers = *input.AutoCreateMembers
	}
	if input.AutoReactivateMembers != nil {
		candidate.AutoReactivateMembers = *input.AutoReactivateMembers
	}
	if !input.applyUsernameRule(&candidate.UsernameSource, &candidate.RejectMissingUsername) {
		return Provider{}, ErrInvalid
	}
	// Transport changes do not replace the identity or sign-in credentials.
	if candidate.Provider != current.Provider || input.ClientSecret != "" {
		candidate.Revision++
	}
	secret := input.ClientSecret
	checked := secret != ""
	if checked {
		if err := apps.provider.CheckAuthorization(ctx, candidate.ClientID, secret); err != nil {
			return Provider{}, ErrProviderUnavailable
		}
	} else {
		secret, err = apps.secret(current)
		if err != nil {
			return Provider{}, err
		}
	}
	aad, err := feishuAAD(candidate)
	if err != nil {
		return Provider{}, err
	}
	encrypted := apps.cipher.Seal(nil, nil, []byte(secret), aad)
	credentialsUpdated := false
	if providerID != "" && checked {
		previousSecret, err := apps.secret(current)
		if err != nil {
			return Provider{}, err
		}
		credentialsUpdated = previousSecret != secret
	}
	var result feishuApplication
	err = pgx.BeginFunc(ctx, apps.store.pool, func(tx pgx.Tx) error {
		err := lockProviderManagement(ctx, tx, &principal, organization, current.Provider, current.Enabled && !candidate.Enabled, providerWriteRequirements(organizationID, "feishu", providerID, input.Enabled != nil)...)
		if err != nil {
			return err
		}
		if providerID == "" {
			result, err = readFeishu(tx.QueryRow(ctx, `INSERT INTO feishu_applications
 (organization_id,provider_id,display_name,enabled,tenant_key,client_id,revision,secret_ciphertext,auto_create_members,auto_reactivate_members,username_source,reject_missing_username)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING `+feishuColumns, keyOf[Organization](organizationID), allocated, candidate.DisplayName, candidate.Enabled, candidate.TenantID, candidate.ClientID, candidate.Revision, encrypted, candidate.AutoCreateMembers, candidate.AutoReactivateMembers, candidate.UsernameSource, candidate.RejectMissingUsername))
		} else {
			result, err = readFeishu(tx.QueryRow(ctx, `UPDATE feishu_applications SET display_name=$3,enabled=$4,revision=$5,secret_ciphertext=$6,auto_create_members=$10,auto_reactivate_members=$11,username_source=$12,reject_missing_username=$13,
 authorization_status=CASE WHEN $7 THEN 'active' ELSE authorization_status END,
 authorization_revision=authorization_revision+CASE WHEN $7 THEN 1 ELSE 0 END,updated_at=clock_timestamp()
 WHERE organization_id=$1 AND provider_id=$2 AND revision=$8 AND authorization_revision=$9 RETURNING `+feishuColumns,
				ParseKey[Organization](organizationID), providerID, candidate.DisplayName, candidate.Enabled, candidate.Revision, encrypted, checked, current.Revision, current.authorizationRevision, candidate.AutoCreateMembers, candidate.AutoReactivateMembers, candidate.UsernameSource, candidate.RejectMissingUsername))
			if errors.Is(err, ErrNotFound) {
				return ErrConflict
			}
		}
		if err != nil {
			return err
		}
		if providerID != "" {
			if err := apps.configureEvents(ctx, tx, input, &current, &result); err != nil {
				return err
			}
		}
		current.ProfileMapping, result.ProfileMapping, err = configureMapping(ctx, tx, result.ID, input.ProfileMapping)
		if err != nil {
			return err
		}
		return finishProviderManagement(ctx, tx, principal, organizationID, current.Provider, result.Provider, credentialsUpdated)
	})
	return result.Provider, err
}

type FeishuLoginContext struct {
	OrganizationID        string `json:"organizationId"`
	ProviderID            string `json:"providerId"`
	Revision              int64  `json:"revision"`
	AuthorizationRevision int64  `json:"authorizationRevision"`
	OrganizationRevision  int64  `json:"organizationRevision"`
}

func (apps *FeishuApplications) LoginSource(ctx context.Context, organizationID, providerID string) (Provider, FeishuLoginContext, error) {
	organization, err := apps.store.Organization(ctx, ParseKey[Organization](organizationID))
	if err != nil {
		return Provider{}, FeishuLoginContext{}, err
	}
	app, err := apps.lookup(ctx, apps.store.pool, organizationID, providerID)
	if err != nil {
		return Provider{}, FeishuLoginContext{}, err
	}
	if organization.Status != "enabled" || !app.Enabled || app.AuthorizationStatus != "active" {
		return Provider{}, FeishuLoginContext{}, ErrIneligible
	}
	return app.Provider, FeishuLoginContext{organizationID, providerID, app.Revision, app.authorizationRevision, organization.lifecycleRevision}, nil
}

type FeishuProof struct {
	order                int64
	applications         *FeishuApplications
	login                FeishuLoginContext
	profile              feishu.Profile
	fields               directory.Fields
	authenticatedAt      time.Time
	membership           *feishuMembershipEligibility
	membershipVerifiedAt time.Time
}

func (apps *FeishuApplications) Verify(ctx context.Context, login FeishuLoginContext, callback, code, verifier string) (FeishuProof, error) {
	organization, err := apps.store.Organization(ctx, ParseKey[Organization](login.OrganizationID))
	if err != nil {
		return FeishuProof{}, err
	}
	if organization.Status != "enabled" || organization.lifecycleRevision != login.OrganizationRevision {
		return FeishuProof{}, ErrIneligible
	}
	app, err := apps.lookup(ctx, apps.store.pool, login.OrganizationID, login.ProviderID)
	if err != nil {
		return FeishuProof{}, err
	}
	if !app.Enabled || app.AuthorizationStatus != "active" || app.Revision != login.Revision || app.authorizationRevision != login.AuthorizationRevision {
		return FeishuProof{}, ErrConflict
	}
	secret, err := apps.secret(app)
	if err != nil {
		return FeishuProof{}, err
	}
	timeout, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	order, err := directoryObservation(ctx, apps.store.pool)
	if err != nil {
		return FeishuProof{}, err
	}
	profile, err := apps.provider.Login(timeout, app.ClientID, secret, callback, code, verifier)
	if errors.Is(err, feishu.ErrAuthorizationDenied) {
		// The browser's code does not attest to the expected tenant. Confirm
		// application-level denial with the self-built application's credentials.
		apps.checkAuthorization(ctx, app, secret, login.OrganizationRevision)
	}
	if err != nil {
		if errors.Is(err, feishu.ErrAuthorizationDenied) {
			return FeishuProof{}, ErrIneligible
		}
		return FeishuProof{}, ErrProviderUnavailable
	}
	if profile.TenantKey != app.TenantID || !validText(profile.OpenID, 256) {
		return FeishuProof{}, ErrIneligible
	}
	proof := FeishuProof{order: order, applications: apps, login: login, profile: profile, authenticatedAt: time.Now().UTC()}
	var bindingID string
	err = apps.store.pool.QueryRow(ctx, `SELECT b.id::text FROM member_auth_factor_bindings b JOIN authentication_factors f ON f.id=b.authentication_factor_id
 WHERE b.organization_id=$1 AND f.released_order IS NULL AND f.type='feishu' AND f.provider_id=$2 AND f.subject=$3`, ParseKey[Organization](login.OrganizationID), login.ProviderID, profile.OpenID).Scan(&bindingID)
	if errors.Is(err, pgx.ErrNoRows) {
		field := directoryFields(ctx, apps.store.pool, app.ID, app.UsernameSource)
		departed, err := apps.provider.Membership(timeout, app.ClientID, secret, profile.OpenID, &field)
		proof.fields = field
		if err != nil {
			return FeishuProof{}, ErrProviderUnavailable
		}
		if departed {
			return FeishuProof{}, ErrIneligible
		}
		proof.membershipVerifiedAt = time.Now().UTC()
		return proof, nil
	}
	if err != nil {
		return FeishuProof{}, err
	}
	snapshot, err := readFeishuMembership(ctx, apps.store.pool, bindingID, false)
	if err != nil {
		return FeishuProof{}, err
	}
	snapshot, departed, err := apps.observeMembership(ctx, snapshot)
	switch {
	case errors.Is(err, ErrConflict), errors.Is(err, ErrNotFound):
		return FeishuProof{}, ErrStaleVerification
	case errors.Is(err, ErrIneligible):
		return FeishuProof{}, ErrIneligible
	case err != nil:
		return FeishuProof{}, ErrProviderUnavailable
	case departed || snapshot.waiting != "":
		return FeishuProof{}, ErrIneligible
	}
	proof.membership = &snapshot.feishuMembershipEligibility
	proof.membershipVerifiedAt = time.Now().UTC()
	return proof, nil
}

// Check observed application credentials without holding a database lock.
func (apps *FeishuApplications) checkAuthorization(ctx context.Context, app feishuApplication, secret string, lifecycle int64) error {
	status := "active"
	timeout, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err := apps.provider.CheckAuthorization(timeout, app.ClientID, secret)
	if errors.Is(err, feishu.ErrAuthorizationDenied) {
		status = "revoked"
	} else if err != nil {
		return unavailableProvider(err)
	}
	if status == app.AuthorizationStatus {
		return nil
	}
	return pgx.BeginFunc(ctx, apps.store.pool, func(tx pgx.Tx) error {
		org, err := readOrganization(tx.QueryRow(ctx, "SELECT "+organizationColumns()+" FROM organizations WHERE id=$1 FOR UPDATE", keyOf[Organization](app.organizationID)))
		if err != nil {
			return err
		}
		if org.Status != "enabled" || org.lifecycleRevision != lifecycle {
			return ErrConflict
		}
		tag, err := tx.Exec(ctx, `UPDATE feishu_applications SET authorization_status=$3,
 authorization_revision=authorization_revision+1,updated_at=clock_timestamp()
 WHERE organization_id=$1 AND provider_id=$2 AND enabled AND revision=$4 AND authorization_revision=$5`, keyOf[Organization](org.ID), app.ID, status, app.Revision, app.authorizationRevision)
		if err == nil && tag.RowsAffected() != 1 {
			return ErrConflict
		}
		return err
	})
}

func (apps *FeishuApplications) CheckApplications(ctx context.Context) error {
	return apps.checkApplications(ctx, nil)
}

func (apps *FeishuApplications) checkApplications(ctx context.Context, report *SynchronizationReport) error {
	rows, err := apps.store.pool.Query(ctx, `SELECT a.organization_id,a.provider_id,o.lifecycle_revision
 FROM feishu_applications a JOIN organizations o ON o.id=a.organization_id
 WHERE a.enabled AND o.status='enabled' ORDER BY a.provider_id`)
	if err != nil {
		return err
	}
	type registration struct {
		OrganizationID OrganizationID
		ProviderID     ProviderID
		Lifecycle      int64
	}
	sources, err := pgx.CollectRows(rows, pgx.RowToStructByPos[registration])
	if err != nil {
		return err
	}
	type job struct {
		registration
		err error
	}
	jobs := make([]job, len(sources))
	for i, s := range sources {
		jobs[i].registration = s
	}
	runSourcePages(ctx, apps.background, jobs, func(source *job) bool {
		source.err = apps.background.check(ctx, source.ProviderID.String(), func(ctx context.Context) error {
			app, err := apps.lookup(ctx, apps.store.pool, source.OrganizationID.String(), source.ProviderID.String())
			if err != nil || !app.Enabled {
				return err
			}
			secret, err := apps.secret(app)
			if err != nil {
				return err
			}
			return apps.checkAuthorization(ctx, app, secret, source.Lifecycle)
		})
		return false
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var failure error
	for _, source := range jobs {
		if report != nil {
			report.Checked++
		}
		if source.err != nil {
			report.record(source.err, "database")
			failure = ErrProviderUnavailable
		}
	}
	return failure
}

// Link uses the caller's locked, single-use account transaction. It cannot
// replace an occupied application slot, restore revocation, or transfer identity.
func (apps *FeishuApplications) Link(ctx context.Context, tx pgx.Tx, principal Principal, proof FeishuProof, memberID string) (MemberAdmission, error) {
	if principal.kind != accountPrincipal {
		return MemberAdmission{}, ErrForbidden
	}
	if !ValidID(memberID, MemberKind) {
		return MemberAdmission{}, ErrInvalid
	}
	if err := authorizeAll(ctx, tx, principal, bindingsResource.require(actionCreate, proof.login.OrganizationID, memberID)); err != nil {
		return MemberAdmission{}, err
	}
	return apps.admit(ctx, tx, proof, &principal, memberID)
}

func (apps *FeishuApplications) Admit(ctx context.Context, tx pgx.Tx, proof FeishuProof) (MemberAdmission, error) {
	return apps.admit(ctx, tx, proof, nil, "")
}

func (apps *FeishuApplications) admit(ctx context.Context, tx pgx.Tx, proof FeishuProof, source *Principal, targetID string) (MemberAdmission, error) {
	var assigned UsernamePreview
	login := proof.login
	if proof.applications != apps || proof.authenticatedAt.IsZero() || proof.authenticatedAt.After(time.Now()) || !proof.authenticatedAt.Add(5*time.Minute).After(time.Now()) || login.OrganizationID == apps.store.systemOrganizationID {
		return MemberAdmission{}, ErrIneligible
	}
	org, err := readOrganization(tx.QueryRow(ctx, "SELECT "+organizationColumns()+" FROM organizations WHERE id=$1 FOR UPDATE", keyOf[Organization](login.OrganizationID)))
	if err != nil {
		return MemberAdmission{}, err
	}
	app, err := apps.lookup(ctx, tx, org.ID, login.ProviderID)
	if err != nil {
		return MemberAdmission{}, err
	}
	if org.Status != "enabled" || org.lifecycleRevision != login.OrganizationRevision || !app.Enabled || app.AuthorizationStatus != "active" || app.Revision != login.Revision || app.authorizationRevision != login.AuthorizationRevision {
		return MemberAdmission{}, ErrIneligible
	}
	if err := checkDirectoryRelease(ctx, tx, app.ID, proof.profile.OpenID, proof.order); err != nil {
		return MemberAdmission{}, err
	}
	if source != nil {
		var id string
		if err := tx.QueryRow(ctx, "SELECT id FROM authentication_factors WHERE id=$1 AND status='active' FOR SHARE", source.factorID).Scan(ScanKey[Factor](&id)); err != nil {
			return MemberAdmission{}, linkEligibilityError(err)
		}
		if err := tx.QueryRow(ctx, "SELECT id::text FROM member_auth_factor_bindings WHERE id=$1 AND member_id=$2 AND organization_id=$3 AND authentication_factor_id=$4 AND status='active' FOR SHARE", source.bindingID, ParseKey[Member](targetID), ParseKey[Organization](org.ID), source.factorID).Scan(&id); err != nil {
			return MemberAdmission{}, linkEligibilityError(err)
		}
		if err := tx.QueryRow(ctx, "SELECT id FROM members WHERE id=$1 AND organization_id=$2 AND NOT manual_block AND NOT external_departure FOR UPDATE", keyOf[Member](targetID), keyOf[Organization](org.ID)).Scan(ScanKey[Member](&id)); err != nil {
			return MemberAdmission{}, linkEligibilityError(err)
		}
		binding, err := MemberEvidence(ctx, tx, source.factorID.String(), targetID, org.ID)
		if err != nil {
			return MemberAdmission{}, linkEligibilityError(err)
		}
		if binding != source.bindingID.String() {
			return MemberAdmission{}, ErrIneligible
		}
	}
	factor, err := ensureFactor(ctx, tx, "feishu", app.ID, proof.profile.OpenID)
	if err != nil {
		return MemberAdmission{}, err
	}
	binding, err := readBinding(tx.QueryRow(ctx, "SELECT "+bindingColumns+" FROM member_auth_factor_bindings WHERE organization_id=$1 AND authentication_factor_id=$2 FOR UPDATE", keyOf[Organization](org.ID), keyOf[Factor](factor.ID)))
	if source != nil && err == nil {
		return MemberAdmission{}, ErrConflict
	}
	if errors.Is(err, ErrNotFound) {
		id := targetID
		if source == nil {
			if !app.AutoCreateMembers {
				return MemberAdmission{}, ErrMemberCreationDisabled
			}
			name := proof.profile.Name
			if !validText(name, 128) {
				name = "Member"
			}
			createdMember, err := insertMember(ctx, tx, ParseKey[Organization](org.ID), name)
			if err != nil {
				return MemberAdmission{}, err
			}
			id = createdMember.ID
			if assigned, err = app.Provider.assignInitialUsername(ctx, tx, org.ID, id, proof.fields.Value); err != nil {
				return MemberAdmission{}, err
			}
		}
		if proof.membership != nil || !proof.membershipVerifiedAt.Add(time.Minute).After(time.Now()) {
			return MemberAdmission{}, ErrConflict
		}
		binding, err = insertBinding(ctx, tx, ParseKey[Organization](org.ID), ParseKey[Member](id), factor)
		if err != nil {
			return MemberAdmission{}, err
		}
		if err = recordEmployment(ctx, tx, binding.ID, proof.membershipVerifiedAt, false, source == nil); err != nil {
			return MemberAdmission{}, err
		}
		if err = applyDirectoryProfile(ctx, tx, binding.ID, &proof.fields); err != nil {
			return MemberAdmission{}, err
		}
	} else {
		if err != nil {
			return MemberAdmission{}, err
		}
		if proof.membership == nil || !proof.membershipVerifiedAt.Add(time.Minute).After(time.Now()) {
			return MemberAdmission{}, ErrConflict
		}
		current, err := readFeishuMembership(ctx, tx, binding.ID, true)
		if err != nil {
			return MemberAdmission{}, err
		}
		if current.feishuMembershipEligibility != *proof.membership {
			return MemberAdmission{}, ErrStaleVerification
		}
		if _, err := MemberEvidence(ctx, tx, factor.ID, binding.MemberID, org.ID); err != nil {
			return MemberAdmission{}, linkEligibilityError(err)
		}
	}
	if _, err := tx.Exec(ctx, "INSERT INTO feishu_memberships(binding_id,checked_at) VALUES($1,$2) ON CONFLICT DO NOTHING", binding.ID, proof.membershipVerifiedAt); err != nil {
		return MemberAdmission{}, err
	}
	return MemberAdmission{
		UsernameIssue:  assigned.Reason,
		Verification:   Verification{Factor: factor, AuthenticatedAt: proof.authenticatedAt, Method: "feishu", ProviderName: verifiedProviderName(proof.profile.Name)},
		OrganizationID: org.ID, MemberID: binding.MemberID, BindingID: binding.ID,
	}, nil
}
