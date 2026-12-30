package identity

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/dingtalk"
)

var ErrProviderUnavailable = errors.New("provider verification unavailable")
var ErrProviderConfiguration = errors.New("provider credentials could not be opened")

type DingTalkApplication struct {
	profileMapping          *ProfileMapping
	UsernameSource          string    `json:"usernameSource"`
	RejectMissingUsername   bool      `json:"rejectMissingUsername"`
	AuthorizationStatus     string    `json:"authorizationStatus"`
	AuthorizationRevision   int64     `json:"authorizationRevision"`
	AuthorizationVerifiedAt time.Time `json:"authorizationVerifiedAt"`
	directoryRevision       int64
	lastRevocationRevision  int64
	organizationRevision    int64
	callbackRevision        int64
	DisplayName             string    `json:"displayName"`
	AutoCreateMembers       bool      `json:"autoCreateMembers"`
	AutoReactivateMembers   bool      `json:"autoReactivateMembers"`
	Enabled                 bool      `json:"enabled"`
	OrganizationID          string    `json:"organizationId"`
	ProviderID              string    `json:"providerId"`
	CorpID                  string    `json:"corpId"`
	ClientID                string    `json:"clientId"`
	Revision                int64     `json:"revision"`
	CreatedAt               time.Time `json:"createdAt"`
	UpdatedAt               time.Time `json:"updatedAt"`
}

type DingTalkApplicationInput struct {
	CorpID           string `json:"corpId"`
	ClientID         string `json:"clientId"`
	ClientSecret     string `json:"clientSecret"`
	ExpectedRevision int64  `json:"expectedRevision"`
}

type DingTalkCredentials struct {
	DingTalkApplication
	Secret string `json:"-"`
}

type DingTalkAuthorizationChecker interface {
	CheckAuthorization(context.Context, string, string, string) error
}

type DingTalkApplications struct {
	store   *Store
	cipher  cipher.AEAD
	checker DingTalkAuthorizationChecker
	pages   dingTalkPages
}

func NewDingTalkApplications(store *Store, key []byte, checker DingTalkAuthorizationChecker) (*DingTalkApplications, error) {
	if store == nil || len(key) != 32 || checker == nil {
		return nil, ErrInvalid
	}
	encrypted, err := providerCipher(key)
	if err != nil {
		return nil, err
	}
	return &DingTalkApplications{store: store, cipher: encrypted, checker: checker}, nil
}

func providerCipher(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, ErrInvalid
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

const applicationColumns = "organization_id,provider_id,corp_id,client_id,revision,created_at,updated_at,secret_ciphertext,authorization_status,authorization_revision,authorization_verified_at,directory_revision,display_name,enabled,last_revocation_revision,auto_create_members,auto_reactivate_members,username_source,reject_missing_username"

func readApplication(row pgx.Row) (DingTalkApplication, []byte, error) {
	var app DingTalkApplication
	var encrypted []byte
	err := row.Scan(ScanKey[Organization](&app.OrganizationID), &app.ProviderID, &app.CorpID, &app.ClientID, &app.Revision, &app.CreatedAt, &app.UpdatedAt, &encrypted, &app.AuthorizationStatus, &app.AuthorizationRevision, &app.AuthorizationVerifiedAt, &app.directoryRevision, &app.DisplayName, &app.Enabled, &app.lastRevocationRevision, &app.AutoCreateMembers, &app.AutoReactivateMembers, &app.UsernameSource, &app.RejectMissingUsername)
	app.CreatedAt, app.UpdatedAt = app.CreatedAt.UTC(), app.UpdatedAt.UTC()
	app.AuthorizationVerifiedAt = app.AuthorizationVerifiedAt.UTC()
	return app, encrypted, storageError(err)
}

// dingTalkProviderID resolves the organization-only operator interface when it has one match.
func dingTalkProviderID(ctx context.Context, db queryer, organizationID, providerID string) (string, error) {
	if !ValidID(organizationID, OrganizationKind) || providerID != "" && !validProviderID(providerID) {
		return "", ErrInvalid
	}
	if providerID != "" {
		return providerID, nil
	}
	var found *string
	var count int
	err := db.QueryRow(ctx, "SELECT min(provider_id::text), count(*) FROM dingtalk_applications WHERE organization_id=$1", ParseKey[Organization](organizationID)).Scan(&found, &count)
	if err != nil {
		return "", err
	}
	if count > 1 {
		return "", ErrConflict
	}
	if found == nil {
		return "", ErrNotFound
	}
	return *found, nil
}

func (applications *DingTalkApplications) Inspect(ctx context.Context, organizationID string) (DingTalkApplication, error) {
	return applications.InspectSource(ctx, organizationID, "")
}

func (applications *DingTalkApplications) InspectSource(ctx context.Context, organizationID, providerID string) (DingTalkApplication, error) {
	providerID, err := dingTalkProviderID(ctx, applications.store.pool, organizationID, providerID)
	if err != nil {
		return DingTalkApplication{}, err
	}
	app, _, err := readApplication(applications.store.pool.QueryRow(ctx, "SELECT "+providerReadColumns(applicationColumns)+" FROM dingtalk_applications WHERE organization_id=$1 AND provider_id=$2", keyOf[Organization](organizationID), providerID))
	return app, err
}

func credentialAAD(kind string, org OrganizationID, provider ProviderID, tenant, client string, revision int64) ([]byte, error) {
	if !org.Valid() || !provider.Valid() {
		return nil, ErrProviderConfiguration
	}
	return json.Marshal([]any{"MemberID provider credential v2", kind, org.canonicalUUID(), provider.canonicalUUID(), tenant, client, revision})
}

func applicationAAD(app DingTalkApplication) ([]byte, error) {
	return credentialAAD("dingtalk", ParseKey[Organization](app.OrganizationID), ParseKey[Provider](app.ProviderID), app.CorpID, app.ClientID, app.Revision)
}

// Load supplies credentials only to trusted, in-process provider operations.
func (applications *DingTalkApplications) Load(ctx context.Context, organizationID string) (DingTalkCredentials, error) {
	return applications.loadSource(ctx, organizationID, "")
}

func (applications *DingTalkApplications) loadSource(ctx context.Context, organizationID, providerID string) (DingTalkCredentials, error) {
	providerID, err := dingTalkProviderID(ctx, applications.store.pool, organizationID, providerID)
	if err != nil {
		return DingTalkCredentials{}, err
	}
	app, encrypted, err := readApplication(applications.store.pool.QueryRow(ctx, "SELECT "+providerReadColumns(applicationColumns)+" FROM dingtalk_applications WHERE organization_id=$1 AND provider_id=$2", keyOf[Organization](organizationID), providerID))
	if err != nil {
		return DingTalkCredentials{}, err
	}
	aad, err := applicationAAD(app)
	if err != nil {
		return DingTalkCredentials{}, err
	}
	secret, err := applications.cipher.Open(nil, nil, encrypted, aad)
	if err != nil {
		return DingTalkCredentials{}, ErrProviderConfiguration
	}
	return DingTalkCredentials{app, string(secret)}, nil
}

func (applications *DingTalkApplications) Configure(ctx context.Context, principal Principal, organizationID string, input DingTalkApplicationInput) (DingTalkApplication, error) {
	if !principal.installation() {
		return DingTalkApplication{}, ErrForbidden
	}
	return applications.ConfigureSource(ctx, principal, organizationID, "", input)
}

func (applications *DingTalkApplications) ConfigureSource(ctx context.Context, principal Principal, organizationID, providerID string, input DingTalkApplicationInput) (DingTalkApplication, error) {
	if !principal.installation() {
		return DingTalkApplication{}, ErrForbidden
	}
	if !dingtalk.ValidCredentials(input.CorpID, input.ClientID, input.ClientSecret) {
		return DingTalkApplication{}, ErrInvalid
	}
	return applications.configure(ctx, principal, organizationID, providerID, ProviderInput{
		TenantID: input.CorpID, ClientID: input.ClientID, ClientSecret: input.ClientSecret, ExpectedRevision: input.ExpectedRevision,
	}, false)
}

func (applications *DingTalkApplications) configure(ctx context.Context, principal Principal, organizationID, providerID string, input ProviderInput, editPresentation bool) (DingTalkApplication, error) {
	if !principal.management() && !principal.installation() {
		return DingTalkApplication{}, ErrForbidden
	}
	if !validProviderInput(organizationID, providerID, input, editPresentation) || input.ClientSecret != "" && !dingtalk.ValidCredentials(input.TenantID, input.ClientID, input.ClientSecret) {
		return DingTalkApplication{}, ErrInvalid
	}
	organization, err := applications.store.Organization(ctx, ParseKey[Organization](organizationID))
	if err != nil {
		return DingTalkApplication{}, err
	}
	if organization.Status != "enabled" {
		return DingTalkApplication{}, ErrIneligible
	}
	var current DingTalkApplication
	var encrypted []byte
	if providerID != "" || !editPresentation {
		current, err = applications.InspectSource(ctx, organizationID, providerID)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return DingTalkApplication{}, err
		}
	}
	exists := current.ProviderID != ""
	if exists && (current.Revision != input.ExpectedRevision || current.CorpID != input.TenantID || current.ClientID != input.ClientID) ||
		!exists && (input.ExpectedRevision != 0 || providerID != "" || input.ClientSecret == "") {
		return DingTalkApplication{}, ErrConflict
	}
	var allocated ProviderID
	candidate := current
	if !exists {
		allocated, err = newResourceKey[Provider]()
		if err != nil {
			return DingTalkApplication{}, err
		}
		candidate = DingTalkApplication{OrganizationID: organizationID, ProviderID: allocated.String(), CorpID: input.TenantID, ClientID: input.ClientID, DisplayName: "DingTalk", Enabled: true}
	}
	if editPresentation {
		candidate.DisplayName, candidate.Enabled = input.DisplayName, *input.Enabled
	}
	if input.AutoCreateMembers != nil {
		if *input.AutoCreateMembers && organizationID == applications.store.systemOrganizationID {
			return DingTalkApplication{}, ErrInvalid
		}
		candidate.AutoCreateMembers = *input.AutoCreateMembers
	}
	if input.AutoReactivateMembers != nil {
		candidate.AutoReactivateMembers = *input.AutoReactivateMembers
	}
	if !input.applyUsernameRule(&candidate.UsernameSource, &candidate.RejectMissingUsername) || organizationID == applications.store.systemOrganizationID && candidate.UsernameSource != "none" {
		return DingTalkApplication{}, ErrInvalid
	}
	checked := input.ClientSecret != ""
	secretChanged := checked
	if checked {
		if err := applications.checker.CheckAuthorization(ctx, input.TenantID, input.ClientID, input.ClientSecret); err != nil {
			return DingTalkApplication{}, ErrProviderUnavailable
		}
		if exists {
			credentials, err := applications.loadSource(ctx, organizationID, current.ProviderID)
			if err != nil {
				return DingTalkApplication{}, err
			}
			secretChanged = subtle.ConstantTimeCompare([]byte(credentials.Secret), []byte(input.ClientSecret)) != 1
		}
	}
	// A revision change also rebinds the encrypted secret to the new revision.
	changed := secretChanged || candidate.DisplayName != current.DisplayName || candidate.Enabled != current.Enabled || candidate.AutoCreateMembers != current.AutoCreateMembers || candidate.AutoReactivateMembers != current.AutoReactivateMembers || candidate.UsernameSource != current.UsernameSource || candidate.RejectMissingUsername != current.RejectMissingUsername
	if changed {
		secret := input.ClientSecret
		if !checked {
			credentials, err := applications.loadSource(ctx, organizationID, current.ProviderID)
			if err != nil {
				return DingTalkApplication{}, err
			}
			secret = credentials.Secret
		}
		candidate.Revision++
		aad, err := applicationAAD(candidate)
		if err != nil {
			return DingTalkApplication{}, err
		}
		encrypted = applications.cipher.Seal(nil, nil, []byte(secret), aad)
	}
	var callback []byte
	var next int64
	if update := input.DirectoryCallback; update != nil {
		if !exists || !editPresentation || update.ExpectedRevision == nil || *update.ExpectedRevision < 0 || *update.ExpectedRevision == math.MaxInt64 {
			return DingTalkApplication{}, ErrInvalid
		}
		next = *update.ExpectedRevision + 1
		value := dingtalk.Callback{Token: update.Token, EncryptionKey: update.EncryptionKey}
		if !value.Valid() {
			return DingTalkApplication{}, ErrInvalid
		}
		aad, err := candidate.callbackAAD(next)
		if err != nil {
			return DingTalkApplication{}, err
		}
		data, err := json.Marshal(value)
		if err != nil {
			return DingTalkApplication{}, err
		}
		callback = applications.cipher.Seal(nil, nil, data, aad)
	}
	var result DingTalkApplication
	err = pgx.BeginFunc(ctx, applications.store.pool, func(tx pgx.Tx) error {
		err := lockProviderManagement(ctx, tx, &principal, organization, current.Provider(), exists && current.Enabled && !candidate.Enabled, providerWriteRequirements(organizationID, "dingtalk", current.ProviderID, input.Enabled != nil)...)
		if err != nil {
			return err
		}
		if exists {
			locked, _, err := readApplication(tx.QueryRow(ctx, "SELECT "+providerReadColumns(applicationColumns)+" FROM dingtalk_applications WHERE organization_id=$1 AND provider_id=$2 FOR UPDATE", keyOf[Organization](organizationID), current.ProviderID))
			if err != nil {
				return err
			}
			if locked.Revision != current.Revision || locked.AuthorizationRevision != current.AuthorizationRevision {
				return ErrConflict
			}
			if callback != nil {
				tag, err := tx.Exec(ctx, `UPDATE dingtalk_applications SET callback_ciphertext=$2,callback_revision=$3,updated_at=clock_timestamp()
 WHERE provider_id=$1 AND callback_revision=$4`, candidate.ProviderID, callback, next, next-1)
				if err != nil {
					return err
				}
				if tag.RowsAffected() != 1 {
					return ErrConflict
				}
			}
			if !changed && (!checked || locked.AuthorizationStatus == "active") {
				result = locked
				if callback == nil && input.ProfileMapping == nil {
					current.profileMapping, result.profileMapping, err = configureMapping(ctx, tx, result.ProviderID, nil)
					return err
				}
			} else {
				result, _, err = readApplication(tx.QueryRow(ctx, `UPDATE dingtalk_applications
 SET secret_ciphertext=COALESCE($3,secret_ciphertext),revision=$4,display_name=$5,enabled=$6,auto_create_members=$8,auto_reactivate_members=$9,username_source=$10,reject_missing_username=$11,
 authorization_status=CASE WHEN $7 THEN 'active' ELSE authorization_status END,
 authorization_revision=authorization_revision+CASE WHEN $7 THEN 1 ELSE 0 END,
 directory_revision=directory_revision+CASE WHEN $7 AND authorization_status<>'active' THEN 1 ELSE 0 END,
 authorization_verified_at=CASE WHEN $7 THEN clock_timestamp() ELSE authorization_verified_at END,updated_at=clock_timestamp()
 WHERE organization_id=$1 AND provider_id=$2 RETURNING `+applicationColumns, keyOf[Organization](organizationID), current.ProviderID, encrypted, candidate.Revision, candidate.DisplayName, candidate.Enabled, checked, candidate.AutoCreateMembers, candidate.AutoReactivateMembers, candidate.UsernameSource, candidate.RejectMissingUsername))
			}
		} else {
			if !editPresentation {
				_, err := dingTalkProviderID(ctx, tx, organizationID, "")
				if err == nil {
					return ErrConflict
				}
				if !errors.Is(err, ErrNotFound) {
					return err
				}
			}
			result, _, err = readApplication(tx.QueryRow(ctx, `INSERT INTO dingtalk_applications
 (organization_id,provider_id,corp_id,client_id,revision,secret_ciphertext,display_name,enabled,auto_create_members,auto_reactivate_members,username_source,reject_missing_username)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING `+applicationColumns, keyOf[Organization](organizationID), allocated, input.TenantID, input.ClientID, candidate.Revision, encrypted, candidate.DisplayName, candidate.Enabled, candidate.AutoCreateMembers, candidate.AutoReactivateMembers, candidate.UsernameSource, candidate.RejectMissingUsername))
		}
		if err != nil {
			return err
		}
		current.profileMapping, result.profileMapping, err = configureMapping(ctx, tx, result.ProviderID, input.ProfileMapping)
		if err != nil {
			return err
		}
		result.callbackRevision = next
		return finishProviderManagement(ctx, tx, principal, result.OrganizationID, current.Provider(), result.Provider(), exists && secretChanged)
	})
	return result, err
}
