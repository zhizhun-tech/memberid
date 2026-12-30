package identity

import (
	"context"
	"math"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/authorization"
)

func providerReadColumns(columns string) string {
	if currentFormat == source52 {
		return strings.TrimSuffix(columns, "auto_reactivate_members,username_source,reject_missing_username") + "false,'none',false"
	}
	return columns
}

type Provider struct {
	ProfileMapping         *ProfileMapping `json:"profileMapping,omitempty"`
	DirectoryEventsEnabled bool            `json:"directoryEventsEnabled,omitempty"`
	CallbackRevision       int64           `json:"callbackRevision,omitempty"`
	DirectoryCallbackURL   string          `json:"directoryCallbackUrl,omitempty"`
	UsernameSource         string          `json:"usernameSource"`
	RejectMissingUsername  bool            `json:"rejectMissingUsername"`
	ID                     string          `json:"id"`
	Type                   string          `json:"type"`
	DisplayName            string          `json:"displayName"`
	TenantID               string          `json:"tenantId"`
	ClientID               string          `json:"clientId"`
	Enabled                bool            `json:"enabled"`
	AutoCreateMembers      bool            `json:"autoCreateMembers"`
	AutoReactivateMembers  bool            `json:"autoReactivateMembers"`
	AuthorizationStatus    string          `json:"authorizationStatus"`
	Revision               int64           `json:"revision"`
	CreatedAt              time.Time       `json:"createdAt"`
}

type DirectoryCallbackInput struct {
	ExpectedRevision *int64 `json:"expectedRevision"`
	Token            string `json:"token"`
	EncryptionKey    string `json:"encryptionKey"`
}

type ProviderInput struct {
	ProfileMapping         *ProfileMapping         `json:"profileMapping"`
	DirectoryEventsEnabled *bool                   `json:"directoryEventsEnabled"`
	DirectoryCallback      *DirectoryCallbackInput `json:"directoryCallback"`
	UsernameSource         *string                 `json:"usernameSource"`
	RejectMissingUsername  *bool                   `json:"rejectMissingUsername"`
	DisplayName            string                  `json:"displayName"`
	TenantID               string                  `json:"tenantId"`
	ClientID               string                  `json:"clientId"`
	ClientSecret           string                  `json:"clientSecret"`
	Enabled                *bool                   `json:"enabled"`
	AutoCreateMembers      *bool                   `json:"autoCreateMembers"`
	AutoReactivateMembers  *bool                   `json:"autoReactivateMembers"`
	ExpectedRevision       int64                   `json:"expectedRevision"`
}

func (service *ManagementService) ConfigureProvider(ctx context.Context, principal Principal, organizationID, kind, id string, input ProviderInput) (Provider, error) {
	if !principal.management() {
		return Provider{}, ErrForbidden
	}
	if input.DirectoryCallback != nil && id == "" || input.DirectoryEventsEnabled != nil && (kind != "feishu" || id == "") {
		return Provider{}, ErrInvalid
	}
	dingTalk, feishu := service.dingTalk, service.feishu
	var store *Store
	switch kind {
	case "dingtalk":
		if dingTalk == nil {
			return Provider{}, ErrProviderUnavailable
		}
		store = dingTalk.store
	case "feishu":
		if feishu == nil {
			return Provider{}, ErrProviderUnavailable
		}
		store = feishu.store
	default:
		return Provider{}, ErrInvalid
	}
	if input.ProfileMapping != nil && (id == "" || organizationID == store.systemOrganizationID || (kind == "dingtalk" && input.ProfileMapping.DisplayName == "englishName")) {
		return Provider{}, ErrInvalid
	}
	// This early decision avoids unnecessary provider I/O. The save transaction
	// makes the authoritative decision after verification completes.
	if err := authorizeAll(ctx, store.pool, principal, providerWriteRequirements(organizationID, kind, id, input.Enabled != nil)...); err != nil {
		return Provider{}, err
	}
	switch kind {
	case "dingtalk":
		app, err := dingTalk.configure(ctx, principal, organizationID, id, input, true)
		return app.Provider(), err
	case "feishu":
		return feishu.configure(ctx, principal, organizationID, id, input)
	default:
		return Provider{}, ErrInvalid
	}
}

func validProviderInput(organizationID, providerID string, input ProviderInput, console bool) bool {
	return ValidID(organizationID, OrganizationKind) && (providerID == "" || validProviderID(providerID)) &&
		input.ExpectedRevision >= 0 && input.ExpectedRevision < math.MaxInt64 &&
		(!console || validText(input.DisplayName, 128) && input.Enabled != nil)
}

func (app DingTalkApplication) Provider() Provider {
	return Provider{app.profileMapping, false, app.callbackRevision, "", app.UsernameSource, app.RejectMissingUsername, app.ProviderID, "dingtalk", app.DisplayName, app.CorpID, app.ClientID, app.Enabled, app.AutoCreateMembers, app.AutoReactivateMembers, app.AuthorizationStatus, app.Revision, app.CreatedAt}
}

func (service *ManagementService) Providers(ctx context.Context, principal Principal, organizationID string) ([]Provider, error) {
	store := service.store
	if err := store.authorizeManagementRead(ctx, principal, providersResource.require(actionList, organizationID)); err != nil {
		return nil, err
	}
	return store.Providers(ctx, organizationID)
}

func (store *Store) Providers(ctx context.Context, organizationID string) ([]Provider, error) {
	if _, err := store.Organization(ctx, ParseKey[Organization](organizationID)); err != nil {
		return nil, err
	}
	rows, err := store.pool.Query(ctx, `SELECT provider_id,type,display_name,tenant_id,client_id,enabled,auto_create_members,auto_reactivate_members,username_source,reject_missing_username,authorization_status,providers.revision,created_at,callback_revision,events_enabled,coalesce(mapping.revision,0),coalesce(mapping.email_source,'none'),coalesce(mapping.display_name_source,'none'),mapping.work_fields
 FROM (
 SELECT provider_id,'dingtalk' AS type,display_name,corp_id AS tenant_id,client_id,enabled,auto_create_members,auto_reactivate_members,username_source,reject_missing_username,authorization_status,revision,created_at,callback_revision,false AS events_enabled
 FROM dingtalk_applications WHERE organization_id=$1
 UNION ALL
 SELECT provider_id,'feishu',display_name,tenant_key,client_id,enabled,auto_create_members,auto_reactivate_members,username_source,reject_missing_username,authorization_status,revision,created_at,callback_revision,events_enabled
 FROM feishu_applications WHERE organization_id=$1
 ) providers LEFT JOIN directory_profile_mappings mapping USING(provider_id) ORDER BY type,display_name,provider_id`, ParseKey[Organization](organizationID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []Provider{}
	for rows.Next() {
		var item Provider
		var mapping ProfileMapping
		if err := rows.Scan(&item.ID, &item.Type, &item.DisplayName, &item.TenantID, &item.ClientID, &item.Enabled, &item.AutoCreateMembers, &item.AutoReactivateMembers, &item.UsernameSource, &item.RejectMissingUsername, &item.AuthorizationStatus, &item.Revision, &item.CreatedAt, &item.CallbackRevision, &item.DirectoryEventsEnabled, &mapping.Revision, &mapping.Email, &mapping.DisplayName, &mapping.WorkFields); err != nil {
			return nil, err
		}
		if mapping.Revision > 0 {
			item.ProfileMapping = &mapping
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func lockProviderManagement(ctx context.Context, tx pgx.Tx, principal *Principal, observed Organization, source Provider, disabling bool, requirements ...authorization.Requirement) error {
	if !principal.management() && !principal.installation() {
		return ErrForbidden
	}
	if principal.management() || disabling {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
	}
	if err := authorizeAll(ctx, tx, *principal, requirements...); err != nil {
		return err
	}
	current, err := readOrganization(tx.QueryRow(ctx, "SELECT "+organizationColumns()+" FROM organizations WHERE id=$1 FOR UPDATE", keyOf[Organization](observed.ID)))
	if err != nil {
		return err
	}
	if current.Status != "enabled" || current.lifecycleRevision != observed.lifecycleRevision {
		return ErrIneligible
	}
	if disabling {
		table, err := providerDeletionTable(observed.ID, source.Type, source.ID)
		if err != nil {
			return err
		}
		impact, err := providerImpact(ctx, tx, *principal, "provider.disable", table, observed.ID, source.Type, source.ID)
		if err != nil {
			return err
		}
		if impact.Revision != source.Revision {
			return ErrConflict
		}
		if err := principal.confirmImpact(impact.AdministratorImpact, impact.AffectedMembers > 0); err != nil {
			return err
		}
		// Re-enabling a paused connection requires a new employment observation.
		_, err = tx.Exec(ctx, `UPDATE member_auth_factor_bindings SET employment_confirmed_at=NULL WHERE organization_id=$1 AND provider_id=$2`, ParseKey[Organization](observed.ID), source.ID)
		return err
	}
	return nil
}

func finishProviderManagement(ctx context.Context, tx pgx.Tx, principal Principal, organizationID string, current, result Provider, credentialsUpdated bool) error {
	if !principal.management() && principal.reviewedImpact == nil {
		return nil
	}
	previous := map[string]any{}
	if current.Revision > 0 {
		previous = map[string]any{"profileMapping": current.ProfileMapping, "displayName": current.DisplayName, "enabled": current.Enabled, "autoCreateMembers": current.AutoCreateMembers, "autoReactivateMembers": current.AutoReactivateMembers, "usernameSource": current.UsernameSource, "rejectMissingUsername": current.RejectMissingUsername, "authorizationStatus": current.AuthorizationStatus}
	}
	return managementEvent(ctx, tx, principal, organizationID, "", "provider.configure", map[string]any{
		"providerId": result.ID, "type": result.Type, "displayName": result.DisplayName, "enabled": result.Enabled, "autoCreateMembers": result.AutoCreateMembers, "autoReactivateMembers": result.AutoReactivateMembers, "usernameSource": result.UsernameSource, "rejectMissingUsername": result.RejectMissingUsername,
		"created": current.Revision == 0, "credentialsUpdated": credentialsUpdated, "directoryCallbackUpdated": result.CallbackRevision != current.CallbackRevision,
		"directoryEventsEnabled": result.DirectoryEventsEnabled,
		"profileMapping":         result.ProfileMapping,
		"authorizationStatus":    result.AuthorizationStatus,
	}, previous)
}
