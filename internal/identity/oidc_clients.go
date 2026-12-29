package identity

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/zhizhun-tech/memberid/internal/authorization"
)

type OIDCClientRegistration struct {
	Client              OIDCClient `json:"-"`
	DisplayName         string
	OwnerOrganizationID string
	Enabled             bool
	Published           bool
	System              bool
	Revision            int64
	LoginRevision       int64
	RedirectRevisions   map[string]int64 `json:"-"`
	Retired             bool
}

// OIDCApplication contains only registration information safe to show to an
// administrator. Credential verifiers are never part of this projection.
type OIDCApplication struct {
	ClientCredentials                bool     `json:"clientCredentials,omitempty"`
	ClientID                         string   `json:"clientId"`
	DisplayName                      string   `json:"displayName"`
	OwnerOrganizationID              string   `json:"ownerOrganizationId"`
	Audience                         string   `json:"audience,omitempty"`
	RedirectURIs                     []string `json:"redirectUris"`
	PostLogoutRedirectURIs           []string `json:"postLogoutRedirectUris,omitempty"`
	BackchannelLogoutURI             string   `json:"backchannelLogoutUri,omitempty"`
	BackchannelLogoutSessionRequired bool     `json:"backchannelLogoutSessionRequired,omitempty"`
	AccountReturnURIs                []string `json:"accountReturnUris"`
	Preauthorized                    bool     `json:"preauthorized"`
	SubjectKind                      string   `json:"subjectKind"`
	EvidenceScope                    string   `json:"evidenceScope,omitempty"`
	EvidenceAudience                 string   `json:"evidenceAudience,omitempty"`
	Refresh                          bool     `json:"refresh"`
	Enabled                          bool     `json:"enabled"`
	Retired                          bool     `json:"retired,omitempty"`
	System                           bool     `json:"system"`
	Revision                         int64    `json:"revision"`
}

const OIDCOwnerOnly = "ownerOnly"
const OIDCEnrollable = "enrollable"

func (registration OIDCClientRegistration) audience() string {
	if registration.System || registration.Client.SubjectKind != "member" {
		return ""
	}
	if registration.Published {
		return OIDCEnrollable
	}
	return OIDCOwnerOnly
}

func (registration *OIDCClientRegistration) setAudience(audience string) error {
	if registration.System || registration.Client.SubjectKind != "member" {
		return ErrForbidden
	}
	switch audience {
	case OIDCOwnerOnly:
		registration.Published = false
	case OIDCEnrollable:
		registration.Published = true
	default:
		return ErrInvalid
	}
	return nil
}

func (registration OIDCClientRegistration) Application() OIDCApplication {
	client := registration.Client
	return OIDCApplication{
		ClientCredentials: client.ClientCredentials, ClientID: client.ID, DisplayName: registration.DisplayName, Audience: registration.audience(),
		OwnerOrganizationID:  registration.OwnerOrganizationID,
		BackchannelLogoutURI: client.BackchannelLogoutURI, BackchannelLogoutSessionRequired: client.BackchannelLogoutSessionRequired,
		RedirectURIs: append([]string{}, client.RedirectURIs...), PostLogoutRedirectURIs: client.PostLogoutRedirectURIs,
		Refresh:           client.Refresh,
		AccountReturnURIs: client.AccountReturnURIs, Preauthorized: client.Preauthorized,
		SubjectKind: client.SubjectKind, EvidenceScope: client.EvidenceScope, EvidenceAudience: client.EvidenceAudience,
		Enabled: registration.Enabled, Retired: registration.Retired, System: registration.System, Revision: registration.Revision,
	}
}

const oidcClientInsertColumns = "display_name,enabled,system,revision,registration,owner_organization_id"

func oidcClientColumns() string {
	const columns = oidcClientInsertColumns + ",published,client_id,login_organization_id,"
	if currentFormat == source52 {
		return columns + "revision,false,'{}'::jsonb"
	}
	return columns + "login_revision,(SELECT retired FROM resource_ids WHERE id=oidc_clients.client_id AND kind='oidcApplication'),redirect_revisions"
}

func scanOIDCClient(row pgx.Row) (OIDCClientRegistration, error) {
	var registration OIDCClientRegistration
	err := row.Scan(&registration.DisplayName, &registration.Enabled, &registration.System, &registration.Revision,
		&registration.Client, ScanKey[Organization](&registration.OwnerOrganizationID), &registration.Published,
		ScanKey[OIDCApplication](&registration.Client.ID), ScanOptionalKey[Organization](&registration.Client.OrganizationID), &registration.LoginRevision, &registration.Retired, &registration.RedirectRevisions)
	return registration, storageError(err)
}

func (store *Store) OIDCClient(ctx context.Context, id string) (OIDCClientRegistration, error) {
	return ReadOIDCClient(ctx, store.pool, id)
}

func ReadOIDCClient(ctx context.Context, db queryer, id string) (OIDCClientRegistration, error) {
	key := ParseKey[OIDCApplication](id)
	if !key.Valid() {
		return OIDCClientRegistration{}, ErrNotFound
	}
	return scanOIDCClient(db.QueryRow(ctx, "SELECT "+oidcClientColumns()+" FROM oidc_clients WHERE client_id=$1", key))
}

func LockOIDCClient(ctx context.Context, tx pgx.Tx, id string) (OIDCClientRegistration, error) {
	key := ParseKey[OIDCApplication](id)
	if !key.Valid() {
		return OIDCClientRegistration{}, ErrNotFound
	}
	return scanOIDCClient(tx.QueryRow(ctx, "SELECT "+oidcClientColumns()+" FROM oidc_clients WHERE client_id=$1 FOR SHARE", key))
}

type OIDCClientCapabilities struct {
	ServiceKeys       bool
	Delegation        bool
	ClientCredentials bool
	ActiveClients     int
	ManagementAccess  bool
	ManagementCLI     bool
	Refresh           bool
	EvidenceScopes    []string
}

func (store *Store) OIDCClientCapabilities(ctx context.Context) (OIDCClientCapabilities, error) {
	var capabilities OIDCClientCapabilities
	err := store.pool.QueryRow(ctx, `SELECT count(*),COALESCE(bool_or(registration @> '{"clientCredentials":true}'),false),COALESCE(bool_or(system AND registration @> '{"managementAccess":true}'),false),COALESCE(bool_or(system AND registration @> '{"managementCli":true}'),false),
 COALESCE(bool_or(can_renew AND registration @> '{"refresh":true}'),false),
 COALESCE(array_agg(DISTINCT registration->>'evidenceScope' ORDER BY registration->>'evidenceScope')
 FILTER (WHERE registration->>'evidenceScope' IS NOT NULL),'{}'),
 EXISTS(SELECT FROM service_keys k WHERE `+eligibleServiceKey+`),
		EXISTS(SELECT 1 FROM oauth_api_delegations d
 JOIN oidc_clients c ON c.client_id=d.client_id JOIN oauth_api_resources s ON s.id=d.source_id JOIN oauth_api_resources t ON t.id=d.target_id
 WHERE NOT d.withdrawn AND c.enabled AND s.enabled AND t.enabled AND (d.secret_sha256 IS NOT NULL OR d.service_actor IS NOT NULL)
 AND d.approved_by @> ARRAY[d.organization_id,c.owner_organization_id,s.owner_organization_id,t.owner_organization_id])
 FROM oidc_clients CROSS JOIN LATERAL (
    SELECT registration @> '{"subjectKind":"member"}' AND NOT registration @> '{"managementCli":true}'
       AND registration->>'secret_sha256' ~ '^[0-9a-fA-F]{64}$'
       AND registration->'redirect_uris'->>0 IS NOT NULL AS can_renew
 ) eligibility WHERE enabled`).Scan(&capabilities.ActiveClients, &capabilities.ClientCredentials, &capabilities.ManagementAccess, &capabilities.ManagementCLI, &capabilities.Refresh, &capabilities.EvidenceScopes, &capabilities.ServiceKeys, &capabilities.Delegation)
	return capabilities, err
}

func insertOIDCClient(ctx context.Context, tx pgx.Tx, id ApplicationID, registration OIDCClientRegistration) error {
	_, err := tx.Exec(ctx, `INSERT INTO oidc_clients(client_id,`+oidcClientInsertColumns+`,login_organization_id)
 VALUES($1,$2,$3,$4,$5,$6::jsonb-'client_id'-'organizationId',$7,$8)`,
		id, registration.DisplayName, registration.Enabled, registration.System, registration.Revision, registration.Client,
		keyOf[Organization](registration.OwnerOrganizationID), OptionalKey[Organization](registration.Client.OrganizationID))
	return storageError(err)
}

type OIDCApplicationDirectory struct {
	Items         []OIDCApplication `json:"items"`
	Organizations []Organization    `json:"organizations"`
}

func (service *ManagementService) OIDCApplications(ctx context.Context, principal Principal, ownerID string) (OIDCApplicationDirectory, error) {
	store := service.store
	requirement := oidcClientsResource.require(actionList)
	if ownerID != "" {
		requirement = organizationOIDCClientsResource.require(actionList, ownerID)
	}
	if err := store.authorizeManagementRead(ctx, principal, requirement); err != nil {
		return OIDCApplicationDirectory{}, err
	}
	directory := OIDCApplicationDirectory{Items: []OIDCApplication{}, Organizations: []Organization{}}
	rows, err := store.pool.Query(ctx, "SELECT "+oidcClientColumns()+" FROM oidc_clients WHERE ($1::uuid IS NULL OR owner_organization_id=$1) ORDER BY client_id", OptionalKey[Organization](ownerID))
	if err != nil {
		return directory, err
	}
	clients, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (OIDCClientRegistration, error) {
		return scanOIDCClient(row)
	})
	if err != nil {
		return directory, err
	}
	for _, client := range clients {
		directory.Items = append(directory.Items, client.Application())
	}
	for after := ""; ; {
		page, err := service.Organizations(ctx, principal, after, 100)
		if err != nil {
			return directory, err
		}
		directory.Organizations = append(directory.Organizations, page.Items...)
		if page.NextAfter == "" {
			return directory, nil
		}
		after = page.NextAfter
	}
}

func (service *ManagementService) CreateOIDCApplication(ctx context.Context, principal Principal, ownerID string, application OIDCApplication, secretHash string, policy OIDCURLPolicy) (OIDCApplication, error) {
	requirements := []authorization.Requirement{oidcClientsResource.require(actionCreate)}
	if ownerID == "" {
		ownerID = service.store.systemOrganizationID
	} else {
		requirements[0] = organizationOIDCClientsResource.require(actionCreate, ownerID)
		if application.EvidenceScope != "" || application.EvidenceAudience != "" || application.Preauthorized {
			requirements = append(requirements, oidcClientsResource.require(actionCreate))
		}
	}
	registration := OIDCClientRegistration{
		DisplayName:         application.DisplayName,
		OwnerOrganizationID: ownerID,
		Client: OIDCClient{
			ClientCredentials: application.ClientCredentials, ID: application.ClientID, SecretSHA256: secretHash, SubjectKind: "member",
			OrganizationID: ownerID, RedirectURIs: application.RedirectURIs,
			PostLogoutRedirectURIs: application.PostLogoutRedirectURIs,
			BackchannelLogoutURI:   application.BackchannelLogoutURI, BackchannelLogoutSessionRequired: application.BackchannelLogoutSessionRequired,
			Refresh:           application.Refresh,
			AccountReturnURIs: application.AccountReturnURIs, Preauthorized: application.Preauthorized,
			EvidenceScope: application.EvidenceScope, EvidenceAudience: application.EvidenceAudience,
		},
	}
	if application.Audience != "" {
		if err := registration.setAudience(application.Audience); err != nil {
			return OIDCApplication{}, err
		}
	}
	return service.store.createOIDCClient(ctx, principal, registration, policy, requirements...)
}

func (store *Store) CreateOIDCClient(ctx context.Context, principal Principal, registration OIDCClientRegistration, policy OIDCURLPolicy) (OIDCApplication, error) {
	return store.createOIDCClient(ctx, principal, registration, policy, oidcClientsResource.require(actionCreate))
}

func (store *Store) createOIDCClient(ctx context.Context, principal Principal, registration OIDCClientRegistration, policy OIDCURLPolicy, requirements ...authorization.Requirement) (OIDCApplication, error) {
	var application OIDCApplication
	err := pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		var err error
		application, err = store.createOIDCClientTx(ctx, tx, principal, registration, policy, requirements...)
		return err
	})
	if err != nil {
		return OIDCApplication{}, err
	}
	return application, nil
}

// The caller holds managementLock through registration and credential delivery.
func (store *Store) createOIDCClientTx(ctx context.Context, tx pgx.Tx, principal Principal, registration OIDCClientRegistration, policy OIDCURLPolicy, requirements ...authorization.Requirement) (OIDCApplication, error) {
	if registration.Client.ManagementAccess && (!registration.System || registration.Client.SubjectKind != "member" || principal.kind != operatorPrincipal) {
		return OIDCApplication{}, ErrInvalid
	}
	if registration.Client.ID != "" {
		return OIDCApplication{}, ErrInvalid
	}
	id, err := newResourceKey[OIDCApplication]()
	if err != nil {
		return OIDCApplication{}, err
	}
	registration.Client.ID = id.String()
	if registration.DisplayName == "" && principal.kind == operatorPrincipal {
		registration.DisplayName = registration.Client.ID
	}
	if !validText(registration.DisplayName, 128) || ValidateOIDCClients([]OIDCClient{registration.Client}, policy) != nil {
		return OIDCApplication{}, ErrInvalid
	}
	if registration.System && (registration.Client.ClientCredentials || principal.kind != operatorPrincipal || registration.OwnerOrganizationID != store.systemOrganizationID || registration.Client.SubjectKind != "member" || registration.Client.OrganizationID != "") {
		return OIDCApplication{}, ErrForbidden
	}
	if !registration.System && registration.Client.SubjectKind == "member" {
		if registration.Client.OrganizationID != "" && registration.Client.OrganizationID != registration.OwnerOrganizationID {
			return OIDCApplication{}, ErrInvalid
		}
		registration.Client.OrganizationID = registration.OwnerOrganizationID
	} else if registration.Published {
		return OIDCApplication{}, ErrInvalid
	}
	registration.Enabled, registration.Revision = true, 1
	application := registration.Application()
	if err := authorizeAll(ctx, tx, principal, requirements...); err != nil {
		return OIDCApplication{}, err
	}
	if err := requireOIDCOrganization(ctx, tx, registration.Client.OrganizationID); err != nil {
		return OIDCApplication{}, err
	}
	if err := reserveEvidenceAudience(ctx, tx, registration.Client.EvidenceAudience); err != nil {
		return OIDCApplication{}, err
	}
	if err := insertOIDCClient(ctx, tx, id, registration); err != nil {
		return OIDCApplication{}, err
	}
	if registration.Published {
		if _, err := tx.Exec(ctx, "UPDATE oidc_clients SET published=true WHERE client_id=$1", id); err != nil {
			return OIDCApplication{}, err
		}
	}
	created := struct {
		OIDCApplication
		OwnerEnrolled bool `json:"ownerEnrolled,omitempty"`
	}{application, !registration.System && registration.Client.SubjectKind == "member"}
	if err := managementEvent(ctx, tx, principal, registration.OwnerOrganizationID, "", "oidc.application.create", created, nil); err != nil {
		return OIDCApplication{}, err
	}
	return application, nil
}

// The local operator command edits only the endpoint, never the network policy.
func (store *Store) SetBackchannelLogout(ctx context.Context, principal Principal, id string, revision int64, uri string, required bool, policy OIDCURLPolicy) (OIDCApplication, error) {
	if principal.kind != operatorPrincipal {
		return OIDCApplication{}, ErrForbidden
	}
	if revision < 1 {
		return OIDCApplication{}, ErrInvalid
	}
	return store.changeOIDCClient(ctx, principal, "", id, revision, actionUpdate, false, func(registration *OIDCClientRegistration) (bool, error) {
		client := &registration.Client
		client.BackchannelLogoutURI, client.BackchannelLogoutSessionRequired = uri, required
		if validateClients([]OIDCClient{*client}, policy, client.RedirectURIs, false) != nil {
			return false, ErrInvalid
		}
		return false, nil
	})
}

type OIDCApplicationChange struct {
	Retire                           *bool     `json:"retire"`
	BackchannelLogoutURI             *string   `json:"backchannelLogoutUri"`
	BackchannelLogoutSessionRequired *bool     `json:"backchannelLogoutSessionRequired"`
	ClientCredentials                *bool     `json:"clientCredentials"`
	ExpectedRevision                 int64     `json:"expectedRevision"`
	DisplayName                      string    `json:"displayName"`
	Audience                         *string   `json:"audience"`
	RedirectURIs                     []string  `json:"redirectUris"`
	PostLogoutRedirectURIs           []string  `json:"postLogoutRedirectUris"`
	AccountReturnURIs                *[]string `json:"accountReturnUris"`
	EvidenceScope                    *string   `json:"evidenceScope"`
	EvidenceAudience                 *string   `json:"evidenceAudience"`
	Preauthorized                    *bool     `json:"preauthorized"`
	Refresh                          bool      `json:"refresh"`
	Enabled                          *bool     `json:"enabled"`
}

func (service *ManagementService) UpdateOIDCApplication(ctx context.Context, principal Principal, ownerID, id string, change OIDCApplicationChange, policy OIDCURLPolicy) (OIDCApplication, error) {
	action := actionUpdate
	if change.Retire != nil {
		if !*change.Retire || change.Enabled != nil {
			return OIDCApplication{}, ErrInvalid
		}
		if principal.kind != memberPrincipal {
			return OIDCApplication{}, ErrForbidden
		}
		disabled := false
		change.Enabled = &disabled
	}
	if change.Enabled != nil {
		if change.BackchannelLogoutURI != nil || change.BackchannelLogoutSessionRequired != nil || change.ClientCredentials != nil || change.DisplayName != "" || change.Audience != nil || change.RedirectURIs != nil || change.PostLogoutRedirectURIs != nil || change.AccountReturnURIs != nil || change.Preauthorized != nil || change.EvidenceScope != nil || change.EvidenceAudience != nil || change.Refresh {
			return OIDCApplication{}, ErrInvalid
		}
		action = actionStatusUpdate
		if change.Retire != nil {
			action = actionDelete
		}
	}
	if change.ExpectedRevision < 1 || (change.EvidenceScope == nil) != (change.EvidenceAudience == nil) {
		return OIDCApplication{}, ErrInvalid
	}
	return service.store.changeOIDCClient(ctx, principal, ownerID, id, change.ExpectedRevision, action, false, func(registration *OIDCClientRegistration) (bool, error) {
		if change.Enabled != nil {
			registration.Enabled = *change.Enabled
			if change.Retire != nil {
				registration.Published = false
				registration.Retired = true
			}
			return registration.Retired, nil
		}
		if !validText(change.DisplayName, 128) {
			return false, ErrInvalid
		}
		if ownerID != "" {
			if change.EvidenceScope != nil || change.Preauthorized != nil {
				return false, ErrForbidden
			}
		}
		client := &registration.Client
		registeredRedirects := client.RedirectURIs
		if change.BackchannelLogoutURI != nil {
			client.BackchannelLogoutURI = *change.BackchannelLogoutURI
		}
		if change.BackchannelLogoutSessionRequired != nil {
			client.BackchannelLogoutSessionRequired = *change.BackchannelLogoutSessionRequired
		}
		if change.ClientCredentials != nil {
			client.ClientCredentials = *change.ClientCredentials
		}
		if change.EvidenceScope != nil {
			if client.SubjectKind != "member" {
				return false, ErrForbidden
			}
			client.EvidenceScope, client.EvidenceAudience = *change.EvidenceScope, *change.EvidenceAudience
		}
		if change.Audience != nil {
			if err := registration.setAudience(*change.Audience); err != nil {
				return false, err
			}
		}
		revoke := client.Refresh && !change.Refresh
		registration.DisplayName = change.DisplayName
		client.RedirectURIs, client.PostLogoutRedirectURIs = change.RedirectURIs, change.PostLogoutRedirectURIs
		client.Refresh = change.Refresh
		if change.AccountReturnURIs != nil {
			client.AccountReturnURIs = *change.AccountReturnURIs
		}
		if change.Preauthorized != nil {
			client.Preauthorized = *change.Preauthorized
		}
		if validateClients([]OIDCClient{*client}, policy, registeredRedirects, false) != nil {
			return false, ErrInvalid
		}
		return revoke, nil
	})
}

func (service *ManagementService) RotateOIDCApplicationSecret(ctx context.Context, principal Principal, ownerID, id string, revision int64, secretHash string) (OIDCApplication, error) {
	if revision < 1 {
		return OIDCApplication{}, ErrInvalid
	}
	return service.store.RotateOIDCClientSecret(ctx, principal, ownerID, id, revision, secretHash)
}

func (store *Store) RotateOIDCClientSecret(ctx context.Context, principal Principal, ownerID, id string, revision int64, secretHash string) (OIDCApplication, error) {
	return store.rotateClientSecret(ctx, principal, ownerID, id, revision, secretHash, nil)
}

func (store *Store) RotateOperatorClientSecret(ctx context.Context, principal Principal, id string, revision int64, secretHash string, deliver func() error) (OIDCApplication, error) {
	if principal.kind != operatorPrincipal {
		return OIDCApplication{}, ErrForbidden
	}
	if revision < 1 || deliver == nil {
		return OIDCApplication{}, ErrInvalid
	}
	return store.rotateClientSecret(ctx, principal, "", id, revision, secretHash, deliver)
}

func (store *Store) rotateClientSecret(ctx context.Context, principal Principal, ownerID, id string, revision int64, secretHash string, deliver func() error) (OIDCApplication, error) {
	if !validOIDCSecretHash(secretHash) {
		return OIDCApplication{}, ErrInvalid
	}
	return store.changeOIDCClient(ctx, principal, ownerID, id, revision, "credential.rotate", true, func(registration *OIDCClientRegistration) (bool, error) {
		if registration.Client.ManagementCLI {
			return false, ErrForbidden
		}
		registration.Client.SecretSHA256 = secretHash
		if deliver != nil {
			return false, deliver()
		}
		return false, nil
	})
}

// Registration validates each list for duplicates. Ordering and absent
// versus empty lists have no effect on the destinations a client can use.
func comparableApplication(app OIDCApplication) OIDCApplication {
	app.RedirectURIs = slices.Sorted(slices.Values(app.RedirectURIs))
	app.PostLogoutRedirectURIs = slices.Sorted(slices.Values(app.PostLogoutRedirectURIs))
	app.AccountReturnURIs = slices.Sorted(slices.Values(app.AccountReturnURIs))
	return app
}

// Bound the map to current destinations. A re-added callback starts again
// at the new edit revision even if the spelling is identical.
func (r OIDCClientRegistration) redirectRevisions(previous []string) map[string]int64 {
	current := make(map[string]int64)
	for _, uri := range r.Client.RedirectURIs {
		if !slices.Contains(previous, uri) {
			current[uri] = r.Revision
		} else if since := r.RedirectRevisions[uri]; since > 0 {
			current[uri] = since
		}
	}
	return current
}

func (store *Store) changeOIDCClient(ctx context.Context, principal Principal, ownerID, id string, revision int64, action string, operatorMayChangeSystem bool, change func(*OIDCClientRegistration) (bool, error)) (OIDCApplication, error) {
	if !validOIDCClientID(id) || revision < 1 && principal.kind != operatorPrincipal {
		return OIDCApplication{}, ErrInvalid
	}
	var result OIDCApplication
	err := pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		requirement := oidcClientResource.require(action, id)
		if ownerID != "" {
			requirement = organizationOIDCClientResource.require(action, ownerID, id)
		}
		if err := authorizeAll(ctx, tx, principal, requirement); err != nil {
			return err
		}
		registration, err := scanOIDCClient(tx.QueryRow(ctx, "SELECT "+oidcClientColumns()+" FROM oidc_clients WHERE client_id=$1 FOR UPDATE", ParseKey[OIDCApplication](id)))
		if err != nil {
			return err
		}
		if ownerID != "" {
			if registration.OwnerOrganizationID != ownerID {
				return ErrNotFound
			}
			if registration.Client.SubjectKind != "member" || registration.Client.OrganizationID != ownerID {
				return ErrForbidden
			}
		}
		if registration.System && !(principal.kind == operatorPrincipal && operatorMayChangeSystem) {
			return ErrForbidden
		}
		if registration.Retired {
			return ErrConflict
		}
		if action == "credential.rotate" && principal.kind != memberPrincipal && !principal.installation() {
			// A management application must not acquire another host's
			// existing authority by replacing its credentials.
			var inUse bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM management_application_identities i
 WHERE i.client_id=$1 AND (i.service_enabled OR EXISTS(SELECT FROM service_trust_bindings b WHERE b.identity_id=i.id AND b.trusted)))`,
				ParseKey[OIDCApplication](id)).Scan(&inUse); err != nil {
				return err
			}
			if inUse {
				return ErrForbidden
			}
		}
		if revision != 0 && registration.Revision != revision {
			return ErrConflict
		}
		previous := registration.Application()
		revoke, err := change(&registration)
		if err != nil {
			return err
		}
		if action != "credential.rotate" && reflect.DeepEqual(comparableApplication(previous), comparableApplication(registration.Application())) {
			result = previous
			return nil
		}
		if previous.EvidenceAudience != registration.Client.EvidenceAudience {
			if err := reserveEvidenceAudience(ctx, tx, registration.Client.EvidenceAudience); err != nil {
				return err
			}
		}
		if previous.Audience == OIDCEnrollable && !registration.Published {
			if err := withdrawServiceAccess(ctx, tx, id, registration.OwnerOrganizationID); err != nil {
				return err
			}
			if err := withdrawExternalOrganizations(ctx, tx, id, registration.OwnerOrganizationID); err != nil {
				return err
			}
		}
		// A pause preserves service grants and trust. Retirement also ends
		// them when the application was already paused.
		removedCredentials := previous.ClientCredentials && !registration.Client.ClientCredentials
		if registration.Retired || removedCredentials {
			if err := withdrawServiceAccess(ctx, tx, id, ""); err != nil {
				return err
			}
		}
		// Management and SCIM tokens issued before the pause stay invalid.
		if action == "credential.rotate" || previous.Enabled && !registration.Enabled || removedCredentials {
			// Name lookup can outlive every optional grant, including for an
			// owner identity that has never been assigned a directory grant.
			if _, err := tx.Exec(ctx, `UPDATE management_application_identities i SET revision=revision+1,token_floor=revision+1
 WHERE client_id=$1 AND (`+applicationIdentityHasGrant+` OR EXISTS (
 SELECT FROM management_application_tokens t WHERE t.identity_id=i.id AND t.scim_scopes IS NOT NULL))`, keyOf[OIDCApplication](id)); err != nil {
				return err
			}
		}
		// Keep recipient_revision as the binding for historical API decisions.
		// Neither redirect edits nor a temporary pause withdraw authorizations.
		client := registration.Client
		loginChanged := registration.Retired ||
			previous.Refresh != client.Refresh ||
			previous.Preauthorized != client.Preauthorized || previous.EvidenceScope != client.EvidenceScope ||
			previous.EvidenceAudience != client.EvidenceAudience
		registration.Revision++
		if _, err := tx.Exec(ctx, `UPDATE oidc_clients SET display_name=$2,enabled=$3,revision=$4,
 registration=$5::jsonb-'client_id'-'organizationId',published=$6,login_organization_id=$7,
 login_revision=CASE WHEN $8 THEN $4 ELSE login_revision END,
 redirect_revisions=$9 WHERE client_id=$1`,
			keyOf[OIDCApplication](id), registration.DisplayName, registration.Enabled, registration.Revision, registration.Client,
			registration.Published, OptionalKey[Organization](client.OrganizationID), loginChanged, registration.redirectRevisions(previous.RedirectURIs)); err != nil {
			return storageError(err)
		}
		var removedScopes []string
		if previous.EvidenceScope != "" && (previous.EvidenceScope != registration.Client.EvidenceScope || previous.EvidenceAudience != registration.Client.EvidenceAudience) {
			removedScopes = append(removedScopes, previous.EvidenceScope)
		}
		if revoke || len(removedScopes) > 0 {
			if _, err := tx.Exec(ctx, `UPDATE oidc_grants SET revoked_at=$2 WHERE client_id=$1 AND revoked_at IS NULL
 AND ($3 OR (data->'scopes') ?| $4::text[])`, ParseKey[OIDCApplication](id), time.Now().UTC(), revoke, removedScopes); err != nil {
				return err
			}
		}
		if registration.Retired {
			if _, err := removeEnrollments(ctx, tx, id, "", ""); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "UPDATE resource_ids SET retired=true WHERE id=$1 AND kind='oidcApplication'", keyOf[OIDCApplication](id)); err != nil {
				return err
			}
		}
		result = registration.Application()
		if action == actionStatusUpdate {
			return managementEvent(ctx, tx, principal, registration.OwnerOrganizationID, "", "oidc.application."+action,
				map[string]any{"clientId": id, "displayName": result.DisplayName, "enabled": result.Enabled, "revision": result.Revision},
				map[string]any{"enabled": previous.Enabled, "revision": previous.Revision})
		}
		before, err := json.Marshal(previous)
		if err != nil {
			return err
		}
		var values map[string]any
		if err := json.Unmarshal(before, &values); err != nil {
			return err
		}
		return managementEvent(ctx, tx, principal, registration.OwnerOrganizationID, "", "oidc.application."+action, result, values)
	})
	if err != nil {
		return OIDCApplication{}, err
	}
	return result, nil
}

func requireOIDCOrganization(ctx context.Context, tx pgx.Tx, id string) error {
	if id == "" {
		return nil
	}
	var exists bool
	err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM organizations WHERE id=$1)", keyOf[Organization](id)).Scan(&exists)
	if err == nil && !exists {
		return ErrInvalid
	}
	return err
}

func importOIDCClients(ctx context.Context, tx pgx.Tx, registrations []OIDCClientRegistration) error {
	for _, registration := range registrations {
		if !validText(registration.DisplayName, 128) || !legacyClientID.MatchString(registration.Client.ID) || !validOIDCSecretHash(registration.Client.SecretSHA256) {
			return errors.New("invalid legacy OIDC client registration")
		}
		registration.Enabled, registration.Revision = true, 1
		registration.OwnerOrganizationID = "org_system" // Imported before the schema 38 rekey.
		if _, err := tx.Exec(ctx, "INSERT INTO oidc_clients(client_id,"+oidcClientInsertColumns+") VALUES($1,$2,$3,$4,$5,$6,$7)", registration.Client.ID, registration.DisplayName, true, registration.System, registration.Revision, registration.Client, registration.OwnerOrganizationID); err != nil {
			return err
		}
	}
	return nil
}
