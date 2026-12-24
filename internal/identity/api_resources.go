package identity

import (
	"context"
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const CurrentOrganizationPath = "/api/me/organization"
const UserInfoPath = "/oauth/userinfo"

type APIScope struct {
	ID           string `json:"id,omitempty"`
	Name         string `json:"name"`
	Description  string `json:"description"`
	Mode         string `json:"mode,omitempty"`
	ConsentBy    string `json:"consentBy,omitempty"`
	ClientPolicy string `json:"clientPolicy,omitempty"`
}

// Scopes read during a legacy upgrade have no mode.
func (s APIScope) AllowsMember() bool {
	return s.Mode == "" || s.Mode == "delegated" || s.Mode == "both"
}

func (s APIScope) AllowsApplication() bool {
	return s.Mode == "application" || s.Mode == "both"
}

func explicitModes(scopes, previous []APIScope) []APIScope {
	out := slices.Clone(scopes)
	for i := range out {
		if out[i].Mode == "" {
			out[i].Mode = "delegated"
		}
		if out[i].AllowsMember() && out[i].ClientPolicy == "" && currentFormat != source52 {
			out[i].ClientPolicy = "open"
			for _, old := range previous {
				if old.Name == out[i].Name && old.AllowsMember() && old.ClientPolicy != "open" {
					out[i].ClientPolicy = "restricted"
				}
			}
		}
		if out[i].AllowsMember() && out[i].ConsentBy == "" {
			// A full replacement from an older client cannot relax a rule.
			out[i].ConsentBy = "member"
			for _, old := range previous {
				if old.Name == out[i].Name && old.ConsentBy == "administrator" {
					out[i].ConsentBy = old.ConsentBy
				}
			}
		}
	}
	return out
}

type APIResource struct {
	ID                  string     `json:"id"`
	OwnerOrganizationID string     `json:"ownerOrganizationId"`
	ResourceURI         string     `json:"resourceUri"`
	DefaultURI          string     `json:"defaultUri"`
	CustomURIs          []string   `json:"customUris"`
	DisplayName         string     `json:"displayName"`
	Scopes              []APIScope `json:"scopes"`
	Enabled             bool       `json:"enabled"`
	RecoverUntil        *time.Time `json:"recoverUntil,omitempty"`
	RestoreEnabled      *bool      `json:"restoreEnabled,omitempty"`
	Revision            int64      `json:"revision"`
}

// The default is derived for all registrations, including existing HTTPS
// resources. Keep their original recipient for previously issued grants.
func (r *APIResource) setURIs() {
	r.DefaultURI = "api://" + r.ID
	r.CustomURIs = []string{}
	if r.ResourceURI == "" {
		r.ResourceURI = r.DefaultURI
	} else if r.ResourceURI != r.DefaultURI {
		r.CustomURIs = append(r.CustomURIs, r.ResourceURI)
	}
}

// APIScopeInputs applies the same strict field rules as nested access
// decisions. Stored registrations continue to use []APIScope.
type APIScopeInputs []APIScope

func (in *APIScopeInputs) UnmarshalJSON(raw []byte) error {
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil || entries == nil {
		return ErrInvalid
	}
	scopes := make([]APIScope, len(entries))
	for i, entry := range entries {
		var mode, id, consent, policy *string
		if err := decodeAccessFields(entry, map[string]any{
			"id":   &id,
			"name": &scopes[i].Name, "description": &scopes[i].Description,
			"mode": &mode, "consentBy": &consent,
			"clientPolicy": &policy,
		}); err != nil || mode != nil && *mode == "" || consent != nil && *consent == "" {
			return ErrInvalid
		}
		if consent != nil {
			scopes[i].ConsentBy = *consent
		}
		if policy != nil {
			if *policy == "" {
				return ErrInvalid
			}
			scopes[i].ClientPolicy = *policy
		}
		if mode != nil {
			scopes[i].Mode = *mode
		}
		if id != nil {
			if !ParseKey[APIScope](*id).Valid() {
				return ErrInvalid
			}
			scopes[i].ID = *id
		}
	}
	*in = scopes
	return nil
}

type APIResourceInput struct {
	ResourceURI *string        `json:"resourceUri,omitempty"`
	DisplayName string         `json:"displayName"`
	Scopes      APIScopeInputs `json:"scopes"`
}

type APIResourceChange struct {
	ExpectedRevision int64          `json:"expectedRevision"`
	CustomURIs       []string       `json:"customUris,omitempty"`
	DisplayName      string         `json:"displayName"`
	Scopes           APIScopeInputs `json:"scopes"`
	Enabled          *bool          `json:"enabled"`
}

// The slash separates the immutable resource ID from a local permission.
// It cannot occur in an evidence scope or a local name.
func (resource APIResource) ScopeToken(name string) string {
	return resource.ID + "/" + name
}

var apiScopeName = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)
var apiURI = regexp.MustCompile(`^https://[a-zA-Z0-9.\[\]:-]+(/[a-zA-Z0-9._~!$&'()+,;=:@%/-]*)?$`)

func validAPIResourceURI(issuer, raw string) bool {
	if issuer == "" || len(raw) > 2048 || !apiURI.MatchString(raw) {
		return false
	}
	switch raw {
	case issuer, issuer + UserInfoPath, issuer + CurrentOrganizationPath, issuer + ManagementResourcePath, issuer + SCIMResourcePath:
		return false
	}
	u, err := ParseExactURL(raw, false)
	if err != nil || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if strings.ContainsAny(u.Host, "[]") || strings.Contains(u.Hostname(), ":") {
		addr, err := netip.ParseAddr(u.Hostname())
		return err == nil && addr.Is6() && strings.HasPrefix(u.Host, "[")
	}
	return true
}

func validAPIResourceDetails(displayName string, scopes []APIScope) bool {
	if !validText(displayName, 128) || len(scopes) == 0 || len(scopes) > 64 {
		return false
	}
	seen := make(map[string]bool, len(scopes))
	for _, scope := range scopes {
		if !scope.AllowsMember() && !scope.AllowsApplication() {
			return false
		}
		if scope.ConsentBy != "" && (!scope.AllowsMember() || scope.ConsentBy != "member" && scope.ConsentBy != "administrator") {
			return false
		}
		if scope.ClientPolicy != "" && (!scope.AllowsMember() || scope.ClientPolicy != "open" && scope.ClientPolicy != "restricted") {
			return false
		}
		switch scope.Name {
		case "openid", "profile", "email", "address", "phone", "offline_access", "organization.read", "memberid":
			return false
		}
		if !apiScopeName.MatchString(scope.Name) || strings.HasPrefix(scope.Name, "memberid.") || seen[scope.Name] || !validText(scope.Description, 256) {
			return false
		}
		seen[scope.Name] = true
	}
	return true
}

// Both registration paths hold managementLock until commit. Multiple legacy
// clients can share an evidence recipient, but an ordinary API never can.
func reserveEvidenceAudience(ctx context.Context, tx pgx.Tx, uri string) error {
	if uri == "" || len(uri) > 2048 {
		return nil
	}
	var taken bool
	check := `SELECT EXISTS(SELECT 1 FROM oauth_api_resources WHERE resource_uri=$1 OR 'api://'||id::text=$1)`
	if currentFormat != source52 {
		check += " OR EXISTS(SELECT FROM oauth_api_domain_bindings WHERE uri=$1)"
	}
	if err := tx.QueryRow(ctx, check, uri).Scan(&taken); err != nil {
		return err
	}
	if taken {
		return ErrConflict
	}
	_, err := tx.Exec(ctx, "INSERT INTO oauth_evidence_audiences(uri) VALUES($1) ON CONFLICT DO NOTHING", uri)
	return err
}

func apiResourceColumns() string {
	const columns = "id,owner_organization_id,resource_uri,display_name,scopes,enabled,revision,"
	if currentFormat == source52 {
		return columns + "NULL::timestamptz,NULL::boolean,ARRAY[]::text[]"
	}
	return columns + `recover_until,restore_enabled,ARRAY(SELECT uri FROM oauth_api_domain_bindings b
 WHERE b.resource_id=oauth_api_resources.id AND uri<>oauth_api_resources.resource_uri ORDER BY uri)`
}

func scanAPIResource(row pgx.Row) (APIResource, error) {
	var r APIResource
	var additional []string
	err := row.Scan(ScanKey[APIResource](&r.ID), ScanKey[Organization](&r.OwnerOrganizationID), &r.ResourceURI, &r.DisplayName, &r.Scopes, &r.Enabled, &r.Revision, &r.RecoverUntil, &r.RestoreEnabled, &additional)
	if err == nil {
		r.setURIs()
		r.CustomURIs = append(r.CustomURIs, additional...)
	}
	return r, storageError(err)
}

func (service *ManagementService) APIResources(ctx context.Context, principal Principal, owner string) ([]APIResource, error) {
	store := service.store
	if err := store.authorizeManagementRead(ctx, principal, apiResourceCollection.require(actionList, owner)); err != nil {
		return nil, err
	}
	rows, err := store.pool.Query(ctx, "SELECT "+apiResourceColumns()+" FROM oauth_api_resources WHERE owner_organization_id=$1 AND purged_at IS NULL ORDER BY id", keyOf[Organization](owner))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (APIResource, error) { return scanAPIResource(row) })
}

func (service *ManagementService) APIResource(ctx context.Context, principal Principal, owner, id string) (APIResource, error) {
	store := service.store
	if err := store.authorizeManagementRead(ctx, principal, apiResource.require(actionGet, owner, id)); err != nil {
		return APIResource{}, err
	}
	return scanAPIResource(store.pool.QueryRow(ctx, "SELECT "+apiResourceColumns()+" FROM oauth_api_resources WHERE owner_organization_id=$1 AND id=$2 AND purged_at IS NULL", keyOf[Organization](owner), keyOf[APIResource](id)))
}

func (service *ManagementService) CreateAPIResource(ctx context.Context, principal Principal, owner, issuer string, input APIResourceInput) (APIResource, error) {
	if issuer == "" || input.ResourceURI != nil && !validAPIResourceURI(issuer, *input.ResourceURI) || !validAPIResourceDetails(input.DisplayName, input.Scopes) ||
		slices.ContainsFunc(input.Scopes, func(s APIScope) bool { return s.ID != "" }) {
		return APIResource{}, ErrInvalid
	}
	id, err := newResourceKey[APIResource]()
	if err != nil {
		return APIResource{}, err
	}
	resource := APIResource{ID: id.String(), OwnerOrganizationID: owner, DisplayName: input.DisplayName, Scopes: explicitModes(input.Scopes, nil), Enabled: true, Revision: 1}
	if input.ResourceURI != nil {
		resource.ResourceURI = *input.ResourceURI
	}
	resource.setURIs()
	err = pgx.BeginFunc(ctx, service.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, principal, apiResourceCollection.require(actionCreate, owner)); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `INSERT INTO oauth_api_resources(id,owner_organization_id,resource_uri,display_name,scopes,enabled,revision)
 SELECT $1,$2,$3,$4,$5::jsonb,true,1 WHERE NOT EXISTS (SELECT 1 FROM oauth_evidence_audiences WHERE uri IN ($3,$6)) RETURNING scopes`,
			id, keyOf[Organization](owner), resource.ResourceURI, input.DisplayName, resource.Scopes, resource.DefaultURI).Scan(&resource.Scopes)
		if err == pgx.ErrNoRows {
			return ErrConflict
		}
		if err != nil {
			return storageError(err)
		}
		if input.ResourceURI != nil && currentFormat != source52 {
			if err := bindAPIDomain(ctx, tx, owner, id, resource.ResourceURI); err != nil {
				return err
			}
		}
		return managementEvent(ctx, tx, principal, owner, "", "oauth.resource.create", resource, nil)
	})
	if err != nil {
		return APIResource{}, err
	}
	return resource, nil
}

func (service *ManagementService) UpdateAPIResource(ctx context.Context, principal Principal, owner, id, issuer string, change APIResourceChange) (APIResource, error) {
	action := actionUpdate
	if change.ExpectedRevision < 1 {
		return APIResource{}, ErrInvalid
	}
	if change.CustomURIs != nil {
		if change.Enabled != nil || change.DisplayName != "" || change.Scopes != nil || issuer == "" {
			return APIResource{}, ErrInvalid
		}
	} else if change.Enabled != nil {
		if change.DisplayName != "" || change.Scopes != nil {
			return APIResource{}, ErrInvalid
		}
		action = actionStatusUpdate
	} else if !validAPIResourceDetails(change.DisplayName, change.Scopes) {
		return APIResource{}, ErrInvalid
	}
	var result APIResource
	err := pgx.BeginFunc(ctx, service.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, principal, apiResource.require(action, owner, id)); err != nil {
			return err
		}
		resource, err := lockAPIResource(ctx, tx, owner, id)
		if err != nil {
			return err
		}
		if resource.Revision != change.ExpectedRevision || resource.RecoverUntil != nil {
			return ErrConflict
		}
		previous := resource
		if change.CustomURIs != nil {
			if err := resource.replaceURIs(ctx, tx, issuer, change.CustomURIs); err != nil {
				return err
			}
			result = resource
			return managementEvent(ctx, tx, principal, owner, "", "oauth.resource.update", resourceImpact(previous, resource),
				map[string]any{"revision": previous.Revision, "customUris": previous.CustomURIs})
		}
		if change.Enabled != nil {
			resource.Enabled = *change.Enabled
		} else {
			// A full replacement from a legacy editor could also silently
			// delete an application-only permission absent from the payload.
			if slices.ContainsFunc(resource.Scopes, APIScope.AllowsApplication) &&
				slices.ContainsFunc(change.Scopes, func(s APIScope) bool { return s.Mode == "" }) {
				return ErrConflict
			}
			// A supplied ID asserts continuity. Only the server assigns IDs.
			for _, scope := range change.Scopes {
				if scope.ID != "" && !slices.ContainsFunc(previous.Scopes, func(old APIScope) bool {
					return old.Name == scope.Name && old.ID == scope.ID
				}) {
					return ErrConflict
				}
			}
			resource.DisplayName, resource.Scopes = change.DisplayName, explicitModes(change.Scopes, previous.Scopes)
		}
		resource.Revision++
		// Suspension changes availability only. Keep the existing access
		// generation, including any irreversible losses on older installations.
		if err := tx.QueryRow(ctx, `UPDATE oauth_api_resources SET display_name=$2,scopes=$3,enabled=$4,revision=$5
 WHERE id=$1 RETURNING scopes`, keyOf[APIResource](id), resource.DisplayName, resource.Scopes, resource.Enabled, resource.Revision).Scan(&resource.Scopes); err != nil {
			return storageError(err)
		}
		impact := resourceImpact(previous, resource)
		if len(impact.RestrictedScopes) > 0 {
			if err := resource.restrictDefaultClients(ctx, tx, impact.RestrictedScopes); err != nil {
				return err
			}
		}
		if len(impact.AdministratorRequired) > 0 {
			if err := resource.endPersonalConsent(ctx, tx, impact.AdministratorRequired); err != nil {
				return err
			}
		}
		if len(impact.RemovedApplicationScopes) > 0 {
			if _, err := tx.Exec(ctx, `UPDATE service_grants SET approved=false,revision=gen_random_uuid()
 WHERE resource_id=$1 AND approved AND permission=ANY($2)`, keyOf[APIResource](id), impact.RemovedApplicationScopes); err != nil {
				return err
			}
		}
		if len(impact.RemovedMemberScopes) > 0 {
			// Returning a permission to Member use cannot revive a previous approval.
			if _, err := tx.Exec(ctx, `WITH removed AS (
 SELECT ARRAY(SELECT id FROM oauth_api_scope_identities WHERE resource_id=$1 AND name=ANY($2)) AS ids
 ) UPDATE continuing_policies p SET revision=revision+1,
 scope_ids=ARRAY(SELECT s FROM unnest(p.scope_ids) s WHERE s<>ALL(removed.ids))
 FROM removed WHERE resource_id=$1 AND NOT withdrawn AND scope_ids && removed.ids`,
				keyOf[APIResource](id), impact.RemovedMemberScopes); err != nil {
				return err
			}
		}
		loss := apiAccessLoss{resource: keyOf[APIResource](id), removed: impact.RemovedMemberScopes}
		if err := loss.apply(ctx, tx); err != nil {
			return err
		}
		result = resource
		return managementEvent(ctx, tx, principal, owner, "", "oauth.resource."+action, impact, map[string]any{"revision": previous.Revision, "displayName": previous.DisplayName, "scopes": previous.Scopes, "enabled": previous.Enabled})
	})
	if err != nil {
		return APIResource{}, err
	}
	return result, nil
}

// The caller holds managementLock and the resource row. Keep the current
// representative URI while it is still registered. An unchanged legacy URI
// remains reserved without manufacturing a domain binding for it.
func (r *APIResource) replaceURIs(ctx context.Context, tx pgx.Tx, issuer string, names []string) error {
	id := keyOf[APIResource](r.ID)
	seen := make(map[string]bool, len(names))
	for _, uri := range names {
		if seen[uri] {
			return ErrInvalid
		}
		seen[uri] = true
		if slices.Contains(r.CustomURIs, uri) {
			continue
		}
		if !validAPIResourceURI(issuer, uri) {
			return ErrInvalid
		}
		var reserved bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM oauth_api_resources WHERE resource_uri=$1)
 OR EXISTS(SELECT FROM oauth_evidence_audiences WHERE uri=$1)`, uri).Scan(&reserved); err != nil {
			return err
		}
		if reserved {
			return ErrConflict
		}
		if err := bindAPIDomain(ctx, tx, r.OwnerOrganizationID, id, uri); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, "DELETE FROM oauth_api_domain_bindings WHERE resource_id=$1 AND NOT (uri=ANY($2::text[]))", id, names); err != nil {
		return err
	}
	primary := r.ResourceURI
	if !seen[primary] {
		primary = r.DefaultURI
		if len(names) != 0 {
			primary = names[0]
		}
	}
	updated, err := scanAPIResource(tx.QueryRow(ctx, `UPDATE oauth_api_resources SET resource_uri=$2,revision=revision+1
 WHERE id=$1 RETURNING `+apiResourceColumns(), id, primary))
	if err != nil {
		return err
	}
	*r = updated
	return nil
}

type apiResourceEvent struct {
	APIResource
	ChangedFields            []string `json:"changedFields"`
	RemovedScopes            []string `json:"removedScopes,omitempty"`
	RemovedMemberScopes      []string `json:"removedMemberScopes,omitempty"`
	RemovedApplicationScopes []string `json:"removedApplicationScopes,omitempty"`
	AdministratorRequired    []string `json:"administratorRequired,omitempty"`
	MemberConsentAllowed     []string `json:"memberConsentAllowed,omitempty"`
	RestrictedScopes         []string `json:"restrictedScopes,omitempty"`
	AccessImpact             string   `json:"accessImpact"`
}

func resourceImpact(before, after APIResource) apiResourceEvent {
	e := apiResourceEvent{APIResource: after, ChangedFields: []string{}, AccessImpact: "preserved"}
	if !slices.Equal(before.CustomURIs, after.CustomURIs) {
		e.ChangedFields = append(e.ChangedFields, "customUris")
	}
	if before.DisplayName != after.DisplayName {
		e.ChangedFields = append(e.ChangedFields, "displayName")
	}
	if !slices.Equal(before.Scopes, after.Scopes) {
		e.ChangedFields = append(e.ChangedFields, "scopes")
		for _, s := range before.Scopes {
			i := slices.IndexFunc(after.Scopes, func(v APIScope) bool { return s.Name == v.Name })
			if i < 0 {
				e.RemovedScopes = append(e.RemovedScopes, s.Name)
			}
			if s.AllowsMember() && (i < 0 || !after.Scopes[i].AllowsMember()) {
				e.RemovedMemberScopes = append(e.RemovedMemberScopes, s.Name)
			}
			if s.AllowsApplication() && (i < 0 || !after.Scopes[i].AllowsApplication()) {
				e.RemovedApplicationScopes = append(e.RemovedApplicationScopes, s.Name)
			}
			if i >= 0 && after.Scopes[i].AllowsMember() {
				if s.ClientPolicy == "open" && after.Scopes[i].ClientPolicy == "restricted" {
					e.RestrictedScopes = append(e.RestrictedScopes, s.Name)
					e.AccessImpact = "defaultRequestsRestricted"
				}
				switch {
				case s.ConsentBy != "administrator" && after.Scopes[i].ConsentBy == "administrator":
					e.AdministratorRequired = append(e.AdministratorRequired, s.Name)
					e.AccessImpact = "personalConsentEnded"
				case s.ConsentBy == "administrator" && after.Scopes[i].ConsentBy != "administrator":
					e.MemberConsentAllowed = append(e.MemberConsentAllowed, s.Name)
				}
			}
		}
		if len(e.RemovedMemberScopes)+len(e.RemovedApplicationScopes) > 0 {
			e.AccessImpact = "scopesRemoved"
		}
	}
	if before.Enabled != after.Enabled {
		e.ChangedFields = append(e.ChangedFields, "enabled")
		if !after.Enabled {
			e.AccessImpact = "suspended"
		} else {
			e.AccessImpact = "resumed"
		}
	}
	return e
}

// The resource lock serializes issuance. A per-client allowlist remains
// independent of a change to the default. Do not write an offer for each
// client just to implement a default.
func (r APIResource) restrictDefaultClients(ctx context.Context, tx pgx.Tx, names []string) error {
	id := keyOf[APIResource](r.ID)
	rows, err := tx.Query(ctx, `SELECT a.client_id FROM (
 SELECT client_id FROM oauth_api_decisions
 WHERE resource_id=$1 AND authority IN ('client','consumer') AND scopes && $2::text[]
 UNION
 SELECT c.client_id FROM oauth_personal_consents c JOIN oauth_api_scope_identities i ON i.id=c.scope_id
 WHERE i.resource_id=$1 AND NOT i.retired AND i.name=ANY($2) AND c.withdrawn_order IS NULL
 ) a WHERE NOT EXISTS (SELECT FROM oauth_api_decisions d WHERE d.resource_id=$1
   AND d.client_id=a.client_id AND d.authority='resource' AND NOT d.use_defaults)`, id, names)
	if err != nil {
		return err
	}
	clients, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, value := range clients {
		client := keyOf[OIDCApplication](value)
		loss := apiAccessLoss{resource: id, client: &client, authority: "resource", removed: names}
		if err := loss.apply(ctx, tx); err != nil {
			return err
		}
	}
	return nil
}

// Issuance takes a shared resource lock. End only personal intervals for
// the affected definitions. Overlapping organization coverage continues.
func (r APIResource) endPersonalConsent(ctx context.Context, tx pgx.Tx, names []string) error {
	if _, err := tx.Exec(ctx, `UPDATE oauth_personal_consents c SET withdrawn_order=nextval('authentication_order')
 FROM oauth_api_scope_identities i WHERE i.id=c.scope_id AND i.resource_id=$1 AND NOT i.retired
 AND i.name=ANY($2) AND c.withdrawn_order IS NULL`, keyOf[APIResource](r.ID), names); err != nil {
		return err
	}
	// Surviving pre-61 online codes and grants have no consent intervals.
	// Invalidate those without organization coverage at this transition.
	const uncovered = ` AND NOT data ? 'consent' AND data->>'memberId' IS NOT NULL AND EXISTS (
 SELECT FROM unnest($2::text[]) name WHERE data->'scopes' ? ($1::uuid::text||'/'||name)
 AND NOT EXISTS (SELECT FROM oauth_organization_consents c WHERE c.resource_id=$1
   AND c.organization_id::text=data->>'organizationId' AND c.client_id::text=data->>'clientId'
   AND c.scope_id::text=data->'apiAccess'->($1::uuid::text)->'scopeIds'->>name AND c.withdrawn_order IS NULL))`
	for _, update := range []string{
		"UPDATE oidc_grants SET revoked_at=clock_timestamp() WHERE revoked_at IS NULL",
		"UPDATE authentication_requests SET consumed_at=clock_timestamp(),revision=revision+1 WHERE consumed_at IS NULL AND data->>'complete'='true'",
	} {
		if _, err := tx.Exec(ctx, update+uncovered, keyOf[APIResource](r.ID), names); err != nil {
			return err
		}
	}
	return nil
}

// A resource edit holds the resource lock, an approval edit the client
// lock. Issuance takes both. A nil client means the definition itself
// changed. Only definition changes affect mappings targeting this API.
type apiAccessLoss struct {
	resource   APIResourceID
	client     *ApplicationID
	consumer   *OrganizationID
	authority  string
	removed    []string
	waiverLost bool
}

func (loss apiAccessLoss) apply(ctx context.Context, tx pgx.Tx) error {
	if len(loss.removed) == 0 && !loss.waiverLost {
		return nil
	}
	tokens := make([]string, len(loss.removed))
	r := APIResource{ID: loss.resource.String()}
	for i, name := range loss.removed {
		tokens[i] = r.ScopeToken(name)
	}
	if len(loss.removed) > 0 {
		// Removing eligibility or the delegated mode ends personal coverage.
		// Removing only the organization's waiver preserves it.
		if _, err := tx.Exec(ctx, `UPDATE oauth_personal_consents c SET withdrawn_order=nextval('authentication_order')
 FROM oauth_api_scope_identities i WHERE i.id=c.scope_id AND i.resource_id=$1 AND NOT i.retired
 AND ($2::uuid IS NULL OR c.client_id=$2) AND ($3::uuid IS NULL OR c.organization_id=$3)
 AND i.name=ANY($4) AND c.withdrawn_order IS NULL`,
			loss.resource, loss.client, loss.consumer, loss.removed); err != nil {
			return err
		}
		// Code redemption can project a smaller consent set. A code issued
		// under a withdrawn permission must instead stay unusable if the
		// permission is later reintroduced. Issuance takes the same locks.
		if _, err := tx.Exec(ctx, `UPDATE authentication_requests
 SET consumed_at=clock_timestamp(),revision=revision+1
 WHERE consumed_at IS NULL AND data->>'complete'='true' AND data->'scopes' ?| $1::text[]
 AND ($2::uuid IS NULL OR data->>'clientId'=$2::text)
 AND ($3::uuid IS NULL OR data->>'organizationId'=$3::text)`, tokens, loss.client, loss.consumer); err != nil {
			return err
		}
	}
	if len(loss.removed) > 0 && loss.consumer == nil {
		// Never update a reviewed digest while reducing a downstream subset.
		if _, err := tx.Exec(ctx, `UPDATE oauth_api_decisions SET
   scopes=ARRAY(SELECT name FROM unnest(scopes) name WHERE name<>ALL($2::text[])),
   scope_versions=scope_versions-$2::text[],
   preauthorized=preauthorized AND NOT scopes <@ $2::text[],
   offline_consent=offline_consent AND NOT scopes <@ $2::text[]
   WHERE resource_id=$1 AND scopes && $2::text[] AND
   ($3::uuid IS NULL OR (client_id=$3 AND (authority='consumer' OR (authority='client' AND $4='resource'))))`, loss.resource, loss.removed, loss.client, loss.authority); err != nil {
			return err
		}
	}
	// Preserve the entire original grant limit, even after issuing a narrower
	// token. New grants track continuous permission coverage separately.
	_, err := tx.Exec(ctx, `WITH retired AS (
  UPDATE oauth_api_delegations SET withdrawn=true,secret_sha256=NULL,revision=revision+1
  WHERE NOT withdrawn AND ($4::uuid IS NULL OR client_id=$4) AND ($5::uuid IS NULL OR organization_id=$5)
   AND ((source_id=$1 AND source_scope=ANY($2::text[]))
    OR ($4 IS NULL AND target_id=$1 AND target_scopes && $2::text[])) RETURNING id
 )
 UPDATE oidc_grants SET revoked_at=now() WHERE revoked_at IS NULL
 AND ($4 IS NULL OR client_id=$4) AND ($5 IS NULL OR organization_id=$5) AND (
  delegation_id IN (SELECT id FROM retired) OR
  (id IN (SELECT grant_id FROM oidc_grant_api_resources WHERE resource_id=$1)
    AND (data->'scopes' ?| $3::text[] OR
      ($6 AND NOT data ? 'consent' AND delegation_id IS NULL AND NOT data->'scopes' ? 'offline_access'
       AND NOT coalesce((data->'apiAccess'->$7::text->>'consentRequired')::boolean,false)))))`,
		loss.resource, loss.removed, tokens, loss.client, loss.consumer, loss.waiverLost, r.ID)
	return err
}
