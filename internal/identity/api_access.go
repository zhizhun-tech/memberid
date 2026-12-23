package identity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"

	"github.com/jackc/pgx/v5"
)

type APIDecision struct {
	Authority      string              `json:"authority"`
	UseDefaults    bool                `json:"useDefaults,omitempty"`
	Scopes         []string            `json:"scopes"`
	Preauthorized  bool                `json:"preauthorized"`
	OfflineConsent bool                `json:"offlineConsent,omitempty"`
	Selections     []APIScopeSelection `json:"selections,omitempty"`
}

type APIAccessChange struct {
	ExpectedReview string        `json:"expectedReview"`
	Decisions      []APIDecision `json:"decisions"`
}

type APIAccessReview struct {
	ApplicationPaused bool              `json:"applicationPaused,omitempty"`
	ResourceEnabled   bool              `json:"resourceEnabled"`
	ResourceDeleted   bool              `json:"resourceDeleted,omitempty"`
	ConsentPolicy     string            `json:"consentPolicy,omitempty"`
	WithdrawnScopes   []string          `json:"withdrawnScopes,omitempty"`
	ClientRestricted  bool              `json:"clientRestricted,omitempty"`
	OfflineEligible   bool              `json:"offlineEligible,omitempty"`
	OrganizationID    string            `json:"organizationId"`
	ClientID          string            `json:"clientId"`
	ClientName        string            `json:"clientName"`
	ClientOwnerID     string            `json:"clientOwnerId"`
	ClientOwnerName   string            `json:"clientOwnerName"`
	PublisherDomain   string            `json:"publisherDomain,omitempty"`
	ResourceDomain    string            `json:"resourceDomain,omitempty"`
	ResourceID        string            `json:"resourceId"`
	DisplayName       string            `json:"displayName"`
	ResourceOwnerID   string            `json:"resourceOwnerId"`
	ResourceOwnerName string            `json:"resourceOwnerName"`
	ResourceURI       string            `json:"resourceUri"`
	Selected          []string          `json:"selected,omitempty"`
	Available         []APIScope        `json:"available"`
	Decisions         []APIDecision     `json:"decisions"`
	SelectionNames    map[string]string `json:"selectionNames,omitempty"`
	Review            string            `json:"review"`
}

type storedDecision struct {
	WithdrawnIDs    []string         `json:"withdrawn_scope_ids"`
	UseDefaults     bool             `json:"use_defaults"`
	ScopeIDs        []string         `json:"scope_ids"`
	Revision        string           `json:"revision"`
	Reviewed        string           `json:"reviewed"`
	Scopes          []string         `json:"scopes"`
	Preauthorized   bool             `json:"preauthorized"`
	OfflineConsent  bool             `json:"offline_consent"`
	BindingRevision string           `json:"binding_revision"`
	Version         int64            `json:"decision_version"`
	ScopeVersions   map[string]int64 `json:"scope_versions"`
	ConsentVersion  int64            `json:"consent_version"`
}

// Rows from before schema 57 and first approvals use their exact decision
// revision. Never carry a binding across an invalid review or withdrawal.
func (d storedDecision) binding() string {
	if d.BindingRevision != "" {
		return d.BindingRevision
	}
	return d.Revision
}

type apiPolicy struct {
	APIAccessReview
	policy                                                string
	policyRevision                                        int64
	apiID                                                 APIResourceID
	applicationID                                         ApplicationID
	consumerID                                            *OrganizationID
	clientEdit, resourceEdit                              int64
	resourceRevision, clientRevision                      int64
	resourceLifecycle, clientLifecycle, consumerLifecycle int64
	activation                                            string
	enrolled                                              bool
	resource, client, consumer                            storedDecision
}

// Read one consistent snapshot. The consumer join is always limited to the
// acting organization, including when a publisher also uses its own client.
func readAPIPolicy(ctx context.Context, db queryer, org, clientID, resourceID string) (apiPolicy, error) {
	return readPolicyForFormat(ctx, db, org, clientID, resourceID, currentFormat, false)
}

// Suspension affects use, while a registered client remains manageable.
const reviewableClient = "(c.enabled OR EXISTS (SELECT FROM resource_ids WHERE id=c.client_id AND kind='oidcApplication' AND NOT retired))"

func readReviewPolicy(ctx context.Context, db queryer, org, clientID, resourceID string) (apiPolicy, error) {
	return readPolicyForFormat(ctx, db, org, clientID, resourceID, currentFormat, true)
}

func resourceAccessColumn(format idFormat) string {
	if format == source52 {
		return "r.revision"
	}
	return "r.access_revision"
}

func readPolicyForFormat(ctx context.Context, db queryer, org, clientID, resourceID string, format idFormat, review bool) (apiPolicy, error) {
	clientFilter, deleted := "c.enabled", "false"
	if review && format != source52 {
		clientFilter = reviewableClient
		deleted = "r.recover_until IS NOT NULL"
	}
	recipient := "c.recipient_revision"
	if format == source52 {
		recipient = "c.revision"
	}
	var consumer *OrganizationID
	if org != "" {
		id := parseResource[Organization](org, format)
		consumer = &id
	}
	p := apiPolicy{
		APIAccessReview: APIAccessReview{OrganizationID: org, ClientID: clientID, ResourceID: resourceID},
		apiID:           parseResource[APIResource](resourceID, format),
		applicationID:   parseResource[OIDCApplication](clientID, format),
		consumerID:      consumer,
	}
	var registration OIDCClient
	err := db.QueryRow(ctx, `SELECT c.registration,r.display_name,r.resource_uri,r.scopes,r.revision,`+resourceAccessColumn(format)+`,ro.id,ro.`+format.organizationNameColumn()+`,ro.lifecycle_revision,
  c.display_name,c.revision,`+recipient+`,co.id,co.`+format.organizationNameColumn()+`,co.lifecycle_revision,
  coalesce(o.lifecycle_revision,0),coalesce(e.allowed,false) AND o.status='enabled',coalesce(e.activation_id::text,''),
  coalesce(to_jsonb(rd),'{}'),coalesce(to_jsonb(cd),'{}'),coalesce(to_jsonb(ud),'{}'),r.enabled,NOT c.enabled,`+deleted+`,
  coalesce(to_jsonb(o)->>'api_consent_policy','administrators'),coalesce((to_jsonb(o)->>'api_consent_revision')::bigint,0)
 FROM oauth_api_resources r JOIN organizations ro ON ro.id=r.owner_organization_id
 JOIN oidc_clients c ON c.client_id=$2 JOIN organizations co ON co.id=c.owner_organization_id
 LEFT JOIN organizations o ON o.id=$1
 LEFT JOIN oidc_organization_application_policies e ON e.client_id=c.client_id AND e.organization_id=o.id
 LEFT JOIN oauth_api_decisions rd ON rd.resource_id=r.id AND rd.client_id=c.client_id AND rd.organization_id=ro.id AND rd.authority='resource'
 LEFT JOIN oauth_api_decisions cd ON cd.resource_id=r.id AND cd.client_id=c.client_id AND cd.organization_id=co.id AND cd.authority='client'
 LEFT JOIN oauth_api_decisions ud ON ud.resource_id=r.id AND ud.client_id=c.client_id AND ud.organization_id=o.id AND ud.authority='consumer'
 WHERE r.id=$3 AND `+clientFilter+` AND NOT c.system AND c.registration->>'subjectKind'='member'
 AND c.registration->'redirect_uris'->>0 IS NOT NULL AND ro.status='enabled' AND co.status='enabled'`, p.consumerID, p.applicationID, p.apiID).Scan(
		&registration, &p.DisplayName, &p.ResourceURI, &p.Available, &p.resourceEdit, &p.resourceRevision, keyScanner[Organization]{dest: &p.ResourceOwnerID, format: format}, &p.ResourceOwnerName, &p.resourceLifecycle,
		&p.ClientName, &p.clientEdit, &p.clientRevision, keyScanner[Organization]{dest: &p.ClientOwnerID, format: format}, &p.ClientOwnerName, &p.clientLifecycle,
		&p.consumerLifecycle, &p.enrolled, &p.activation, &p.resource, &p.client, &p.consumer, &p.ResourceEnabled, &p.ApplicationPaused, &p.ResourceDeleted, &p.policy, &p.policyRevision)
	if err != nil {
		return apiPolicy{}, storageError(err)
	}
	if !p.ResourceEnabled && (format == source52 || len(p.Available) == 0) {
		return apiPolicy{}, ErrNotFound
	}
	p.OfflineEligible = format != source52 && registration.CanRenew() && registration.Refresh
	// All three approvals on this path concern a Member, including when
	// the consumer allows skipping the individual consent screen.
	p.Available = slices.DeleteFunc(p.Available, func(s APIScope) bool { return !s.AllowsMember() })
	for _, d := range []*storedDecision{&p.resource, &p.client, &p.consumer} {
		// During a frozen upgrade the source tables still have names only.
		// In the live schema a missing or retired ID cannot grant a scope.
		if d.ScopeIDs != nil {
			d.Scopes = slices.DeleteFunc(d.Scopes, func(name string) bool {
				return !slices.ContainsFunc(p.Available, func(s APIScope) bool {
					return s.Name == name && slices.Contains(d.ScopeIDs, s.ID)
				})
			})
		}
	}
	if format == source52 {
		p.recognizeV1Decisions()
	}
	return p, nil
}

// These comparison keys detect stale reviews. They are never credentials.
// Keeping withdrawn rows with a new revision prevents reapproval from
// reviving old grants even when exactly the same permissions are selected.
func reviewKey(purpose string, fields ...any) string {
	return "v2:" + reviewHash("MemberID API "+purpose+" v2", fields)
}

func reviewHash(fields ...any) string {
	data, _ := json.Marshal(fields)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Early schema 52 builds stored untagged hashes. Reconstruct the original
// spelling only for these rows. Recognize an exact match in this snapshot
// without rewriting the decision, changing its revision or accepting an old PUT.
func legacyReviewID[T resource](key resourceKey[T]) string {
	return ResourceUUID(key.value.Bytes).encodeV1(key.kind())
}

func (p *apiPolicy) recognizeV1Decisions() {
	const size = sha256.Size * 2
	if len(p.resource.Reviewed) != size && len(p.client.Reviewed) != size && len(p.consumer.Reviewed) != size {
		return
	}
	resource := reviewHash(legacyReviewID(p.apiID), p.resourceRevision, p.resourceLifecycle, legacyReviewID(p.applicationID), p.clientRevision, p.clientLifecycle)
	client := reviewHash(resource, p.resource.Revision)
	if p.resource.Reviewed == resource {
		p.resource.Reviewed = p.resourceKey()
	}
	if p.client.Reviewed == client {
		p.client.Reviewed = p.clientKey()
	}
	if p.consumerID != nil && p.consumer.Reviewed == reviewHash(client, p.client.Revision, legacyReviewID(*p.consumerID), p.consumerLifecycle, p.activation) {
		p.consumer.Reviewed = p.consumerKey()
	}
}

func (p *apiPolicy) resourceKey() string {
	return reviewKey("resource", p.apiID.canonicalUUID(), p.resourceRevision, p.resourceLifecycle, p.applicationID.canonicalUUID(), p.clientRevision, p.clientLifecycle)
}
func (p *apiPolicy) clientKey() string {
	// Scope IDs were added with optional offers. Earlier schemas always
	// used the decision binding. In 61 only migrated bindings are nonempty.
	binding := p.resource.BindingRevision
	if p.resource.ScopeIDs == nil {
		binding = p.resource.binding()
	}
	return reviewKey("client", p.resourceKey(), binding)
}

func (p *apiPolicy) usesDefaults() bool {
	return currentFormat != source52 && (p.resource.Revision == "" || p.resource.UseDefaults)
}

func (p *apiPolicy) defaultOffers() []string {
	names := []string{}
	for _, scope := range p.Available {
		if scope.ClientPolicy == "open" {
			names = append(names, scope.Name)
		}
	}
	slices.Sort(names)
	return names
}

func (p *apiPolicy) offered() []string {
	if p.usesDefaults() {
		return p.defaultOffers()
	}
	return p.resource.current(p.resourceKey())
}

// Only pre-61 consumers were bound to a mandatory declaration. The first
// declaration after a dynamic request must not change its authorization.
func (p *apiPolicy) declarationBinding() string {
	if p.client.ScopeIDs == nil {
		return p.client.binding()
	}
	return p.client.BindingRevision
}

func (p *apiPolicy) consumerKey() string {
	return reviewKey("consumer", p.clientKey(), p.declarationBinding(), p.consumerID.canonicalUUID(), p.consumerLifecycle, p.activation)
}
func (d storedDecision) current(key string) []string {
	if d.Reviewed != key {
		return []string{}
	}
	return d.Scopes
}

func (p *apiPolicy) review() (APIAccessReview, error) {
	if p.consumerID == nil {
		return APIAccessReview{}, ErrInvalid
	}
	view := p.APIAccessReview
	view.Review = reviewKey("access", p.consumerKey(), p.consumer.Revision, p.enrolled, p.clientEdit, p.resourceEdit, p.resource.Revision, p.client.Revision)
	org := p.OrganizationID
	offered := p.offered()
	view.ClientRestricted = !p.usesDefaults()
	selected := p.client.current(p.clientKey())
	allowed := selected
	if org == p.ResourceOwnerID {
		view.Decisions = append(view.Decisions, APIDecision{Authority: "resource", Scopes: offered, UseDefaults: p.usesDefaults()})
		allowed = nil
	}
	if org == p.ClientOwnerID && (org == p.ResourceOwnerID || len(offered) > 0) {
		view.Decisions = append(view.Decisions, APIDecision{Authority: "client", Scopes: selected})
		if org != p.ResourceOwnerID {
			allowed = offered
		}
	}
	current := p.consumer.current(p.consumerKey())
	if p.enrolled && (len(selected) > 0 || len(current) > 0 || org == p.ClientOwnerID && len(view.Decisions) > 0 || currentFormat != source52 && len(offered) > 0) {
		view.ConsentPolicy = p.policy
		if p.policyRevision > 1 {
			view.Review = reviewKey("consent-policy", view.Review, p.policyRevision)
		}
		view.Selected = selected
		// Review the API's offer even for an undeclared permission.
		if org != p.ResourceOwnerID && org != p.ClientOwnerID {
			allowed = offered
			if currentFormat == source52 {
				allowed = selected
			}
		}
		view.Decisions = append(view.Decisions, APIDecision{Authority: "consumer", Scopes: current, Preauthorized: len(current) > 0 && p.consumer.Preauthorized, OfflineConsent: len(current) > 0 && p.consumer.Preauthorized && p.consumer.OfflineConsent && p.OfflineEligible})
	}
	if len(view.Decisions) == 0 {
		return APIAccessReview{}, ErrNotFound
	}
	if org != p.ResourceOwnerID {
		view.Available = slices.DeleteFunc(slices.Clone(view.Available), func(scope APIScope) bool { return !slices.Contains(allowed, scope.Name) })
	}
	if view.ConsentPolicy != "" {
		for _, scope := range view.Available {
			if slices.Contains(p.consumer.WithdrawnIDs, scope.ID) {
				view.WithdrawnScopes = append(view.WithdrawnScopes, scope.Name)
			}
		}
	}
	return view, nil
}

func (service *ManagementService) APIAccess(ctx context.Context, principal Principal, org, clientID, resourceID string) (APIAccessReview, error) {
	if principal.kind != memberPrincipal {
		return APIAccessReview{}, ErrForbidden
	}
	var view APIAccessReview
	err := pgx.BeginTxFunc(ctx, service.store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := authorizeAll(ctx, tx, principal, apiAccessResource.require(actionGet, org, clientID, resourceID),
			membersResource.require(actionList, org), groupsResource.require(actionList, org)); err != nil {
			return err
		}
		policy, err := readReviewPolicy(ctx, tx, org, clientID, resourceID)
		if err != nil {
			return err
		}
		view, err = policy.reviewSelections(ctx, tx)
		if err != nil || currentFormat == source52 {
			return err
		}
		// Display these names separately from the evidence that grants access.
		return tx.QueryRow(ctx, `SELECT
 coalesce((SELECT name FROM application_publishers WHERE application_id=$1),''),
 coalesce((SELECT d.name FROM oauth_api_domain_bindings b JOIN organization_domains d ON d.id=b.domain_id
 WHERE b.resource_id=$2 AND b.uri=$3 AND d.organization_id=$4 AND d.verified_at IS NOT NULL AND NOT d.suspended AND d.retired_at IS NULL),'')`,
			policy.applicationID, policy.apiID, view.ResourceURI, ParseKey[Organization](view.ResourceOwnerID)).Scan(&view.PublisherDomain, &view.ResourceDomain)
	})
	return view, err
}

func (service *ManagementService) SetAPIAccess(ctx context.Context, principal Principal, org, clientID, resourceID string, in APIAccessChange) error {
	if principal.kind != memberPrincipal {
		return ErrForbidden
	}
	return pgx.BeginFunc(ctx, service.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, principal, apiAccessResource.require(actionUpdate, org, clientID, resourceID),
			membersResource.require(actionList, org), groupsResource.require(actionList, org)); err != nil {
			return err
		}
		// Issuance takes the matching shared client lock before touching grants.
		if _, err := tx.Exec(ctx, "SELECT client_id FROM oidc_clients WHERE client_id=$1 FOR UPDATE", keyOf[OIDCApplication](clientID)); err != nil {
			return err
		}
		p, err := readReviewPolicy(ctx, tx, org, clientID, resourceID)
		if err != nil {
			return err
		}
		edits, err := p.prepareDecisions(ctx, tx, in)
		if err != nil {
			return err
		}
		for _, edit := range edits {
			if err := p.decide(ctx, tx, principal, edit.before, edit.next); err != nil {
				return err
			}
		}
		return nil
	})
}

func (p *apiPolicy) decide(ctx context.Context, tx pgx.Tx, principal Principal, before, next APIDecision) error {
	var key string
	var dest *storedDecision
	switch next.Authority {
	case "resource":
		key, dest = p.resourceKey(), &p.resource
	case "client":
		key, dest = p.clientKey(), &p.client
	case "consumer":
		key, dest = p.consumerKey(), &p.consumer
	default:
		return ErrForbidden
	}
	if next.Authority == "resource" && before.UseDefaults && next.UseDefaults {
		return nil
	}
	if len(next.Scopes) == 0 && len(before.Scopes) == 0 && before.UseDefaults == next.UseDefaults {
		return nil
	}
	sameApproval := dest.Reviewed == key && dest.UseDefaults == next.UseDefaults && slices.Equal(dest.Scopes, next.Scopes) && dest.Preauthorized == next.Preauthorized && dest.OfflineConsent == next.OfflineConsent
	if sameApproval && slices.EqualFunc(before.Selections, next.Selections, sameScopeSelection) {
		return nil
	}
	removed := slices.DeleteFunc(slices.Clone(before.Scopes), func(name string) bool { return slices.Contains(next.Scopes, name) })
	waiverLost := before.Preauthorized && !next.Preauthorized
	// Policy revisions participate in the review independently. Avoid
	// changing approval or consent versions for selection-only edits.
	if !sameApproval {
		if err := p.saveDecision(ctx, tx, dest, key, next); err != nil {
			return err
		}
	}
	for _, selection := range next.Selections {
		if sameScopeSelection(before.selection(selection.Scope), selection) {
			continue
		}
		if err := replaceAPIScopePolicy(ctx, tx, *p.consumerID, p.applicationID, p.apiID, selection.Scope,
			selection.Mode == "selected", selection.MemberIDs, selection.GroupIDs); err != nil {
			return err
		}
	}
	if currentFormat != source52 && next.Authority != "client" && (len(removed) > 0 || waiverLost) {
		loss := apiAccessLoss{resource: p.apiID, client: &p.applicationID, removed: removed, waiverLost: waiverLost, authority: next.Authority}
		switch next.Authority {
		case "resource":
			p.client.prune(removed)
			p.consumer.prune(removed)
		case "consumer":
			loss.consumer = p.consumerID
		}
		if err := loss.apply(ctx, tx); err != nil {
			return err
		}
	}
	action := "oauth.access.approve"
	if next.Authority == "client" {
		action = "oauth.access.declare"
	} else if next.UseDefaults {
		action = "oauth.access.defaults"
	} else if len(next.Scopes) == 0 {
		action = "oauth.access.withdraw"
	} else if len(removed) > 0 || waiverLost {
		action = "oauth.access.narrow"
	} else if sameApproval {
		action = "oauth.access.selection"
	}
	return managementEvent(ctx, tx, principal, p.OrganizationID, "", action, map[string]any{
		"displayName": p.DisplayName, "resourceId": p.ResourceID, "resourceUri": p.ResourceURI, "clientId": p.ClientID, "clientName": p.ClientName,
		"review": p.Review, "decision": next, "revision": dest.Revision,
	}, map[string]any{"decision": before})
}

func (d *storedDecision) prune(removed []string) {
	d.Scopes = slices.DeleteFunc(slices.Clone(d.Scopes), func(name string) bool { return slices.Contains(removed, name) })
	d.Preauthorized = d.Preauthorized && len(d.Scopes) > 0
	d.OfflineConsent = d.Preauthorized && d.OfflineConsent
}

// Every explicit edit has a fresh revision for stale forms and audit. Only
// a newly granted name needs a new minimum version for pending requests.
// Snapshot the current subset again after any earlier role in the same PUT.
func (p *apiPolicy) saveDecision(ctx context.Context, tx pgx.Tx, dest *storedDecision, key string, next APIDecision) error {
	if currentFormat != source52 && next.Authority == "consumer" && dest.Preauthorized && dest.Reviewed != key {
		// An old activation may have left an open interval. A fresh approval
		// must start at today's decision even when it covers the same scopes.
		if _, err := tx.Exec(ctx, `UPDATE oauth_organization_consents SET withdrawn_order=nextval('authentication_order')
 WHERE organization_id=$1 AND client_id=$2 AND resource_id=$3 AND withdrawn_order IS NULL`, p.consumerID, p.applicationID, p.apiID); err != nil {
			return err
		}
	}
	if next.UseDefaults {
		// Record the reset for audit and stale edits, without freezing a
		// snapshot of today's published permissions in an allowlist.
		next.Scopes = []string{}
	}
	args := []any{p.apiID, p.applicationID, p.consumerID, next.Authority, key, next.Scopes, next.Preauthorized}
	extraColumn, extraArg, extraUpdate := "", "", ""
	if currentFormat != source52 {
		extraColumn, extraArg, extraUpdate = ",offline_consent,use_defaults", ",$8,$11", ",offline_consent=excluded.offline_consent,use_defaults=excluded.use_defaults"
		args = append(args, next.OfflineConsent)
	}
	query := `INSERT INTO oauth_api_decisions AS d(resource_id,client_id,organization_id,authority,reviewed,scopes,preauthorized` + extraColumn + `)
 VALUES($1,$2,$3,$4,$5,$6,$7` + extraArg + `) ON CONFLICT(resource_id,client_id,organization_id,authority) DO UPDATE
 SET revision=gen_random_uuid(),reviewed=excluded.reviewed,scopes=excluded.scopes,preauthorized=excluded.preauthorized` + extraUpdate
	if currentFormat != source52 {
		continued := dest.Reviewed == key && len(dest.Scopes) > 0 && len(next.Scopes) > 0
		versions := map[string]int64{}
		if next.Authority == "client" {
			// Static declarations do not grant or revoke access. Preserve
			// the original binding and any pre-upgrade version floors even
			// when the last declaration is removed.
			continued = dest.Reviewed == key
			if continued {
				versions = dest.ScopeVersions
			}
		} else if continued {
			for _, name := range next.Scopes {
				if !slices.Contains(dest.Scopes, name) {
					versions[name] = dest.Version + 1
				} else if v := dest.ScopeVersions[name]; v > 0 {
					versions[name] = v
				}
			}
		}
		query += `,binding_revision=CASE WHEN d.authority IN ('resource','client') THEN d.binding_revision WHEN $9 THEN coalesce(d.binding_revision,d.revision) END,
 decision_version=d.decision_version+1,scope_versions=$10,
 consent_version=CASE WHEN d.preauthorized AND NOT excluded.preauthorized THEN d.decision_version+1 ELSE d.consent_version END`
		args = append(args, continued, versions, next.UseDefaults)
	}
	var saved storedDecision
	if err := tx.QueryRow(ctx, query+" RETURNING to_jsonb(d)", args...).Scan(&saved); err != nil {
		return err
	}
	*dest = saved
	return nil
}

// ApprovedAPI is the subset needed for consent and token eligibility.
type ApprovedAPI struct {
	Policy                                         string
	Resource                                       APIResource
	ClientRevision                                 string
	ConsumerRevision                               string
	ClientVersion, ConsumerVersion, ConsentVersion int64
	ClientScopes, ConsumerScopes                   map[string]int64
	Preauthorized, OfflineConsent                  bool
}

func ReadApprovedAPI(ctx context.Context, db queryer, org, clientID, resourceID string) (ApprovedAPI, error) {
	api, err := ReadStoredAPIApproval(ctx, db, org, clientID, resourceID)
	if err == nil && !api.Resource.Enabled {
		return ApprovedAPI{}, ErrIneligible
	}
	return api, err
}

// ReadStoredAPIApproval validates the stored decision independently of a temporary
// suspension. Issuance must also require Resource.Enabled for the selected API.
func ReadStoredAPIApproval(ctx context.Context, db queryer, org, clientID, resourceID string) (ApprovedAPI, error) {
	return approvedAPI(ctx, db, org, clientID, resourceID, currentFormat)
}
func approvedAPI(ctx context.Context, db queryer, org, clientID, resourceID string, format idFormat) (ApprovedAPI, error) {
	p, err := readPolicyForFormat(ctx, db, org, clientID, resourceID, format, false)
	if err != nil {
		return ApprovedAPI{}, err
	}
	approved, err := p.approved()
	approved.Policy = p.policy
	return approved, err
}

func (p *apiPolicy) approved() (ApprovedAPI, error) {
	names := p.client.current(p.clientKey())
	offered := p.offered()
	if len(offered) == 0 || (currentFormat == source52 || p.client.Revision != "") && p.client.Reviewed != p.clientKey() {
		return ApprovedAPI{}, ErrIneligible
	}
	// A generic launch checks the API owner here and binds the actual
	// approval when the Member selects an organization.
	if currentFormat != source52 {
		names = offered
	}
	out := ApprovedAPI{ClientRevision: p.client.binding(), ClientVersion: p.client.Version, ClientScopes: p.client.ScopeVersions, Resource: APIResource{ID: p.ResourceID, DisplayName: p.DisplayName, OwnerOrganizationID: p.ResourceOwnerID, ResourceURI: p.ResourceURI, Revision: p.resourceEdit, Enabled: p.ResourceEnabled}}
	if p.consumerID != nil {
		names = p.consumer.current(p.consumerKey())
		if !p.enrolled || len(names) == 0 {
			return ApprovedAPI{}, ErrIneligible
		}
		out.ConsumerRevision, out.Preauthorized = p.consumer.binding(), p.consumer.Preauthorized
		out.OfflineConsent = p.consumer.OfflineConsent
		out.ConsumerVersion, out.ConsumerScopes, out.ConsentVersion = p.consumer.Version, p.consumer.ScopeVersions, p.consumer.ConsentVersion
	}
	for _, scope := range p.Available {
		if slices.Contains(names, scope.Name) && slices.Contains(offered, scope.Name) &&
			(currentFormat != source52 || slices.Contains(p.client.Scopes, scope.Name)) {
			out.Resource.Scopes = append(out.Resource.Scopes, scope)
		}
	}
	if len(out.Resource.Scopes) == 0 {
		return ApprovedAPI{}, ErrIneligible
	}
	return out, nil
}
