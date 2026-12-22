package identity

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"
)

type ServiceGrantDecision struct {
	Authority string   `json:"authority"`
	Allowed   []string `json:"allowed"`
	Scopes    []string `json:"scopes"`
}

type ServiceGrantReview struct {
	OrganizationID  string                 `json:"organizationId"`
	RecipientID     string                 `json:"recipientId"`
	RecipientKind   string                 `json:"recipientKind"`
	DisplayName     string                 `json:"displayName"`
	ControllerID    string                 `json:"controllerId"`
	ResourceID      string                 `json:"resourceId"`
	ResourceName    string                 `json:"resourceName"`
	ResourceURI     string                 `json:"resourceUri"`
	ResourceOwnerID string                 `json:"resourceOwnerId"`
	Available       []APIScope             `json:"available"`
	Decisions       []ServiceGrantDecision `json:"decisions"`
	Paths           []ServiceGrantPath     `json:"paths"`
	Review          string                 `json:"review"`
}

type ServiceGrantChange struct {
	ExpectedReview string   `json:"expectedReview"`
	Authority      string   `json:"authority"`
	Scopes         []string `json:"scopes"`
}

// Resolve the registered kind before choosing an approval path. A foreign
// API owner sees a direct client's ID, never its local account or name.
func readServiceGrant(ctx context.Context, db queryer, org, id, resource string) (ServiceGrantReview, error) {
	r := ServiceGrantReview{OrganizationID: org, RecipientID: id, ResourceID: resource, Available: []APIScope{}, Paths: []ServiceGrantPath{}}
	var recipientVersion, history string
	var controllerActive, active, published bool
	var lifecycle, apiLifecycle int64
	var scopes []APIScope
	var approved map[string][]string
	err := db.QueryRow(ctx, `WITH recipient AS (
 SELECT c.owner_organization_id AS controller,c.display_name,c.enabled AND c.registration @> '{"clientCredentials":true}' AS active,
 c.published,c.revision FROM oidc_clients c WHERE c.client_id=$2 AND NOT c.system
 UNION ALL SELECT a.organization_id,CASE WHEN a.organization_id=$1 THEN a.display_name ELSE 'Service Account client' END,
 a.status='active' AND a.client_status='active',false,a.revision FROM service_accounts a WHERE a.client_id=$2
 UNION ALL SELECT a.organization_id,a.display_name,a.status='active',false,a.revision
 FROM service_accounts a WHERE a.id=$2 AND a.organization_id=$1
 UNION ALL SELECT i.organization_id,c.display_name,i.service_enabled,false,i.service_revision
 FROM management_application_identities i JOIN oidc_clients c ON c.client_id=i.client_id WHERE i.id=$2 AND i.organization_id=$1
 ), decisions AS (
 SELECT authority,coalesce(array_agg(permission ORDER BY permission) FILTER(WHERE approved
 AND scope_id=(api_scope_ids(resource_id,ARRAY[permission]))[1]),'{}') AS approved,
 jsonb_agg(revision ORDER BY permission) AS revisions FROM service_grants WHERE resource_id=$3 AND recipient_id=$2
 AND (authority IN ('resource','client') OR organization_id=$1) GROUP BY authority
 )
 SELECT k.kind,p.display_name,p.controller,p.active AND NOT k.retired AND r.enabled,p.published,ctrl.status='enabled',
 jsonb_build_array(p.revision,ctrl.lifecycle_revision,r.revision)::text,
 r.display_name,r.resource_uri,r.owner_organization_id,r.scopes,o.lifecycle_revision,owner.lifecycle_revision,
 coalesce((SELECT jsonb_object_agg(authority,approved) FROM decisions),'{}'),
 coalesce((SELECT jsonb_object_agg(authority,revisions)::text FROM decisions),'')
 FROM recipient p JOIN resource_ids k ON k.id=$2 JOIN organizations ctrl ON ctrl.id=p.controller
 JOIN organizations o ON o.id=$1 JOIN oauth_api_resources r ON r.id=$3
 JOIN organizations owner ON owner.id=r.owner_organization_id
 WHERE o.status='enabled' AND r.purged_at IS NULL AND owner.status='enabled'`,
		ParseKey[Organization](org), ParseRuntimeUUID(id), ParseKey[APIResource](resource)).Scan(
		&r.RecipientKind, &r.DisplayName, ScanKey[Organization](&r.ControllerID), &active, &published, &controllerActive, &recipientVersion,
		&r.ResourceName, &r.ResourceURI, ScanKey[Organization](&r.ResourceOwnerID), &scopes, &lifecycle, &apiLifecycle, &approved, &history)
	if err != nil {
		return r, storageError(err)
	}
	var pathHistory string
	r.Paths, pathHistory, err = localGrantPaths(ctx, db, org, id, resource)
	if err != nil {
		return r, err
	}
	names := []string{}
	for _, p := range scopes {
		if p.AllowsApplication() {
			names = append(names, p.Name)
		}
	}
	show := func(role string, allowed []string) {
		current := append([]string{}, approved[role]...)
		if !active || !controllerActive {
			allowed = current
		}
		r.Decisions = append(r.Decisions, ServiceGrantDecision{role, append([]string{}, allowed...), current})
	}
	if r.RecipientKind == "serviceAccount" || r.RecipientKind == "applicationIdentity" {
		// A subject can keep an independent grant while all its paths are paused.
		// New authority requires a currently approved route to this subject.
		allowed := slices.Clone(approved["subject"])
		for _, path := range r.Paths {
			if path.Available {
				allowed = append(allowed, path.Approved...)
			}
		}
		slices.Sort(allowed)
		allowed = slices.Compact(allowed)
		if len(allowed) > 0 || approved["subject"] != nil {
			show("subject", allowed)
		}
	} else {
		if org == r.ResourceOwnerID && (active && controllerActive || approved["resource"] != nil) {
			show("resource", names)
		}
		if org == r.ControllerID && (len(approved["resource"]) > 0 || approved["client"] != nil) {
			show("client", approved["resource"])
		}
		if (org == r.ControllerID || published) && (len(r.Paths) > 0 && len(approved["client"]) > 0 || approved["consumer"] != nil) {
			allowed := approved["client"]
			if !slices.ContainsFunc(r.Paths, func(p ServiceGrantPath) bool { return p.Available }) {
				allowed = approved["consumer"]
			}
			show("consumer", allowed)
		}
	}
	if len(r.Decisions) == 0 {
		return r, ErrNotFound
	}
	for _, p := range scopes {
		if p.AllowsApplication() && slices.ContainsFunc(r.Decisions, func(d ServiceGrantDecision) bool { return slices.Contains(d.Allowed, p.Name) }) {
			r.Available = append(r.Available, p)
		}
	}
	r.Review = reviewKey("service grants", r, recipientVersion, history, pathHistory, lifecycle, apiLifecycle)
	return r, nil
}

func (s *ManagementService) ServiceGrant(ctx context.Context, p Principal, org, id, resource string, in *ServiceGrantChange) (ServiceGrantReview, error) {
	var result ServiceGrantReview
	if p.kind != memberPrincipal {
		return result, ErrForbidden
	}
	action := actionGet
	opts := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	if in != nil {
		if in.ExpectedReview == "" || in.Scopes == nil || len(in.Scopes) > 64 {
			return result, ErrInvalid
		}
		if p.clientID.String() == id {
			return result, ErrForbidden
		}
		action = actionUpdate
		opts = pgx.TxOptions{}
	}
	err := pgx.BeginTxFunc(ctx, s.store.pool, opts, func(tx pgx.Tx) error {
		if in != nil {
			if err := managementLock(ctx, tx); err != nil {
				return err
			}
		}
		if err := authorizeAll(ctx, tx, p, serviceGrantResource.require(action, org, id, resource)); err != nil {
			return err
		}
		before, err := readServiceGrant(ctx, tx, org, id, resource)
		if err != nil {
			return err
		}
		if in == nil {
			result = before
			return nil
		}
		if before.Review != in.ExpectedReview {
			return ErrConflict
		}
		if slices.ContainsFunc(before.Paths, func(path ServiceGrantPath) bool { return path.ClientID == p.clientID.String() }) {
			return ErrForbidden
		}
		i := slices.IndexFunc(before.Decisions, func(d ServiceGrantDecision) bool { return d.Authority == in.Authority })
		if i < 0 {
			return ErrForbidden
		}
		d := before.Decisions[i]
		next := slices.Sorted(slices.Values(in.Scopes))
		for j, name := range next {
			if j > 0 && name == next[j-1] || !slices.Contains(d.Allowed, name) {
				return ErrInvalid
			}
		}
		if slices.Equal(next, d.Scopes) {
			return ErrConflict
		}
		result, err = commitServiceGrant(ctx, tx, p, before, d, next, "")
		return err
	})
	return result, err
}

func commitServiceGrant(ctx context.Context, tx pgx.Tx, p Principal, before ServiceGrantReview, d ServiceGrantDecision, next []string, batchID string) (ServiceGrantReview, error) {
	if err := saveServiceGrant(ctx, tx, before, d, next); err != nil {
		return ServiceGrantReview{}, err
	}
	result, err := readServiceGrant(ctx, tx, before.OrganizationID, before.RecipientID, before.ResourceID)
	if err != nil {
		return result, err
	}
	previous := map[string]any{"decision": d, "review": before.Review}
	var changes any = result
	if batchID != "" {
		// Record exactly which generations this authority added. A narrowed
		// grant may later have different revisions for the same scope names.
		var revisions map[string]string
		err := tx.QueryRow(ctx, `SELECT jsonb_object_agg(permission,revision) FROM service_grants
 WHERE resource_id=$1 AND recipient_id=$2 AND authority=$3 AND organization_id=$4
 AND approved AND NOT (permission=ANY($5::text[]))`, ParseKey[APIResource](before.ResourceID),
			ParseRuntimeUUID(before.RecipientID), d.Authority, ParseKey[Organization](before.OrganizationID), d.Scopes).Scan(&revisions)
		if err != nil {
			return result, err
		}
		changes = struct {
			ServiceGrantReview
			BatchID   string            `json:"batchId"`
			Revisions map[string]string `json:"revisions"`
		}{result, batchID, revisions}
	}
	return result, managementEvent(ctx, tx, p, before.OrganizationID, "", "serviceGrant."+d.Authority, changes, previous)
}

func saveServiceGrant(ctx context.Context, tx pgx.Tx, r ServiceGrantReview, d ServiceGrantDecision, next []string) error {
	api, id, org := ParseKey[APIResource](r.ResourceID), ParseRuntimeUUID(r.RecipientID), ParseKey[Organization](r.OrganizationID)
	removed := slices.DeleteFunc(slices.Clone(d.Scopes), func(name string) bool { return slices.Contains(next, name) })
	if len(removed) > 0 {
		// Narrowing the offer prunes all dependent approvals. Withdrawing
		// the local subject grant leaves independent client approvals intact.
		if _, err := tx.Exec(ctx, `UPDATE service_grants SET approved=false,revision=gen_random_uuid()
 WHERE resource_id=$1 AND recipient_id=$2 AND permission=ANY($3) AND approved
 AND ((authority=$4 AND organization_id=$5) OR ($4='resource' AND authority='client')
 OR ($4 IN ('resource','client') AND authority='consumer'))`, api, id, removed, d.Authority, org); err != nil {
			return err
		}
	}
	added := slices.DeleteFunc(slices.Clone(next), func(name string) bool { return slices.Contains(d.Scopes, name) })
	if len(added) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `INSERT INTO service_grants(resource_id,recipient_id,recipient_kind,authority,organization_id,permission,approved,scope_id)
 SELECT $1,$2,$3,$4,$5,p,true,(api_scope_ids($1,ARRAY[p]))[1] FROM unnest($6::text[]) p
 ON CONFLICT(resource_id,recipient_id,authority,organization_id,permission)
 DO UPDATE SET approved=true,scope_id=excluded.scope_id,revision=gen_random_uuid()`, api, id, r.RecipientKind, d.Authority, org, added)
	return err
}
