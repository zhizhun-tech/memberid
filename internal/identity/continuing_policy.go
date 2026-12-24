package identity

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
)

// A policy is one reviewed path to one audience. Its ID is a selector,
// never a credential. Keep these approvals separate from autonomous access.
type ContinuingPolicyInput struct {
	ClientID      string   `json:"clientId"`
	Use           string   `json:"use"`
	BindingID     string   `json:"bindingId,omitempty"`
	ResourceID    string   `json:"resourceId"`
	Permissions   []string `json:"permissions"`
	Presentations []string `json:"presentations"`
	MaxDays       int      `json:"maxDays"`
}

type ContinuingPolicy struct {
	ContinuingPolicyInput
	ID             string     `json:"id"`
	OrganizationID string     `json:"organizationId"`
	ControllerID   string     `json:"controllerId"`
	OwnerID        string     `json:"ownerId"`
	ActorID        string     `json:"actorId"`
	ActorName      string     `json:"actorName"`
	ClientName     string     `json:"clientName"`
	ResourceName   string     `json:"resourceName"`
	ResourceURI    string     `json:"resourceUri"`
	ApprovedBy     []string   `json:"approvedBy"`
	Revision       int64      `json:"revision"`
	Withdrawn      bool       `json:"withdrawn"`
	Active         bool       `json:"active"`
	Scopes         []APIScope `json:"-"`
	subject        ServiceSubject
	version        string
	available      bool
}

type ContinuingDecision struct {
	Operation        string   `json:"operation"`
	ExpectedRevision int64    `json:"expectedRevision"`
	Permissions      []string `json:"permissions,omitempty"`
	Presentations    []string `json:"presentations,omitempty"`
	MaxDays          *int     `json:"maxDays,omitempty"`
}

func (d ContinuingPolicy) path() ServicePath {
	return ServicePath{OrganizationID: d.OrganizationID, ClientID: d.ClientID, Use: d.Use, BindingID: d.BindingID}
}

func (d ContinuingPolicy) parties() []string {
	return []string{d.OrganizationID, d.ControllerID, d.OwnerID}
}

func subsetOf(request, allowed []string) bool {
	if len(request) == 0 || len(request) > len(allowed) {
		return false
	}
	for i, s := range request {
		if !slices.Contains(allowed, s) || slices.Contains(request[:i], s) {
			return false
		}
	}
	return true
}

// Pin lifecycle and trust generations, but allow normal key rotation,
// display edits and a reversible pause of an application or API.
func (d *ContinuingPolicy) resolve(ctx context.Context, db queryer) error {
	subject, paused, err := readServiceSubject(ctx, db, d.path())
	if err != nil {
		return err
	}
	var owner, controller string
	var lifecycle, access int64
	var enabled, key bool
	var scopes []APIScope
	err = db.QueryRow(ctx, `SELECT r.owner_organization_id::text,o.lifecycle_revision,r.access_revision,
 r.display_name,r.resource_uri,r.scopes,r.enabled AND o.status='enabled',
 coalesce(c.owner_organization_id,a.organization_id)::text,coalesce(c.display_name,a.display_name),
 coalesce(a.display_name,c.display_name),EXISTS (SELECT FROM service_keys k WHERE k.client_id=$2 AND `+activeServiceKey+`)
 FROM oauth_api_resources r JOIN organizations o ON o.id=r.owner_organization_id
 LEFT JOIN oidc_clients c ON c.client_id=$2
 LEFT JOIN service_accounts a ON a.id=$3
 WHERE r.id=$1 AND r.purged_at IS NULL`, ParseKey[APIResource](d.ResourceID), ParseRuntimeUUID(d.ClientID), ParseRuntimeUUID(subject.ID)).Scan(
		&owner, &lifecycle, &access, &d.ResourceName, &d.ResourceURI, &scopes, &enabled, &controller, &d.ClientName, &d.ActorName, &key)
	if err != nil {
		return storageError(err)
	}
	version := reviewKey("continuing path", subject.Version, owner, lifecycle, access)
	if d.ID == "" {
		d.OwnerID, d.ControllerID, d.ActorID, d.version = owner, controller, subject.ID, version
	} else if d.OwnerID != owner || d.ControllerID != controller || d.ActorID != subject.ID || d.version != version {
		return ErrIneligible
	}
	d.subject = subject
	d.Scopes = []APIScope{}
	for _, s := range scopes {
		if s.AllowsMember() && slices.Contains(d.Permissions, s.Name) {
			d.Scopes = append(d.Scopes, s)
		}
	}
	d.available = enabled && !paused && key && len(d.Scopes) > 0 && len(d.Scopes) == len(d.Permissions)
	d.Active = d.available && !d.Withdrawn && !slices.ContainsFunc(d.parties(), func(id string) bool { return !slices.Contains(d.ApprovedBy, id) })
	return nil
}

// A paused or retired path is still available to its administrators for
// withdrawal. Never resolve retired permission IDs by their former names.
func readContinuingPolicy(ctx context.Context, db queryer, id string) (ContinuingPolicy, error) {
	var d ContinuingPolicy
	err := db.QueryRow(ctx, `SELECT id::text,organization_id::text,client_id::text,controller_id::text,actor_id::text,
 path,coalesce(binding_id::text,''),path_version,resource_id::text,owner_id::text,
 ARRAY(SELECT name FROM oauth_api_scope_identities i WHERE i.id=ANY(p.scope_ids) AND NOT i.retired AND i.resource_id=p.resource_id ORDER BY name),
 presentations,max_days,approved_by::text[],revision,withdrawn FROM continuing_policies p WHERE id=$1`,
		ParseKey[ContinuingPolicy](id)).Scan(&d.ID, &d.OrganizationID, &d.ClientID, &d.ControllerID, &d.ActorID,
		&d.Use, &d.BindingID, &d.version, &d.ResourceID, &d.OwnerID, &d.Permissions, &d.Presentations, &d.MaxDays, &d.ApprovedBy, &d.Revision, &d.Withdrawn)
	if err != nil {
		return d, storageError(err)
	}
	err = d.resolve(ctx, db)
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrIneligible) {
		return d, nil
	}
	return d, err
}

func continuingIDs(ctx context.Context, db queryer, org string, admin bool) ([]string, error) {
	var ids []string
	err := db.QueryRow(ctx, `SELECT ARRAY(SELECT id::text FROM continuing_policies
 WHERE NOT withdrawn AND (organization_id=$1 OR ($2 AND (controller_id=$1 OR owner_id=$1))) ORDER BY id)`, ParseKey[Organization](org), admin).Scan(&ids)
	return ids, err
}

func (s *ManagementService) ContinuingPolicies(ctx context.Context, p Principal, org string) ([]ContinuingPolicy, error) {
	if p.kind != memberPrincipal {
		return nil, ErrForbidden
	}
	out := []ContinuingPolicy{}
	err := pgx.BeginTxFunc(ctx, s.store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := authorizeAll(ctx, tx, p, apiDelegations.require(actionGet, org)); err != nil {
			return err
		}
		ids, err := continuingIDs(ctx, tx, org, true)
		if err != nil {
			return err
		}
		for _, id := range ids {
			d, err := readContinuingPolicy(ctx, tx, id)
			if err != nil {
				return err
			}
			out = append(out, d)
		}
		return nil
	})
	return out, err
}

func (s *ManagementService) ProposeContinuingPolicy(ctx context.Context, p Principal, org string, in ContinuingPolicyInput) (ContinuingPolicy, error) {
	if p.kind != memberPrincipal {
		return ContinuingPolicy{}, ErrForbidden
	}
	var out ContinuingPolicy
	if !ParseRuntimeUUID(in.ClientID).Valid || !ParseKey[APIResource](in.ResourceID).Valid() ||
		!subsetOf(in.Presentations, []string{"backend", "browser"}) || len(in.Permissions) < 1 || len(in.Permissions) > 64 || in.MaxDays < 0 || in.MaxDays > 36500 {
		return out, ErrInvalid
	}
	err := pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, p, apiDelegations.require(actionCreate, org)); err != nil {
			return err
		}
		d := ContinuingPolicy{ContinuingPolicyInput: in, OrganizationID: org}
		if err := d.resolve(ctx, tx); err != nil {
			return err
		}
		if !d.available {
			return ErrIneligible
		}
		var id string
		err := tx.QueryRow(ctx, `INSERT INTO continuing_policies
 (organization_id,client_id,controller_id,actor_id,path,binding_id,path_version,resource_id,owner_id,scope_ids,presentations,max_days)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,api_scope_ids($8,$10),$11,$12)
 ON CONFLICT DO NOTHING RETURNING id::text`, ParseKey[Organization](org), ParseRuntimeUUID(d.ClientID), ParseKey[Organization](d.ControllerID),
			ParseRuntimeUUID(d.ActorID), d.Use, OptionalKey[TrustBinding](d.BindingID), d.version, ParseKey[APIResource](d.ResourceID),
			ParseKey[Organization](d.OwnerID), d.Permissions, d.Presentations, d.MaxDays).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		out, err = readContinuingPolicy(ctx, tx, id)
		if err != nil {
			return err
		}
		return managementEvent(ctx, tx, p, org, "", "oauth.access.continuing.propose", out.audit(), nil)
	})
	return out, err
}

func (d ContinuingPolicy) audit() map[string]any {
	return map[string]any{"displayName": d.ResourceName, "policyId": d.ID, "organizationId": d.OrganizationID, "actorId": d.ActorID, "revision": d.Revision, "definition": d.ContinuingPolicyInput}
}

func (s *ManagementService) DecideContinuingPolicy(ctx context.Context, p Principal, org, id string, in ContinuingDecision) (ContinuingPolicy, error) {
	var out ContinuingPolicy
	if p.kind != memberPrincipal {
		return out, ErrForbidden
	}
	if !ParseKey[ContinuingPolicy](id).Valid() || in.ExpectedRevision < 1 {
		return out, ErrInvalid
	}
	err := pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, p, apiDelegations.require(actionUpdate, org)); err != nil {
			return err
		}
		d, err := readContinuingPolicy(ctx, tx, id)
		if err != nil {
			return err
		}
		if !slices.Contains(d.parties(), org) {
			return ErrNotFound
		}
		if d.Withdrawn || d.Revision != in.ExpectedRevision {
			return ErrConflict
		}
		previous := d.audit()
		if in.Operation != "narrow" && (in.Permissions != nil || in.Presentations != nil || in.MaxDays != nil) {
			return ErrInvalid
		}
		switch in.Operation {
		case "approve":
			if !d.available || slices.Contains(d.ApprovedBy, org) {
				return ErrConflict
			}
			if p.clientID.String() == d.ClientID {
				return ErrForbidden
			}
			d.ApprovedBy = append(d.ApprovedBy, org)
		case "narrow":
			if in.Permissions == nil && in.Presentations == nil && in.MaxDays == nil {
				return ErrInvalid
			}
			if in.Permissions != nil {
				if !subsetOf(in.Permissions, d.Permissions) {
					return ErrInvalid
				}
				d.Permissions = in.Permissions
			}
			if in.Presentations != nil {
				if !subsetOf(in.Presentations, d.Presentations) {
					return ErrInvalid
				}
				d.Presentations = in.Presentations
			}
			if in.MaxDays != nil {
				if *in.MaxDays < 1 || *in.MaxDays > 36500 || d.MaxDays != 0 && *in.MaxDays > d.MaxDays {
					return ErrInvalid
				}
				d.MaxDays = *in.MaxDays
			}
		case "withdraw":
			d.Withdrawn = true
		default:
			return ErrInvalid
		}
		_, err = tx.Exec(ctx, `UPDATE continuing_policies SET revision=revision+1,approved_by=$2,withdrawn=$3,
 scope_ids=api_scope_ids(resource_id,$4),presentations=$5,max_days=$6 WHERE id=$1`,
			ParseKey[ContinuingPolicy](id), ParseKeys[Organization](d.ApprovedBy), d.Withdrawn, d.Permissions, d.Presentations, d.MaxDays)
		if err != nil {
			return err
		}
		out, err = readContinuingPolicy(ctx, tx, id)
		if err != nil {
			return err
		}
		return managementEvent(ctx, tx, p, org, "", "oauth.access.continuing."+in.Operation, out.audit(), previous)
	})
	return out, err
}
