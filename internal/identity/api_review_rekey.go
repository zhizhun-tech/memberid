package identity

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// These source identifiers belong in the protected maintenance report only.
// A delegation needs a new proposal. A decision needs its named authority.
type APIReviewRequired struct {
	ResourceID     string `json:"resourceId"`
	ClientID       string `json:"clientId"`
	OrganizationID string `json:"organizationId"`
	Authority      string `json:"authority"`
	DelegationID   string `json:"delegationId,omitempty"`
}

type apiReviewSubject struct {
	resource, client, organization pgtype.UUID
}

type apiReviewRekey struct {
	targets   map[pgtype.UUID]idAssignment
	consumers map[apiReviewSubject]storedDecision
	updates   pgx.Batch
	required  []APIReviewRequired
}

// rekeyAPIReviews runs under the stopped upgrade's maintenance and table
// locks, before parent keys change. The caller must allow the coordinated
// FK swap and roll back the whole transaction on any error.
func rekeyAPIReviews(ctx context.Context, tx pgx.Tx, installation IDManifestInstallation, reviewed []byte) ([]APIReviewRequired, error) {
	verified, _, err := matchIDManifest(ctx, tx, installation, "verify", reviewed)
	if err != nil {
		return nil, err
	}
	return applyAPIReviews(ctx, tx, verified)
}

func applyAPIReviews(ctx context.Context, tx pgx.Tx, verified *idManifest) ([]APIReviewRequired, error) {
	r := apiReviewRekey{
		targets:   make(map[pgtype.UUID]idAssignment),
		consumers: make(map[apiReviewSubject]storedDecision),
	}
	for _, row := range verified.Mappings {
		switch row.Kind {
		case "apiResource", "organization", "apiDelegation", "application":
			r.targets[ParseRuntimeUUID(row.UUID)] = row
		}
	}
	// Finish both checks against the original rows before writing any key.
	if err := r.decisions(ctx, tx); err != nil {
		return nil, err
	}
	if err := r.delegations(ctx, tx); err != nil {
		return nil, err
	}
	if r.updates.Len() == 0 {
		return nil, nil
	}
	results := tx.SendBatch(ctx, &r.updates)
	defer results.Close()
	for range r.updates.Len() {
		tag, err := results.Exec()
		if err != nil {
			return nil, err
		}
		if tag.RowsAffected() != 1 {
			return nil, errors.New("API review source changed during reassignment")
		}
	}
	return r.required, results.Close()
}

func (r *apiReviewRekey) target(id pgtype.UUID, kind string) pgtype.UUID {
	row := r.targets[id]
	if row.Kind != kind || kind == "application" && row.Protocol != "oidc" {
		return pgtype.UUID{}
	}
	return ParseRuntimeUUID(row.TargetUUID)
}

// The old review hashes bind revision links, not the scope arrays. Check
// each subset separately, including proposals that are only partly approved.
func reviewSubset[T comparable](names, allowed []T) bool {
	for i, name := range names {
		if !slices.Contains(allowed, name) || slices.Contains(names[:i], name) {
			return false
		}
	}
	return true
}

func reviewScopeNames(scopes []APIScope) []string {
	names := make([]string, len(scopes))
	for i, scope := range scopes {
		names[i] = scope.Name
	}
	return names
}

// A missing upstream decision cannot support a downstream approval even if
// its revision still appears in the dependent digest.
func (p *apiPolicy) reviewedForRekey(authority string) bool {
	p.recognizeV1Decisions()
	if p.resource.Reviewed != p.resourceKey() || !reviewSubset(p.resource.Scopes, reviewScopeNames(p.Available)) {
		return false
	}
	if authority == "resource" {
		return true
	}
	if len(p.resource.Scopes) == 0 || p.client.Reviewed != p.clientKey() || !reviewSubset(p.client.Scopes, p.resource.Scopes) {
		return false
	}
	if authority == "client" {
		return true
	}
	return authority == "consumer" && p.enrolled && len(p.client.Scopes) != 0 &&
		p.consumer.Reviewed == p.consumerKey() && reviewSubset(p.consumer.Scopes, p.client.Scopes)
}

func (r *apiReviewRekey) decisions(ctx context.Context, tx pgx.Tx) error {
	// Include ineligible rows. Their old hash must never be interpreted as a
	// destination review, even if it already equals the destination digest.
	rows, err := tx.Query(ctx, `SELECT d.resource_id,d.client_id,d.organization_id,d.authority,to_jsonb(d),
 r.scopes,r.revision,ro.lifecycle_revision,c.revision,co.lifecycle_revision,
 o.lifecycle_revision,coalesce(e.allowed,false) AND o.status='enabled',coalesce(e.activation_id::text,''),
 coalesce(to_jsonb(rd),'{}'),coalesce(to_jsonb(cd),'{}'),
 r.enabled AND c.enabled AND NOT c.system AND coalesce(c.registration->>'subjectKind'='member',false)
 AND c.registration->'redirect_uris'->>0 IS NOT NULL AND ro.status='enabled' AND co.status='enabled'
 AND (d.authority<>'resource' OR d.organization_id=ro.id)
 AND (d.authority<>'client' OR d.organization_id=co.id)
 FROM oauth_api_decisions d JOIN oauth_api_resources r ON r.id=d.resource_id
 JOIN oidc_clients c ON c.client_id=d.client_id JOIN organizations ro ON ro.id=r.owner_organization_id
 JOIN organizations co ON co.id=c.owner_organization_id JOIN organizations o ON o.id=d.organization_id
 LEFT JOIN oidc_organization_application_policies e ON e.client_id=c.client_id AND e.organization_id=o.id
 LEFT JOIN oauth_api_decisions rd ON rd.resource_id=r.id AND rd.client_id=c.client_id AND rd.organization_id=ro.id AND rd.authority='resource'
 LEFT JOIN oauth_api_decisions cd ON cd.resource_id=r.id AND cd.client_id=c.client_id AND cd.organization_id=co.id AND cd.authority='client'
 ORDER BY d.resource_id,d.client_id,d.organization_id,d.authority FOR UPDATE OF d`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var p apiPolicy
		var org OrganizationID
		var decision storedDecision
		var authority string
		var eligible bool
		if err := rows.Scan(&p.apiID.value, &p.applicationID.value, &org.value, &authority, &decision,
			&p.Available, &p.resourceRevision, &p.resourceLifecycle, &p.clientRevision, &p.clientLifecycle,
			&p.consumerLifecycle, &p.enrolled, &p.activation, &p.resource, &p.client, &eligible); err != nil {
			return err
		}
		p.consumerID = &org
		if authority == "consumer" {
			p.consumer = decision
		}
		src := apiReviewSubject{p.apiID.value, p.applicationID.value, org.value}
		current := eligible && p.reviewedForRekey(authority)
		p.apiID.value = r.target(src.resource, "apiResource")
		p.applicationID.value = r.target(src.client, "application")
		org.value = r.target(src.organization, "organization")
		if !p.apiID.Valid() || !p.applicationID.Valid() || !org.Valid() {
			return errInvalidManifest
		}
		var reviewed string
		if current {
			switch authority {
			case "resource":
				reviewed = p.resourceKey()
			case "client":
				reviewed = p.clientKey()
			case "consumer":
				reviewed = p.consumerKey()
				r.consumers[src] = p.consumer
			}
		} else if len(decision.Scopes) != 0 {
			r.required = append(r.required, src.renewal(authority, ""))
		}
		r.updates.Queue(`UPDATE oauth_api_decisions SET resource_id=$1,client_id=$2,organization_id=$3,reviewed=$4
 WHERE resource_id=$5 AND client_id=$6 AND organization_id=$7 AND authority=$8 AND revision=$9`,
			p.apiID, p.applicationID, org, reviewed, src.resource, src.client, src.organization, authority, ParseRuntimeUUID(decision.Revision))
	}
	return rows.Err()
}

func (s apiReviewSubject) renewal(authority, delegation string) APIReviewRequired {
	return APIReviewRequired{ResourceID: s.resource.String(), ClientID: s.client.String(), OrganizationID: s.organization.String(), Authority: authority, DelegationID: delegation}
}

func (r *apiReviewRekey) delegations(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `SELECT d.id,d.source_id,d.client_id,d.organization_id,d.target_id,
 d.source_scope,d.target_scopes,d.reviewed,d.revision,d.withdrawn,d.approved_by,
 d.secret_sha256 IS NOT NULL,coalesce(d.secret_sha256 ~ '^[0-9a-fA-F]{64}$',false),
 s.owner_organization_id,c.owner_organization_id,o.id,t.scopes,t.revision,o.lifecycle_revision,
 t.enabled AND o.status='enabled'
 FROM oauth_api_delegations d JOIN oidc_clients c ON c.client_id=d.client_id
 JOIN oauth_api_resources s ON s.id=d.source_id JOIN oauth_api_resources t ON t.id=d.target_id
 JOIN organizations o ON o.id=t.owner_organization_id ORDER BY d.id FOR UPDATE OF d`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var src apiReviewSubject
		var id, target, sourceOwner, clientOwner, targetOwner pgtype.UUID
		var sourceScope, original string
		var requested []string
		var available []APIScope
		var approved []pgtype.UUID
		var revision, targetRevision, lifecycle int64
		var withdrawn, hasSecret, validSecret, enabled bool
		if err := rows.Scan(&id, &src.resource, &src.client, &src.organization, &target, &sourceScope,
			&requested, &original, &revision, &withdrawn, &approved, &hasSecret, &validSecret,
			&sourceOwner, &clientOwner, &targetOwner, &available, &targetRevision, &lifecycle, &enabled); err != nil {
			return err
		}
		parties := []pgtype.UUID{src.organization, sourceOwner, clientOwner, targetOwner}
		if !reviewSubset(approved, parties) {
			return errors.New("ambiguous API delegation approvers")
		}
		expectedRevision := int64(1 + len(approved))
		if withdrawn {
			expectedRevision++
		}
		if revision != expectedRevision || hasSecret != (!withdrawn && slices.Contains(approved, sourceOwner)) || hasSecret && !validSecret {
			return errors.New("inconsistent API delegation approval state")
		}

		consumer, ok := r.consumers[src]
		current := ok && enabled && slices.Contains(consumer.Scopes, sourceScope) && reviewSubset(requested, reviewScopeNames(available)) &&
			(original == reviewKey("delegation", consumer.Revision, target.String(), targetRevision, lifecycle) ||
				original == reviewHash(consumer.Revision, legacyReviewID(APIResourceID{value: target}), targetRevision, lifecycle))
		newID := r.target(id, "apiDelegation")
		resource := r.target(src.resource, "apiResource")
		client := r.target(src.client, "application")
		organization := r.target(src.organization, "organization")
		destination := r.target(target, "apiResource")
		if !newID.Valid || !resource.Valid || !client.Valid || !organization.Valid || !destination.Valid {
			return errInvalidManifest
		}
		for i, org := range approved {
			approved[i] = r.target(org, "organization")
			if !approved[i].Valid {
				return errInvalidManifest
			}
		}
		var reviewed string
		if current {
			reviewed = reviewKey("delegation", consumer.Revision, destination.String(), targetRevision, lifecycle)
		} else if !withdrawn {
			r.required = append(r.required, src.renewal("delegation", id.String()))
		}
		r.updates.Queue(`UPDATE oauth_api_delegations SET id=$1,source_id=$2,client_id=$3,organization_id=$4,
 target_id=$5,approved_by=$6,reviewed=$7 WHERE id=$8 AND revision=$9`,
			newID, resource, client, organization, destination, approved, reviewed, id, revision)
	}
	return rows.Err()
}
