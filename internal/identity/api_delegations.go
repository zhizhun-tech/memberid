package identity

import (
	"context"
	"crypto/subtle"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type DelegationServiceActor struct {
	ClientID  string `json:"clientId"`
	Use       string `json:"use"`
	BindingID string `json:"bindingId,omitempty"`
}

func (a *DelegationServiceActor) UnmarshalJSON(raw []byte) error {
	return decodeAccessFields(raw, map[string]any{"clientId": &a.ClientID, "use": &a.Use, "bindingId": &a.BindingID})
}

func (a DelegationServiceActor) Path(org string) ServicePath {
	return ServicePath{OrganizationID: org, ClientID: a.ClientID, Use: a.Use, BindingID: a.BindingID}
}

// A delegation is immutable. Changing any participant or permission needs
// a new proposal and a new authorization from the Member.
type DelegationInput struct {
	ClientID     string                  `json:"clientId"`
	SourceID     string                  `json:"sourceId"`
	SourceScope  string                  `json:"sourceScope"`
	TargetID     string                  `json:"targetId"`
	TargetScopes []string                `json:"targetScopes"`
	ServiceActor *DelegationServiceActor `json:"serviceActor,omitempty"`
}

type APIDelegation struct {
	DelegationInput
	ID             string      `json:"id"`
	OrganizationID string      `json:"organizationId"`
	ClientOwnerID  string      `json:"clientOwnerId"`
	ClientName     string      `json:"clientName"`
	Source         APIResource `json:"source"`
	Target         APIResource `json:"target"`
	ApprovedBy     []string    `json:"approvedBy"`
	Revision       int64       `json:"revision"`
	Active         bool        `json:"active"`
	Withdrawn      bool        `json:"withdrawn"`
	ActorSubjectID string      `json:"actorSubjectId,omitempty"`
	ActorKind      string      `json:"actorKind,omitempty"`
	ActorName      string      `json:"actorName,omitempty"`

	applicationPaused bool
	reviewed          string
	hash              string
}

type DelegationDecision struct {
	ExpectedRevision int64  `json:"expectedRevision"`
	Operation        string `json:"operation"`
}

func (d APIDelegation) parties() []string {
	return []string{d.OrganizationID, d.ClientOwnerID, d.Source.OwnerOrganizationID, d.Target.OwnerOrganizationID}
}

func (d APIDelegation) Authenticate(hash string) bool {
	return d.Active && d.hash != "" && subtle.ConstantTimeCompare([]byte(hash), []byte(d.hash)) == 1
}

func (d *APIDelegation) resolve(ctx context.Context, db queryer) error {
	return d.resolveForFormat(ctx, db, currentFormat)
}
func (d *APIDelegation) resolveForFormat(ctx context.Context, db queryer, format idFormat) error {
	// A service actor can also be the initiating client. Keep an existing
	// delegation visible to its administrators if either application pauses.
	p, err := readPolicyForFormat(ctx, db, d.OrganizationID, d.ClientID, d.SourceID, format, d.ID != "" && d.ServiceActor != nil)
	if err != nil {
		return err
	}
	source, err := p.approved()
	if err != nil {
		return err
	}
	d.applicationPaused = p.ApplicationPaused
	d.Source = source.Resource
	d.Source.setURIs()
	d.Source.Scopes = slices.DeleteFunc(d.Source.Scopes, func(s APIScope) bool { return s.Name != d.SourceScope })
	if len(d.Source.Scopes) != 1 {
		return ErrIneligible
	}
	var lifecycle, access int64
	d.Target.ID = d.TargetID
	target := parseResource[APIResource](d.TargetID, format)
	var sourceURIs, targetURIs []string
	aliases := "ARRAY[]::text[], ARRAY[]::text[]"
	args := []any{parseResource[OIDCApplication](d.ClientID, format), target}
	if format != source52 {
		aliases = `ARRAY(SELECT uri FROM oauth_api_domain_bindings WHERE resource_id=$3 AND uri<>$4 ORDER BY uri),
 ARRAY(SELECT uri FROM oauth_api_domain_bindings WHERE resource_id=r.id AND uri<>r.resource_uri ORDER BY uri)`
		args = append(args, parseResource[APIResource](d.SourceID, format), d.Source.ResourceURI)
	}
	err = db.QueryRow(ctx, `SELECT c.owner_organization_id,c.display_name,o.id,o.lifecycle_revision,
  r.resource_uri,r.display_name,r.scopes,r.revision,`+resourceAccessColumn(format)+`,r.enabled,`+aliases+`
  FROM oauth_api_resources r JOIN organizations o ON o.id=r.owner_organization_id JOIN oidc_clients c ON c.client_id=$1
  WHERE r.id=$2 AND o.status='enabled'`, args...).Scan(
		keyScanner[Organization]{dest: &d.ClientOwnerID, format: format}, &d.ClientName, keyScanner[Organization]{dest: &d.Target.OwnerOrganizationID, format: format}, &lifecycle, &d.Target.ResourceURI, &d.Target.DisplayName, &d.Target.Scopes, &d.Target.Revision, &access, &d.Target.Enabled, &sourceURIs, &targetURIs)
	if err != nil {
		return storageError(err)
	}
	d.Target.setURIs()
	if (!d.Source.Enabled || !d.Target.Enabled) && (format == source52 || d.ID == "") {
		return ErrIneligible
	}
	d.Source.CustomURIs = append(d.Source.CustomURIs, sourceURIs...)
	d.Target.CustomURIs = append(d.Target.CustomURIs, targetURIs...)
	d.Target.Scopes = slices.DeleteFunc(d.Target.Scopes, func(s APIScope) bool { return !s.AllowsMember() || !slices.Contains(d.TargetScopes, s.Name) })
	if len(d.Target.Scopes) != len(d.TargetScopes) {
		return ErrInvalid
	}
	// The consumer revision already pins the source, client, both owners
	// and enrollment. Target approval never creates direct client access.
	key := reviewKey("delegation", source.ConsumerRevision, target.canonicalUUID(), access, lifecycle)
	if d.ServiceActor != nil {
		actor, paused, err := readServiceSubject(ctx, db, d.ServiceActor.Path(d.OrganizationID))
		if err != nil {
			return err
		}
		if paused && d.ID == "" {
			return ErrIneligible
		}
		d.applicationPaused = d.applicationPaused || paused
		d.ActorKind, d.ActorSubjectID = actor.Kind, actor.ID
		if err := db.QueryRow(ctx, `SELECT display_name FROM service_accounts WHERE id=$1
 UNION ALL SELECT c.display_name FROM management_application_identities i JOIN oidc_clients c ON c.client_id=i.client_id WHERE i.id=$1`,
			ParseRuntimeUUID(actor.ID)).Scan(&d.ActorName); err != nil {
			return storageError(err)
		}
		key = reviewKey("delegated service", key, actor.Version)
	}
	if d.ID != "" && d.reviewed != key && (format != source52 || d.reviewed != reviewHash(source.ConsumerRevision, legacyReviewID(target), d.Target.Revision, lifecycle)) {
		return ErrIneligible
	}
	d.reviewed = key
	d.Active = d.available() && !d.Withdrawn && (d.hash != "" || d.ServiceActor != nil) && !slices.ContainsFunc(d.parties(), func(id string) bool { return !slices.Contains(d.ApprovedBy, id) })
	return nil
}

func (d APIDelegation) available() bool {
	return d.Source.Enabled && d.Target.Enabled && !d.applicationPaused
}

func readDelegation(ctx context.Context, db queryer, id string) (APIDelegation, error) {
	return readDelegationForFormat(ctx, db, id, currentFormat)
}
func readDelegationForFormat(ctx context.Context, db queryer, id string, format idFormat) (APIDelegation, error) {
	var d APIDelegation
	key := parseResource[APIDelegation](id, format)
	if !key.Valid() {
		return d, ErrNotFound
	}
	var approved []pgtype.UUID
	var sourceID string
	var targetIDs []string
	err := db.QueryRow(ctx, `SELECT id::text,organization_id,client_id,source_id,source_scope,
  target_id,target_scopes,reviewed,revision,withdrawn,coalesce(secret_sha256,''),
  approved_by,to_jsonb(d)->'service_actor',coalesce(to_jsonb(d)->>'source_scope_id',''),to_jsonb(d)->'target_scope_ids'
  FROM oauth_api_delegations d WHERE id=$1`, key).Scan(&d.ID, keyScanner[Organization]{dest: &d.OrganizationID, format: format}, keyScanner[OIDCApplication]{dest: &d.ClientID, format: format}, keyScanner[APIResource]{dest: &d.SourceID, format: format}, &d.SourceScope,
		keyScanner[APIResource]{dest: &d.TargetID, format: format}, &d.TargetScopes, &d.reviewed, &d.Revision, &d.Withdrawn, &d.hash, &approved, &d.ServiceActor, &sourceID, &targetIDs)
	if err != nil {
		return APIDelegation{}, storageError(err)
	}
	for _, raw := range approved {
		var org OrganizationID
		if err := org.scan(raw, format); err != nil {
			return d, err
		}
		d.ApprovedBy = append(d.ApprovedBy, org.format(format))
	}
	if err = d.resolveForFormat(ctx, db, format); err != nil {
		return APIDelegation{}, err
	}
	if !d.Withdrawn && (d.Source.Scopes[0].ID != sourceID || slices.ContainsFunc(d.Target.Scopes, func(s APIScope) bool {
		return s.ID != "" && !slices.Contains(targetIDs, s.ID)
	})) {
		return APIDelegation{}, ErrIneligible
	}
	return d, nil
}

func ActiveDelegation(ctx context.Context, db queryer, id string) (APIDelegation, error) {
	d, err := readDelegation(ctx, db, id)
	if err != nil {
		return APIDelegation{}, err
	}
	if !d.Active {
		return APIDelegation{}, ErrIneligible
	}
	return d, nil
}

func (service *ManagementService) APIDelegation(ctx context.Context, p Principal, org, id string) (APIDelegation, error) {
	if p.kind != memberPrincipal {
		return APIDelegation{}, ErrForbidden
	}
	if err := service.store.authorizeManagementRead(ctx, p, apiDelegations.require(actionGet, org)); err != nil {
		return APIDelegation{}, err
	}
	d, err := readDelegation(ctx, service.store.pool, id)
	if err != nil || !slices.Contains(d.parties(), org) {
		return APIDelegation{}, ErrNotFound
	}
	return d, nil
}

func (service *ManagementService) ProposeDelegation(ctx context.Context, p Principal, org string, input DelegationInput) (APIDelegation, error) {
	if p.kind != memberPrincipal {
		return APIDelegation{}, ErrForbidden
	}
	if !ValidID(input.ClientID, ApplicationKind) || !ValidID(input.SourceID, APIResourceKind) || !ValidID(input.TargetID, APIResourceKind) ||
		input.SourceID == input.TargetID || len(input.TargetScopes) < 1 || len(input.TargetScopes) > 64 {
		return APIDelegation{}, ErrInvalid
	}
	d := APIDelegation{OrganizationID: org, DelegationInput: input, Revision: 1, ApprovedBy: []string{}}
	err := pgx.BeginFunc(ctx, service.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, p, apiDelegations.require(actionCreate, org)); err != nil {
			return err
		}
		if err := d.resolve(ctx, tx); err != nil {
			return ErrNotFound
		}
		id, err := newResourceKey[APIDelegation]()
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO oauth_api_delegations(id,organization_id,client_id,source_id,source_scope,target_id,target_scopes,reviewed)
   VALUES($8,$1,$2,$3,$4,$5,$6,$7)`, keyOf[Organization](org), keyOf[OIDCApplication](input.ClientID),
			keyOf[APIResource](input.SourceID), input.SourceScope, keyOf[APIResource](input.TargetID), input.TargetScopes, d.reviewed, id)
		if err != nil {
			return err
		}
		d.ID = id.String()
		if d.ServiceActor != nil {
			if _, err := tx.Exec(ctx, "UPDATE oauth_api_delegations SET service_actor=$2 WHERE id=$1", id, d.ServiceActor); err != nil {
				return err
			}
		}
		return d.record(ctx, tx, p, org, "propose")
	})
	if err != nil {
		return APIDelegation{}, err
	}
	return d, nil
}

func (service *ManagementService) DecideDelegation(ctx context.Context, p Principal, org, id string, in DelegationDecision, hash string) (APIDelegation, error) {
	if p.kind != memberPrincipal {
		return APIDelegation{}, ErrForbidden
	}
	if in.ExpectedRevision < 1 || in.Operation != "approve" && in.Operation != "withdraw" {
		return APIDelegation{}, ErrInvalid
	}
	var out APIDelegation
	err := pgx.BeginFunc(ctx, service.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, p, apiDelegations.require(actionUpdate, org)); err != nil {
			return err
		}
		d, err := readDelegation(ctx, tx, id)
		if err != nil || !slices.Contains(d.parties(), org) {
			return ErrNotFound
		}
		if d.Withdrawn || d.Revision != in.ExpectedRevision {
			return ErrConflict
		}
		if _, err = tx.Exec(ctx, "SELECT client_id FROM oidc_clients WHERE client_id=$1 FOR UPDATE", keyOf[OIDCApplication](d.ClientID)); err != nil {
			return err
		}
		if in.Operation == "approve" {
			if !d.available() {
				return ErrConflict
			}
			if slices.Contains(d.ApprovedBy, org) {
				return ErrConflict
			}
			if d.ServiceActor != nil && p.clientID.String() == d.ServiceActor.ClientID {
				return ErrForbidden
			}
			if org == d.Source.OwnerOrganizationID && d.ServiceActor == nil {
				if !validOIDCSecretHash(hash) {
					return ErrInvalid
				}
				d.hash = hash
			}
			d.ApprovedBy = append(d.ApprovedBy, org)
		} else {
			d.Withdrawn, d.hash = true, ""
			if _, err = tx.Exec(ctx, `UPDATE oidc_grants SET revoked_at=now() WHERE client_id=$1 AND revoked_at IS NULL AND delegation_id=$2`,
				keyOf[OIDCApplication](d.ClientID), keyOf[APIDelegation](id)); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `UPDATE oauth_api_delegations SET revision=revision+1,withdrawn=$2,secret_sha256=NULLIF($3,''),
   approved_by=$4 WHERE id=$1`, ParseKey[APIDelegation](id), d.Withdrawn, d.hash, ParseKeys[Organization](d.ApprovedBy))
		if err != nil {
			return err
		}
		out, err = readDelegation(ctx, tx, id)
		if err != nil {
			return err
		}
		return out.record(ctx, tx, p, org, in.Operation)
	})
	if err != nil {
		return APIDelegation{}, err
	}
	return out, nil
}

func (d APIDelegation) record(ctx context.Context, tx pgx.Tx, p Principal, org, operation string) error {
	event := map[string]any{
		"displayName": d.Source.DisplayName, "delegationId": d.ID, "consumerId": d.OrganizationID, "revision": d.Revision, "mapping": d.DelegationInput,
	}
	if d.ServiceActor != nil {
		event["actorSubjectId"] = d.ActorSubjectID
		event["actorKind"] = d.ActorKind
		event["actorName"] = d.ActorName
	}
	return managementEvent(ctx, tx, p, org, "", "oauth.access.delegation."+operation, event, nil)
}
