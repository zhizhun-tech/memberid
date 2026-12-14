package identity

import (
	"context"
	"crypto/subtle"
	"slices"

	"github.com/jackc/pgx/v5"
)

// A delegation is immutable. Changing any participant or permission needs
// a new proposal and a new authorization from the Member.
type DelegationInput struct {
	ClientID     string   `json:"clientId"`
	SourceID     string   `json:"sourceId"`
	SourceScope  string   `json:"sourceScope"`
	TargetID     string   `json:"targetId"`
	TargetScopes []string `json:"targetScopes"`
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
	reviewed       string
	hash           string
}

type DelegationDecision struct {
	ExpectedRevision int64  `json:"expectedRevision"`
	Operation        string `json:"operation"`
}

const DelegationClientPrefix = "_delegate."

func (d APIDelegation) parties() []string {
	return []string{d.OrganizationID, d.ClientOwnerID, d.Source.OwnerOrganizationID, d.Target.OwnerOrganizationID}
}

func (d APIDelegation) ActorClientID() string { return DelegationClientPrefix + d.ID }

func (d APIDelegation) Authenticate(hash string) bool {
	return d.Active && d.hash != "" && subtle.ConstantTimeCompare([]byte(hash), []byte(d.hash)) == 1
}

func (d *APIDelegation) resolve(ctx context.Context, db queryer) error {
	source, err := ReadApprovedAPI(ctx, db, d.OrganizationID, d.ClientID, d.SourceID)
	if err != nil {
		return err
	}
	d.Source = source.Resource
	d.Source.Scopes = slices.DeleteFunc(d.Source.Scopes, func(s APIScope) bool { return s.Name != d.SourceScope })
	if len(d.Source.Scopes) != 1 {
		return ErrIneligible
	}
	var lifecycle int64
	d.Target.ID = d.TargetID
	target := keyOf[APIResource](d.TargetID)
	err = db.QueryRow(ctx, `SELECT c.owner_organization_id,c.display_name,o.id,o.lifecycle_revision,
  r.resource_uri,r.display_name,r.scopes,r.revision,r.enabled
  FROM oauth_api_resources r JOIN organizations o ON o.id=r.owner_organization_id JOIN oidc_clients c ON c.client_id=$1
  WHERE r.id=$2 AND r.enabled AND o.status='enabled'`, keyOf[OIDCApplication](d.ClientID), target).Scan(
		ScanKey[Organization](&d.ClientOwnerID), &d.ClientName, ScanKey[Organization](&d.Target.OwnerOrganizationID), &lifecycle, &d.Target.ResourceURI, &d.Target.DisplayName, &d.Target.Scopes, &d.Target.Revision, &d.Target.Enabled)
	if err != nil {
		return storageError(err)
	}
	d.Target.Scopes = slices.DeleteFunc(d.Target.Scopes, func(s APIScope) bool { return !slices.Contains(d.TargetScopes, s.Name) })
	if len(d.Target.Scopes) != len(d.TargetScopes) {
		return ErrInvalid
	}
	// The consumer revision already pins the source, client, both owners
	// and enrollment. Target approval never creates direct client access.
	key := reviewKey("delegation", source.ConsumerRevision, target.canonicalUUID(), d.Target.Revision, lifecycle)
	if d.ID != "" && d.reviewed != key && d.reviewed != reviewHash(source.ConsumerRevision, legacyReviewID(target), d.Target.Revision, lifecycle) {
		return ErrIneligible
	}
	d.reviewed = key
	d.Active = !d.Withdrawn && d.hash != "" && !slices.ContainsFunc(d.parties(), func(id string) bool { return !slices.Contains(d.ApprovedBy, id) })
	return nil
}

func readDelegation(ctx context.Context, db queryer, id string) (APIDelegation, error) {
	var d APIDelegation
	key := ParseKey[APIDelegation](id)
	if !key.Valid() {
		return d, ErrNotFound
	}
	var approved []OrganizationID
	err := db.QueryRow(ctx, `SELECT id::text,organization_id,client_id,source_id,source_scope,
  target_id,target_scopes,reviewed,revision,withdrawn,coalesce(secret_sha256,''),
  approved_by
  FROM oauth_api_delegations WHERE id=$1`, key).Scan(&d.ID, ScanKey[Organization](&d.OrganizationID), ScanKey[OIDCApplication](&d.ClientID), ScanKey[APIResource](&d.SourceID), &d.SourceScope,
		ScanKey[APIResource](&d.TargetID), &d.TargetScopes, &d.reviewed, &d.Revision, &d.Withdrawn, &d.hash, &approved)
	if err != nil {
		return APIDelegation{}, storageError(err)
	}
	d.ApprovedBy = publicKeys(approved)
	if err = d.resolve(ctx, db); err != nil {
		return APIDelegation{}, err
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
			if slices.Contains(d.ApprovedBy, org) {
				return ErrConflict
			}
			if org == d.Source.OwnerOrganizationID {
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
	return managementEvent(ctx, tx, p, org, "", "oauth.access.delegation."+operation, map[string]any{
		"displayName": d.Source.DisplayName, "delegationId": d.ID, "consumerId": d.OrganizationID, "revision": d.Revision, "mapping": d.DelegationInput,
	}, nil)
}
