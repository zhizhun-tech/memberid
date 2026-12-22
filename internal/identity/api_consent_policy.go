package identity

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"
)

type APIConsentPolicy struct {
	Policy   string `json:"policy"`
	Revision int64  `json:"revision"`
}

type APIConsentPolicyChange struct {
	Policy           string `json:"policy"`
	ExpectedRevision int64  `json:"expectedRevision"`
}

func (service *ManagementService) APIConsentPolicy(ctx context.Context, principal Principal, org string, change *APIConsentPolicyChange) (APIConsentPolicy, error) {
	var policy APIConsentPolicy
	if principal.kind != memberPrincipal {
		return policy, ErrForbidden
	}
	if !ValidID(org, OrganizationKind) || change != nil && (change.ExpectedRevision <= 0 || change.Policy != "administrators" && change.Policy != "members") {
		return policy, ErrInvalid
	}
	err := pgx.BeginFunc(ctx, service.store.pool, func(tx pgx.Tx) error {
		action := actionGet
		if change != nil {
			if err := managementLock(ctx, tx); err != nil {
				return err
			}
			action = actionUpdate
		}
		if err := authorizeAll(ctx, tx, principal, organizationResource.require(action, org)); err != nil {
			return err
		}
		id := ParseKey[Organization](org)
		if err := tx.QueryRow(ctx, "SELECT api_consent_policy,api_consent_revision FROM organizations WHERE id=$1", id).Scan(&policy.Policy, &policy.Revision); err != nil {
			return storageError(err)
		}
		if change == nil {
			return nil
		}
		if policy.Revision != change.ExpectedRevision {
			return ErrConflict
		}
		if policy.Policy == change.Policy {
			return nil
		}
		before := policy
		// Code issuance takes a shared organization lock before rechecking consent.
		// Leave credentials and previous consent intervals untouched.
		if err := tx.QueryRow(ctx, `UPDATE organizations SET api_consent_policy=$2,api_consent_revision=api_consent_revision+1
   WHERE id=$1 RETURNING api_consent_policy,api_consent_revision`, id, change.Policy).Scan(&policy.Policy, &policy.Revision); err != nil {
			return err
		}
		return managementEvent(ctx, tx, principal, org, "", "oauth.consent.policy.update", policy, map[string]any{"policy": before.Policy, "revision": before.Revision})
	})
	return policy, err
}

// ReadDelegatedRequest determines which permissions can reach the consent
// step. A positive result is never itself proof of consent. Management and
// delegation checks that require an administrator selection use ReadApprovedAPI.
func ReadDelegatedRequest(ctx context.Context, db queryer, org, client, resource string) (ApprovedAPI, error) {
	p, err := readAPIPolicy(ctx, db, org, client, resource)
	if err != nil {
		return ApprovedAPI{}, err
	}
	if org != "" && !p.enrolled {
		return ApprovedAPI{}, ErrIneligible
	}
	if org != "" && p.consumer.Revision != "" && p.consumer.Reviewed != p.consumerKey() {
		return ApprovedAPI{}, ErrIneligible
	}
	offered := p.offered()
	// A runtime request supplies the scope list. Bind the registration and
	// API lifecycles even when neither party wrote an optional decision.
	out := ApprovedAPI{ClientRevision: p.clientKey(), ClientVersion: p.client.Version, ClientScopes: p.client.ScopeVersions,
		ConsumerVersion: p.consumer.Version, Policy: p.policy,
		Resource: APIResource{ID: p.ResourceID, DisplayName: p.DisplayName, OwnerOrganizationID: p.ResourceOwnerID, ResourceURI: p.ResourceURI, Revision: p.resourceEdit, Enabled: p.resourceEnabled}}
	if org != "" {
		out.ConsumerRevision = reviewKey("enrollment", p.resourceKey(), org, p.consumerLifecycle, p.activation)
	}
	for _, s := range p.Available {
		if !slices.Contains(offered, s.Name) || slices.Contains(p.consumer.WithdrawnIDs, s.ID) {
			continue
		}
		out.Resource.Scopes = append(out.Resource.Scopes, s)
	}
	if len(out.Resource.Scopes) == 0 {
		return ApprovedAPI{}, ErrIneligible
	}
	return out, nil
}
