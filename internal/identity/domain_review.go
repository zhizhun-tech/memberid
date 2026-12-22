package identity

import (
	"context"
	"crypto/rand"
	"strings"

	"github.com/jackc/pgx/v5"
)

type DomainReview struct {
	Name       string   `json:"name"`
	Review     string   `json:"review"`
	Suspended  bool     `json:"suspended"`
	Evidence   string   `json:"evidence"`
	References []string `json:"references"`
	Released   bool     `json:"released"`
}

type DomainDecision struct {
	Operation string `json:"operation"`
	Review    string `json:"review"`
	Reason    string `json:"reason"`
}

// Read bindings and the review generation in one snapshot. Include API
// revisions so the operator sees changes to a registration before release.
func readDomainReview(ctx context.Context, db queryer, org OrganizationID, key resourceKey[OrganizationDomain]) (DomainReview, error) {
	var r DomainReview
	var revision int64
	err := db.QueryRow(ctx, `SELECT name, suspended, review_revision, coalesce(review_outcome,''),
 ARRAY(SELECT 'API '||b.resource_id::text||' ('||r.revision::text||') '||b.uri
 FROM oauth_api_domain_bindings b JOIN oauth_api_resources r ON r.id=b.resource_id WHERE b.domain_id=d.id
 UNION ALL SELECT protocol||' '||application_id::text FROM application_publishers WHERE domain_id=d.id ORDER BY 1)
 FROM organization_domains d WHERE organization_id=$1 AND id=$2 AND verified_at IS NOT NULL AND retired_at IS NULL`, org, key).Scan(
		&r.Name, &r.Suspended, &revision, &r.Evidence, &r.References)
	if err != nil {
		return DomainReview{}, storageError(err)
	}
	r.Review = reviewKey("domain", org.String(), key.String(), revision, r.References)
	return r, nil
}

// ReviewDomain is reserved to the platform. Neither a DNS result nor a
// competing organization's ordinary claim changes an established binding.
func (s *ManagementService) ReviewDomain(ctx context.Context, p Principal, org, id string, in *DomainDecision) (DomainReview, error) {
	var result DomainReview
	req := organizationDomain.require("review", org, id)
	owner, key := ParseKey[Organization](org), ParseKey[OrganizationDomain](id)
	if err := s.store.authorizeManagementRead(ctx, p, req); err != nil {
		return result, err
	}
	if in == nil {
		return readDomainReview(ctx, s.store.pool, owner, key)
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" || len([]rune(reason)) > 512 || strings.Contains(reason, "memberid-verification=") || in.Review == "" {
		return result, ErrInvalid
	}
	const read = "SELECT " + domainColumns + " FROM organization_domains WHERE organization_id=$1 AND id=$2 AND retired_at IS NULL AND verified_at IS NOT NULL"
	var observed OrganizationDomain
	var evidence string
	if in.Operation == "check" {
		var err error
		observed, err = scanDomain(s.store.pool.QueryRow(ctx, read, owner, key))
		if err != nil {
			return result, err
		}
		if observed.ExpiresAt == nil {
			return result, ErrConflict
		}
		observed.Verified = false // Look up this fresh challenge outside the write lock.
		evidence = s.checkTXT(ctx, observed)
	}
	err := pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, p, req); err != nil {
			return err
		}
		d, err := scanDomain(tx.QueryRow(ctx, read+" FOR UPDATE", owner, key))
		if err != nil {
			return err
		}
		before, err := readDomainReview(ctx, tx, owner, key)
		if err != nil {
			return err
		}
		if before.Review != in.Review {
			return ErrConflict
		}
		switch in.Operation {
		case "challenge":
			_, err = tx.Exec(ctx, `UPDATE organization_domains SET review_challenge=$2,expires_at=clock_timestamp()+interval '24 hours',
    review_outcome='pending',review_revision=review_revision+1 WHERE id=$1`, key, "memberid-verification="+rand.Text())
		case "check":
			if d.TXTValue == "" || d.TXTValue != observed.TXTValue {
				return ErrConflict
			}
			_, err = tx.Exec(ctx, `UPDATE organization_domains SET review_outcome=CASE WHEN expires_at<=clock_timestamp() THEN 'expired' ELSE $2 END,
    review_revision=review_revision+1 WHERE id=$1`, key, evidence)
		case "suspend":
			if d.Suspended {
				return ErrConflict
			}
			_, err = tx.Exec(ctx, "UPDATE organization_domains SET suspended=true,review_revision=review_revision+1 WHERE id=$1", key)
		case "dismiss":
			_, err = tx.Exec(ctx, `UPDATE organization_domains SET suspended=false,review_challenge=NULL,review_outcome=NULL,
    review_revision=review_revision+1 WHERE id=$1`, key)
		case "release":
			if err = detachDomain(ctx, tx, key); err == nil {
				err = retireDomain(ctx, tx, d)
			}
		default:
			return ErrInvalid
		}
		if err != nil {
			return err
		}
		result = before
		if in.Operation == "release" {
			result.Released = true
			result.Suspended = false
			result.Review = ""
		} else {
			result, err = readDomainReview(ctx, tx, owner, key)
			if err != nil {
				return err
			}
		}
		return managementEvent(ctx, tx, p, org, "", "domain.review."+in.Operation, map[string]any{
			"id": id, "name": d.Name, "reason": reason, "outcome": "completed", "references": before.References,
			"evidence": result.Evidence, "suspended": result.Suspended, "released": result.Released,
		}, map[string]any{"suspended": before.Suspended, "evidence": before.Evidence})
	})
	if err != nil {
		return DomainReview{}, err
	}
	return result, nil
}

// A suspended or deleted API cannot be edited normally. Remove just the
// reviewed bindings and advance its edit revision without changing access.
func detachDomain(ctx context.Context, tx pgx.Tx, key resourceKey[OrganizationDomain]) error {
	for _, statement := range []string{
		`UPDATE oauth_api_resources r SET revision=revision+1,
 resource_uri=CASE WHEN resource_uri IN (SELECT uri FROM oauth_api_domain_bindings WHERE domain_id=$1)
 THEN 'api://'||r.id::text ELSE resource_uri END
 WHERE r.id IN (SELECT resource_id FROM oauth_api_domain_bindings WHERE domain_id=$1)`,
		"DELETE FROM oauth_api_domain_bindings WHERE domain_id=$1",
		"UPDATE oidc_clients SET publisher_domain_id=NULL WHERE publisher_domain_id=$1",
		"UPDATE saml_service_providers SET publisher_domain_id=NULL WHERE publisher_domain_id=$1",
	} {
		if _, err := tx.Exec(ctx, statement, key); err != nil {
			return err
		}
	}
	return nil
}
