package identity

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type OrganizationDomain struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Verified  bool       `json:"verified"`
	Suspended bool       `json:"suspended"`
	TXTName   string     `json:"txtName,omitempty"`
	TXTValue  string     `json:"txtValue,omitempty"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
}

type DomainResult struct {
	Outcome    string   `json:"outcome"`
	References []string `json:"references,omitempty"`
}

const txtLabel = "_memberid."

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

var ErrVerifiedDomainRequired = errors.New("the owner needs a verified domain covering this host")

func domainName(raw string) (string, error) {
	name, err := dnsHost(raw)
	if err != nil || len(name)+len(txtLabel) > 253 {
		return "", ErrInvalid
	}
	return name, nil
}

func dnsHost(raw string) (string, error) {
	name := strings.TrimSuffix(raw, ".")
	if len(name) > 253 || !strings.Contains(name, ".") || strings.ContainsFunc(name, func(r rune) bool { return r > 127 }) {
		return "", ErrInvalid
	}
	name = strings.ToLower(name)
	if _, err := netip.ParseAddr(name); err == nil {
		return "", ErrInvalid
	}
	for label := range strings.SplitSeq(name, ".") {
		if !dnsLabel.MatchString(label) {
			return "", ErrInvalid
		}
	}
	return name, nil
}

const domainColumns = `id,name,verified_at IS NOT NULL,suspended,coalesce(challenge,review_challenge,''),
 CASE WHEN verified_at IS NULL OR review_challenge IS NOT NULL THEN expires_at END`

func scanDomain(row pgx.Row) (OrganizationDomain, error) {
	var d OrganizationDomain
	err := row.Scan(ScanKey[OrganizationDomain](&d.ID), &d.Name, &d.Verified, &d.Suspended, &d.TXTValue, &d.ExpiresAt)
	if d.TXTValue != "" {
		d.TXTName = txtLabel + d.Name
	}
	return d, storageError(err)
}

func (s *ManagementService) Domains(ctx context.Context, p Principal, org string) ([]OrganizationDomain, error) {
	if err := s.store.authorizeManagementRead(ctx, p, organizationDomains.require(actionList, org)); err != nil {
		return nil, err
	}
	rows, err := s.store.pool.Query(ctx, "SELECT "+domainColumns+` FROM organization_domains
 WHERE organization_id=$1 AND retired_at IS NULL ORDER BY name`, ParseKey[Organization](org))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (OrganizationDomain, error) { return scanDomain(row) })
}

func (s *ManagementService) StartDomain(ctx context.Context, p Principal, org, raw string) (OrganizationDomain, error) {
	name, err := domainName(raw)
	if err != nil {
		return OrganizationDomain{}, err
	}
	var d OrganizationDomain
	err = pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if err := authorizeAll(ctx, tx, p, organizationDomains.require(actionCreate, org)); err != nil {
			return err
		}
		var err error
		d, err = scanDomain(tx.QueryRow(ctx, `INSERT INTO organization_domains(organization_id,name,challenge)
 SELECT id,$2,$3 FROM organizations WHERE id=$1 RETURNING `+domainColumns,
			ParseKey[Organization](org), name, "memberid-verification="+rand.Text()))
		if err != nil {
			return err
		}
		return managementEvent(ctx, tx, p, org, "", "domain.start", map[string]string{"id": d.ID, "name": d.Name}, nil)
	})
	if err != nil {
		return OrganizationDomain{}, err
	}
	return d, nil
}

// Query an absolute name outside the management lock. The transaction
// rechecks authority, generation and expiry after the network round trip.
func (s *ManagementService) checkTXT(ctx context.Context, d OrganizationDomain) string {
	if d.Verified {
		return "verified"
	}
	if !time.Now().Before(*d.ExpiresAt) {
		return "expired"
	}
	lookup := s.lookupTXT
	if lookup == nil {
		lookup = net.DefaultResolver.LookupTXT
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	values, err := lookup(ctx, d.TXTName+".")
	if err != nil {
		var dns *net.DNSError
		if errors.As(err, &dns) && dns.IsNotFound {
			return "missing"
		}
		return "unavailable"
	}
	if !slices.Contains(values, d.TXTValue) {
		return "missing"
	}
	return "verified"
}

func (s *ManagementService) ChangeDomain(ctx context.Context, p Principal, org, id, operation string) (DomainResult, error) {
	var result DomainResult
	action := actionDelete
	if operation == "verify" {
		action = actionUpdate
	} else if operation != "discard" && operation != "remove" {
		return result, ErrInvalid
	}
	req := organizationDomain.require(action, org, id)
	owner, key := ParseKey[Organization](org), ParseKey[OrganizationDomain](id)
	const read = "SELECT " + domainColumns + " FROM organization_domains WHERE organization_id=$1 AND id=$2 AND retired_at IS NULL"
	if operation == "verify" {
		if err := s.store.authorizeManagementRead(ctx, p, req); err != nil {
			return result, err
		}
		d, err := scanDomain(s.store.pool.QueryRow(ctx, read, owner, key))
		if err != nil {
			return result, err
		}
		result.Outcome = s.checkTXT(ctx, d)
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
		if operation == "verify" {
			if d.Verified {
				result.Outcome = "verified"
				return nil
			}
			if result.Outcome == "verified" {
				result.Outcome, err = verifyDomain(ctx, tx, owner, key, d.Name)
				if err != nil {
					return err
				}
			}
		} else {
			if d.Suspended || d.Verified != (operation == "remove") {
				return ErrConflict
			}
			if err := tx.QueryRow(ctx, `SELECT ARRAY(SELECT uri FROM oauth_api_domain_bindings
 WHERE domain_id=$1 UNION ALL SELECT protocol||' '||application_id::text FROM application_publishers
 WHERE domain_id=$1 ORDER BY 1)`, key).Scan(&result.References); err != nil {
				return err
			}
			if len(result.References) > 0 {
				result.Outcome = "inUse"
				return nil
			}
			if err := retireDomain(ctx, tx, d); err != nil {
				return err
			}
			result.Outcome = "removed"
		}
		return managementEvent(ctx, tx, p, org, "", "domain."+operation, map[string]string{
			"id": id, "name": d.Name, "outcome": result.Outcome,
		}, nil)
	})
	return result, storageError(err)
}

// A move requires fresh proof issued after release, including a reviewed loss.
func retireDomain(ctx context.Context, tx pgx.Tx, d OrganizationDomain) error {
	if d.Verified {
		if _, err := tx.Exec(ctx, `UPDATE organization_domains SET expires_at=clock_timestamp()
 WHERE name=$1 AND verified_at IS NULL AND retired_at IS NULL AND expires_at>clock_timestamp()`, d.Name); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, "UPDATE organization_domains SET retired_at=now(),challenge=NULL,review_challenge=NULL WHERE id=$1", ParseKey[OrganizationDomain](d.ID))
	return err
}

func verifyDomain(ctx context.Context, tx pgx.Tx, org OrganizationID, id resourceKey[OrganizationDomain], name string) (string, error) {
	var taken bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM organization_domains
 WHERE name=$1 AND verified_at IS NOT NULL AND retired_at IS NULL)`, name).Scan(&taken); err != nil {
		return "", err
	}
	if taken {
		return "conflict", nil
	}
	// A new child must never displace another owner's reserved host.
	rows, err := tx.Query(ctx, `SELECT b.uri FROM oauth_api_domain_bindings b
 JOIN organization_domains d ON d.id=b.domain_id
 WHERE d.organization_id<>$1 AND $2 LIKE '%.'||d.name`, org, name)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	for rows.Next() {
		var uri string
		if err := rows.Scan(&uri); err != nil {
			return "", err
		}
		u, err := ParseExactURL(uri, false)
		if err != nil {
			return "", err
		}
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if host == name || strings.HasSuffix(host, "."+name) {
			return "conflict", nil
		}
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	tag, err := tx.Exec(ctx, `UPDATE organization_domains SET verified_at=clock_timestamp(),challenge=NULL
 WHERE id=$1 AND expires_at>clock_timestamp()`, id)
	if err != nil {
		return "", err
	}
	if tag.RowsAffected() == 0 {
		return "expired", nil
	}
	return "verified", nil
}

// Choose the most specific verified suffix across all organizations
// before checking its owner. A parent cannot override a delegated child.
func verifiedDomainForHost(ctx context.Context, db queryer, org, host string) (*resourceKey[OrganizationDomain], error) {
	host, err := dnsHost(host)
	if err != nil {
		return nil, nil
	}
	var id resourceKey[OrganizationDomain]
	var owner OrganizationID
	var suspended bool
	err = db.QueryRow(ctx, `SELECT id,organization_id,suspended FROM organization_domains
 WHERE verified_at IS NOT NULL AND retired_at IS NULL AND (name=$1 OR $1 LIKE '%.'||name)
 ORDER BY length(name) DESC LIMIT 1`, host).Scan(&id, &owner, &suspended)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if suspended || owner.String() != org {
		return nil, nil
	}
	return &id, nil
}

func bindAPIDomain(ctx context.Context, tx pgx.Tx, org string, resource APIResourceID, uri string) error {
	u, err := ParseExactURL(uri, false)
	if err != nil {
		return ErrInvalid
	}
	domain, err := verifiedDomainForHost(ctx, tx, org, u.Hostname())
	if err != nil {
		return err
	}
	if domain == nil {
		return ErrVerifiedDomainRequired
	}
	_, err = tx.Exec(ctx, "INSERT INTO oauth_api_domain_bindings(uri,resource_id,domain_id) VALUES($1,$2,$3)", uri, resource, domain)
	return storageError(err)
}
