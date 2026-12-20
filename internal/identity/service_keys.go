package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type ServiceKey struct {
	ID          string     `json:"id"`
	Fingerprint string     `json:"fingerprint"`
	CreatedAt   time.Time  `json:"createdAt"`
	RetireAt    *time.Time `json:"retireAt,omitempty"`
	Status      string     `json:"status"`
}

type ServiceKeyReview struct {
	Permissions           []ServicePermission `json:"permissions,omitempty"`
	AffectedOrganizations int                 `json:"affectedOrganizations"`
	OrganizationID        string              `json:"organizationId"`
	ClientID              string              `json:"clientId"`
	ServiceAccountID      string              `json:"serviceAccountId,omitempty"`
	DisplayName           string              `json:"displayName"`
	Available             bool                `json:"available"`
	Method                string              `json:"method"`
	DirectIdentities      int                 `json:"directIdentities"`
	TrustedAccounts       int                 `json:"trustedAccounts"`
	ManagementIdentities  int                 `json:"managementIdentities"`
	Keys                  []ServiceKey        `json:"keys"`
	Review                string              `json:"review"`
}

type ServiceKeyChange struct {
	Operation      string `json:"operation"`
	ExpectedReview string `json:"expectedReview"`
	PublicKey      string `json:"publicKey"`
	KeyID          string `json:"keyId"`
	OverlapMinutes int    `json:"overlapMinutes"`
}

// Only accept one public SubjectPublicKeyInfo. Re-encode the parsed point
// before computing the fingerprint and enforcing registration uniqueness.
func ServicePublicKey(input string) ([]byte, string, error) {
	input = strings.TrimSpace(input)
	block, rest := pem.Decode([]byte(input))
	if !strings.HasPrefix(input, "-----BEGIN PUBLIC KEY-----") || strings.Count(input, "-----BEGIN ") != 1 || block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(rest) != 0 {
		return nil, "", ErrInvalid
	}
	public, err := x509.ParsePKIXPublicKey(block.Bytes)
	key, ok := public.(*ecdsa.PublicKey)
	if err != nil || !ok || key.Curve != elliptic.P256() {
		return nil, "", ErrInvalid
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, "", ErrInvalid
	}
	digest := sha256.Sum256(der)
	return der, base64.RawURLEncoding.EncodeToString(digest[:]), nil
}

func readServiceKeys(ctx context.Context, tx pgx.Tx, org, client, account string) (ServiceKeyReview, error) {
	r := ServiceKeyReview{OrganizationID: org, ClientID: client, ServiceAccountID: account, Keys: []ServiceKey{}, Method: "private_key_jwt"}
	var revision int64
	var impact string
	var err error
	if account != "" {
		err = tx.QueryRow(ctx, `SELECT a.client_id,a.display_name,a.revision,a.status='active' AND a.client_status='active' AND o.status='enabled'
 FROM service_accounts a JOIN organizations o ON o.id=a.organization_id WHERE a.organization_id=$1 AND a.id=$2 AND a.client_id IS NOT NULL`,
			ParseKey[Organization](org), ParseKey[ServiceAccount](account)).Scan(ScanKey[ServiceClient](&r.ClientID), &r.DisplayName, &revision, &r.Available)
		if err == nil {
			r.AffectedOrganizations = 1
			r.Permissions, impact, err = serviceAccessImpact(ctx, tx, org, r.ClientID, account)
		}
	} else {
		err = tx.QueryRow(ctx, `SELECT c.display_name,c.revision,coalesce(`+availableApplication+`,false)
 FROM oidc_clients c JOIN organizations o ON o.id=c.owner_organization_id WHERE o.id=$1 AND c.client_id=$2 AND NOT c.system`,
			ParseKey[Organization](org), ParseKey[OIDCApplication](client)).Scan(&r.DisplayName, &revision, &r.Available)
		if err == nil {
			// A controller sees impact counts, never foreign account names or IDs.
			err = tx.QueryRow(ctx, `SELECT count(DISTINCT i.organization_id) FILTER(WHERE i.service_enabled OR b.trusted OR (`+applicationIdentityHasGrant+`)),
 count(DISTINCT i.id) FILTER(WHERE i.service_enabled),count(b.id) FILTER(WHERE b.trusted),
 count(DISTINCT i.id) FILTER(WHERE `+applicationIdentityHasGrant+`),
 coalesce(jsonb_agg(jsonb_build_array(i.id,i.revision,i.service_revision,i.directory_revision,b.id,b.revision) ORDER BY i.id,b.id)::text,'')
 FROM management_application_identities i LEFT JOIN service_trust_bindings b ON b.identity_id=i.id WHERE i.client_id=$1`,
				ParseKey[OIDCApplication](client)).Scan(&r.AffectedOrganizations, &r.DirectIdentities, &r.TrustedAccounts, &r.ManagementIdentities, &impact)
		}
	}
	if err != nil {
		return r, storageError(err)
	}
	rows, err := tx.Query(ctx, `SELECT id,fingerprint,created_at,retire_at,CASE WHEN compromised THEN 'compromised'
 WHEN retire_at IS NULL THEN 'active' WHEN retire_at>clock_timestamp() THEN 'overlap' ELSE 'retired' END
 FROM service_keys WHERE client_id=$1 ORDER BY created_at,id`, ParseRuntimeUUID(r.ClientID))
	if err != nil {
		return r, err
	}
	defer rows.Close()
	for rows.Next() {
		var k ServiceKey
		if err := rows.Scan(ScanKey[ServiceKey](&k.ID), &k.Fingerprint, &k.CreatedAt, &k.RetireAt, &k.Status); err != nil {
			return r, err
		}
		r.Keys = append(r.Keys, k)
	}
	if err := rows.Err(); err != nil {
		return r, err
	}
	if len(r.Keys) == 0 && account == "" {
		r.Method = "client_secret_basic"
	}
	r.Review = reviewKey("service keys", r, revision, impact)
	return r, nil
}

// Use exactly one owner route. A self-authenticated workload never edits a key.
func (s *ManagementService) ServiceKeys(ctx context.Context, p Principal, org, client, account string, in *ServiceKeyChange) (ServiceKeyReview, error) {
	var result ServiceKeyReview
	if p.kind != memberPrincipal || client != "" && p.clientID.String() == client {
		return result, ErrForbidden
	}
	if (client == "") == (account == "") {
		return result, ErrInvalid
	}
	requirement := organizationOIDCClientsResource.require(actionList, org)
	if account != "" {
		requirement = serviceAccountResource.require(actionGet, org, account)
	}
	opts := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	if in != nil {
		opts = pgx.TxOptions{}
		if account != "" {
			requirement = serviceAccountResource.require("credential.rotate", org, account)
		} else {
			requirement = organizationOIDCClientResource.require("credential.rotate", org, client)
		}
	}
	err := pgx.BeginTxFunc(ctx, s.store.pool, opts, func(tx pgx.Tx) error {
		if in != nil {
			if err := managementLock(ctx, tx); err != nil {
				return err
			}
		}
		if err := authorizeAll(ctx, tx, p, requirement); err != nil {
			return err
		}
		if in != nil && client != "" {
			if _, err := tx.Exec(ctx, "SELECT client_id FROM oidc_clients WHERE client_id=$1 FOR UPDATE", ParseKey[OIDCApplication](client)); err != nil {
				return err
			}
		}
		before, err := readServiceKeys(ctx, tx, org, client, account)
		if err != nil {
			return err
		}
		if in == nil {
			result = before
			return nil
		}
		if in.ExpectedReview == "" {
			return ErrInvalid
		}
		if in.ExpectedReview != before.Review {
			return ErrConflict
		}
		if err := changeServiceKey(ctx, tx, before, *in); err != nil {
			return err
		}
		result, err = readServiceKeys(ctx, tx, org, client, account)
		if err != nil {
			return err
		}
		return managementEvent(ctx, tx, p, org, "", "serviceKey."+in.Operation, result, map[string]any{"method": before.Method, "keys": before.Keys})
	})
	return result, err
}

func insertServiceKey(ctx context.Context, tx pgx.Tx, client, kind string, der []byte, fingerprint string) (string, error) {
	id, err := newResourceKey[ServiceKey]()
	if err != nil {
		return "", err
	}
	_, err = tx.Exec(ctx, `INSERT INTO service_keys(id,client_id,client_kind,public_key,fingerprint) VALUES($1,$2,$3,$4,$5)`, id, ParseRuntimeUUID(client), kind, der, fingerprint)
	return id.String(), storageError(err)
}

func changeServiceKey(ctx context.Context, tx pgx.Tx, before ServiceKeyReview, in ServiceKeyChange) error {
	primary, overlap := "", ""
	for _, key := range before.Keys {
		switch key.Status {
		case "active":
			primary = key.ID
		case "overlap":
			overlap = key.ID
		}
	}
	if in.Operation != "stage" && in.OverlapMinutes != 0 {
		return ErrInvalid
	}
	switch in.Operation {
	case "register", "stage":
		if in.KeyID != "" {
			return ErrInvalid
		}
		der, fingerprint, err := ServicePublicKey(in.PublicKey)
		if err != nil {
			return err
		}
		if !before.Available || overlap != "" || (primary == "") != (in.Operation == "register") {
			return ErrConflict
		}
		if in.Operation == "stage" {
			if in.OverlapMinutes < 1 || in.OverlapMinutes > 60 {
				return ErrInvalid
			}
			if _, err := tx.Exec(ctx, "UPDATE service_keys SET retire_at=clock_timestamp()+make_interval(mins=>$2) WHERE id=$1", ParseKey[ServiceKey](primary), in.OverlapMinutes); err != nil {
				return err
			}
		}
		kind := "oidcApplication"
		if before.ServiceAccountID != "" {
			kind = "serviceClient"
		}
		_, err = insertServiceKey(ctx, tx, before.ClientID, kind, der, fingerprint)
		return err
	case "retire", "cancel", "compromise":
		key := ParseKey[ServiceKey](in.KeyID)
		if !key.Valid() || in.PublicKey != "" {
			return ErrInvalid
		}
		if !slices.ContainsFunc(before.Keys, func(k ServiceKey) bool { return k.ID == in.KeyID && k.Status != "compromised" }) {
			return ErrConflict
		}
		if in.Operation == "cancel" && (primary != in.KeyID || overlap == "" || !before.Available) {
			return ErrConflict
		}
		compromised := in.Operation == "compromise"
		if !compromised && in.KeyID != primary && in.KeyID != overlap {
			return ErrConflict
		}
		if _, err := tx.Exec(ctx, "UPDATE service_keys SET retire_at=least(retire_at,clock_timestamp()),compromised=$2 WHERE id=$1", key, compromised); err != nil {
			return err
		}
		if in.Operation == "cancel" {
			tag, err := tx.Exec(ctx, "UPDATE service_keys SET retire_at=NULL WHERE id=$1 AND retire_at>clock_timestamp() AND NOT compromised", ParseKey[ServiceKey](overlap))
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return ErrConflict
			}
		}
		if compromised {
			_, err := tx.Exec(ctx, "DELETE FROM management_application_tokens WHERE service_key_id=$1", key)
			return err
		}
		return nil
	default:
		return ErrInvalid
	}
}
