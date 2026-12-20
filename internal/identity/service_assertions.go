package identity

import (
	"context"
	"crypto/sha256"
	"time"

	"github.com/jackc/pgx/v5"
)

// A service request carries one verified credential through to issuance.
// The client row lock fences key changes and secret rotation.
type ClientProof struct {
	SecretHash string
	KeyID      string
}

const activeServiceKey = `NOT k.compromised AND (k.retire_at IS NULL OR k.retire_at>clock_timestamp())`

// Management writes take the exclusive lock. Take its shared counterpart
// before any client or grant locks and reread the exact verified method.
func (p ClientProof) LockServiceUse(ctx context.Context, tx pgx.Tx, client string) error {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared(782348913)"); err != nil {
		return err
	}
	if err := p.Check(ctx, tx, client); err != nil {
		return err
	}
	var eligible bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM oidc_clients c JOIN organizations o ON o.id=c.owner_organization_id
 WHERE c.client_id=$1 AND NOT c.system AND `+availableApplication+`)
 OR EXISTS(SELECT FROM service_accounts a JOIN organizations o ON o.id=a.organization_id
 WHERE a.client_id=$1 AND a.client_status='active' AND a.status='active' AND o.status='enabled')`, ParseRuntimeUUID(client)).Scan(&eligible)
	if err != nil {
		return err
	}
	if !eligible {
		return ErrIneligible
	}
	return nil
}

func (p ClientProof) Check(ctx context.Context, tx pgx.Tx, client string) error {
	if (p.KeyID == "") == (p.SecretHash == "") {
		return ErrIneligible
	}
	var current bool
	var err error
	if p.KeyID != "" {
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM service_keys k WHERE k.client_id=$1 AND k.id=$2 AND `+activeServiceKey+")",
			ParseRuntimeUUID(client), ParseKey[ServiceKey](p.KeyID)).Scan(&current)
	} else {
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM oidc_clients c WHERE c.client_id=$1 AND c.registration->>'secret_sha256'=$2
 AND NOT EXISTS(SELECT FROM service_keys k WHERE k.client_id=c.client_id))`, ParseKey[OIDCApplication](client), p.SecretHash).Scan(&current)
	}
	if err != nil {
		return err
	}
	if !current {
		return ErrIneligible
	}
	return nil
}

func (s *Store) UsesServiceKeys(ctx context.Context, client string) (bool, error) {
	var found bool
	err := s.pool.QueryRow(ctx, "SELECT EXISTS(SELECT FROM service_keys WHERE client_id=$1)", ParseRuntimeUUID(client)).Scan(&found)
	return found, err
}

const eligibleServiceKey = activeServiceKey + ` AND (
 EXISTS(SELECT FROM oidc_clients c JOIN organizations o ON o.id=c.owner_organization_id
 WHERE c.client_id=k.client_id AND NOT c.system AND ` + availableApplication + `)
 OR EXISTS(SELECT FROM service_accounts a JOIN organizations o ON o.id=a.organization_id
 WHERE a.client_id=k.client_id AND a.client_status='active' AND a.status='active' AND o.status='enabled'))`

func (s *Store) ServiceAssertionKey(ctx context.Context, client, key string) ([]byte, string, error) {
	var der []byte
	var kind string
	if !ParseRuntimeUUID(client).Valid || !ParseKey[ServiceKey](key).Valid() {
		return nil, "", ErrNotFound
	}
	err := s.pool.QueryRow(ctx, `SELECT k.public_key,k.client_kind FROM service_keys k
 JOIN resource_ids r ON r.id=k.client_id AND NOT r.retired
 WHERE k.client_id=$1 AND k.id=$2 AND `+eligibleServiceKey,
		ParseRuntimeUUID(client), ParseKey[ServiceKey](key)).Scan(&der, &kind)
	return der, kind, storageError(err)
}

// Reserve the assertion for the client across all replicas and key generations.
// Even a failed grant cannot reuse an authenticated assertion.
func (s *Store) ConsumeAssertion(ctx context.Context, client, key, jti string, expiry time.Time) error {
	digest := sha256.Sum256([]byte(jti))
	tag, err := s.pool.Exec(ctx, `WITH expired AS (
 DELETE FROM service_assertions WHERE expires_at<=clock_timestamp()
 )
 INSERT INTO service_assertions(client_id,assertion_digest,expires_at)
 SELECT k.client_id,$3,$4 FROM service_keys k WHERE k.client_id=$1 AND k.id=$2
 AND `+activeServiceKey+` AND $4>clock_timestamp() ON CONFLICT DO NOTHING`,
		ParseRuntimeUUID(client), ParseKey[ServiceKey](key), digest[:], expiry)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrIneligible
	}
	return nil
}
