package consolestate

import (
	"context"
	"time"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

// Pending changes contain only a keyed digest. The form stays in the initiating tab.
func (store *Store) BeginConfirmation(ctx context.Context, state, sessionHash, organizationID string, actionHash []byte) error {
	if _, err := store.pool.Exec(ctx, "DELETE FROM console_action_confirmations WHERE expires_at<=clock_timestamp()"); err != nil {
		return err
	}
	_, err := store.pool.Exec(ctx, `INSERT INTO console_action_confirmations
 (state_hash,session_hash,organization_id,action_hash,expires_at)
 VALUES($1,$2,$3,$4,clock_timestamp()+$5::interval)`, config.SecretHash(state), sessionHash, identity.ParseKey[identity.Organization](organizationID), actionHash, LoginLifetime)
	return err
}

// VerifyConfirmation records a fresh login without replacing the original
// session or allowing the new grant to authorize anything until confirmation.
func (store *Store) VerifyConfirmation(ctx context.Context, state, sessionHash, organizationID, grantID string, authenticatedAt time.Time) error {
	result, err := store.pool.Exec(ctx, `UPDATE console_action_confirmations
 SET grant_id=$4,expires_at=$5::timestamptz+$6::interval
 WHERE state_hash=$1 AND session_hash=$2 AND organization_id=$3 AND grant_id IS NULL
 AND expires_at>clock_timestamp() AND date_trunc('second',started_at)<=$5
 AND $5<=clock_timestamp() AND $5::timestamptz+$6::interval>clock_timestamp()`,
		config.SecretHash(state), sessionHash, identity.ParseKey[identity.Organization](organizationID), identity.ParseRuntimeUUID(grantID), authenticatedAt, identity.ManagementFreshness)
	if err != nil {
		return err
	}
	if result.RowsAffected() != 1 {
		return ErrInvalidLogin
	}
	return nil
}

// Consume before dispatch. A failed operation or lost response must never
// allow the same confirmation to be submitted a second time.
func (store *Store) ConsumeConfirmation(ctx context.Context, stateHash, sessionHash string, actionHash []byte) error {
	result, err := store.pool.Exec(ctx, `UPDATE console_action_confirmations SET consumed_at=clock_timestamp()
 WHERE state_hash=$1 AND session_hash=$2 AND action_hash=$3 AND grant_id IS NOT NULL
 AND consumed_at IS NULL AND expires_at>clock_timestamp()`, stateHash, sessionHash, actionHash)
	if err != nil {
		return err
	}
	if result.RowsAffected() != 1 {
		return ErrInvalidLogin
	}
	return nil
}

func (store *Store) CancelConfirmation(ctx context.Context, state, sessionHash string) error {
	_, err := store.pool.Exec(ctx, `DELETE FROM console_action_confirmations
 WHERE state_hash=$1 AND session_hash=$2 AND consumed_at IS NULL`, config.SecretHash(state), sessionHash)
	return err
}
