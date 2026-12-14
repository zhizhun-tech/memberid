package identity

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// retireAuthenticationState is the first write of the planned ID cutover.
// Call only inside UpgradeDatabase, after backup and before changing any IDs.
// Use the separately recorded digest of the approved file and pass the returned
// assignments to the remaining steps in this same transaction.
//
// quietSince is the operator's conservative upper bound on the last possible
// issuance, including clock uncertainty and downstream acceptance leeway.
// Browser-held login entries and some signed JWTs have no database row.
func retireAuthenticationState(ctx context.Context, tx pgx.Tx, installation IDManifestInstallation, reviewed []byte, pinned [sha256.Size]byte, quietSince time.Time) (*idManifest, error) {
	// UpgradeDatabase takes the schema lock after validating the backup receipt.
	var locked bool
	if err := tx.QueryRow(ctx, `SELECT
		EXISTS (SELECT FROM pg_locks WHERE pid=pg_backend_pid() AND granted AND mode='ExclusiveLock'
			AND locktype='advisory' AND classid=$1 AND objid=$2 AND objsubid=2)
		AND EXISTS (SELECT FROM pg_locks WHERE pid=pg_backend_pid() AND granted AND mode='AccessExclusiveLock'
			AND relation='memberid_schema'::regclass)`, databaseMaintenanceNamespace, databaseMaintenanceLock).Scan(&locked); err != nil {
		return nil, err
	}
	if !locked {
		return nil, ErrDatabaseBusy
	}
	if sha256.Sum256(reviewed) != pinned {
		return nil, errors.New("ID manifest does not match the reviewed digest")
	}
	manifest, _, err := matchIDManifest(ctx, tx, installation, "verify", reviewed)
	if err != nil {
		return nil, err
	}
	if quietSince.IsZero() {
		return nil, errors.New("missing issuance stop time")
	}

	// Schema 52 permits ten-minute access tokens and browser login entries.
	// Count revoked grants, leased logout jobs and even failed SMS sends.
	// The old hashed limiter keys cannot generally be reconstructed. Passwords
	// use the database clock and SMS uses the service clock, so take the earlier.
	var logout, tokens, password, sms bool
	err = tx.QueryRow(ctx, `WITH cutoff AS (SELECT least(statement_timestamp(),$2::timestamptz) AS at)
	SELECT
		EXISTS (SELECT FROM oidc_logout_sessions WHERE logged_out_at IS NOT NULL OR next_attempt_at IS NOT NULL),
		$1::timestamptz + interval '10 minutes' > cutoff.at
			OR EXISTS (SELECT FROM oidc_access_tokens WHERE expires_at > cutoff.at)
			OR EXISTS (SELECT FROM management_application_tokens WHERE expires_at > cutoff.at),
		EXISTS (SELECT FROM password_attempt_windows WHERE expires_at > cutoff.at),
		EXISTS (SELECT FROM phone_challenges WHERE created_at > cutoff.at - interval '1 hour')
	FROM cutoff`, quietSince, time.Now()).Scan(&logout, &tokens, &password, &sms)
	if err != nil {
		return nil, err
	}
	switch {
	case logout:
		return nil, errors.New("drain outstanding back-channel logouts under the original IDs")
	case tokens:
		return nil, errors.New("wait for pre-cutover tokens and login entries to expire")
	case password:
		return nil, errors.New("wait for password attempt windows to expire")
	case sms:
		return nil, errors.New("wait for SMS send windows to expire")
	}

	// Keep the SP request ID, expiry and original consumption time for replay
	// protection. Session deletion cascades to grants, their API references,
	// access/refresh tokens, console sessions, link requests and idle logout
	// associations. Application tokens are independent of browser grants.
	_, err = tx.Exec(ctx, `
		DELETE FROM console_logins;
		DELETE FROM management_application_tokens;
		DELETE FROM system_dingtalk_admissions;
		DELETE FROM password_attempt_windows;
		DELETE FROM phone_challenges;
		DELETE FROM authentication_requests WHERE protocol='oidc';
		UPDATE authentication_requests SET consumed_at=coalesce(consumed_at, statement_timestamp()), data='{}', client_id=NULL
			WHERE protocol='saml' AND (consumed_at IS NULL OR data<>'{}' OR client_id IS NOT NULL);
		DELETE FROM authentication_sessions;`)
	if err != nil {
		return nil, err
	}
	return manifest, nil
}
