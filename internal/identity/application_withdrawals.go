package identity

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Only a consumer enrollment transition changes this state. Removing access
// at the publisher's request must not look like a consumer withdrawal.
func recordEnrollmentChange[T OIDCApplication | SAMLServiceProvider](ctx context.Context, tx pgx.Tx, org OrganizationID, app resourceKey[T], enabled bool) error {
	query := "INSERT INTO application_withdrawals(organization_id,application_id) VALUES($1,$2)"
	if enabled {
		query = "DELETE FROM application_withdrawals WHERE organization_id=$1 AND application_id=$2"
	}
	_, err := tx.Exec(ctx, query, org, app)
	return err
}
