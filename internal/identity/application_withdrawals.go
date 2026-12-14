package identity

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Only a consumer enrollment transition changes this state. Removing access
// at the publisher's request must not look like a consumer withdrawal.
func recordEnrollmentChange[T OIDCApplication | SAMLServiceProvider](ctx context.Context, tx pgx.Tx, org OrganizationID, app resourceKey[T], enabled bool) error {
	if enabled {
		_, err := tx.Exec(ctx, "DELETE FROM application_withdrawals WHERE organization_id=$1 AND application_id=$2", org, app)
		return err
	}
	kind := "oidcApplication"
	if _, saml := any(app).(resourceKey[SAMLServiceProvider]); saml {
		kind = "samlServiceProvider"
	}
	_, err := tx.Exec(ctx, "INSERT INTO application_withdrawals(organization_id,application_id,resource_kind) VALUES($1,$2,$3)", org, app, kind)
	return err
}
