//go:build integration

package identity

import "context"

// SetExternalDeparture seeds historical restrictions in protocol fixtures.
// Production writes are restricted to verified observations and reviewed changes.
func (store *Store) SetExternalDeparture(ctx context.Context, organizationID, memberID string, departed bool) (Member, error) {
	return readMember(store.pool.QueryRow(ctx, `WITH evidence AS (
 UPDATE member_auth_factor_bindings SET employment_departed=$3 WHERE id=(SELECT authority_binding_id FROM members WHERE id=$1 AND organization_id=$2)
 ) UPDATE members SET external_departure=$3,
 eligibility_revision=eligibility_revision+CASE WHEN external_departure<>$3 THEN 1 ELSE 0 END,
 updated_at=clock_timestamp() WHERE id=$1 AND organization_id=$2 RETURNING `+memberColumns,
		ParseKey[Member](memberID), ParseKey[Organization](organizationID), departed))
}
