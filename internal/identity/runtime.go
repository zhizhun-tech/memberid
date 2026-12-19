package identity

import (
	"context"
	"errors"
)

type RuntimeRole string

const (
	IdentityRuntime   RuntimeRole = "identity"
	ManagementRuntime RuntimeRole = "management"
)

// CheckRuntimeRole catches accidental use of the installation owner or a
// credential for the other service. Exact grants are provisioned offline.
func (store *Store) CheckRuntimeRole(ctx context.Context, role RuntimeRole) error {
	var restricted, issuesTokens, managesRoles bool
	err := store.pool.QueryRow(ctx, `SELECT
 current_user=session_user AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
 AND NOT has_database_privilege(current_database(),'CREATE')
 AND NOT has_schema_privilege('public','CREATE')
 AND NOT has_any_column_privilege('memberid_schema','UPDATE')
 AND NOT has_any_column_privilege('console_sessions','SELECT')
 AND NOT has_any_column_privilege('management_events','UPDATE')
 AND NOT has_table_privilege('management_events','DELETE,TRUNCATE'),
 has_table_privilege('oidc_access_tokens','INSERT'),
 has_table_privilege('administrators','INSERT')
 FROM pg_roles WHERE rolname=current_user`).Scan(&restricted, &issuesTokens, &managesRoles)
	if err != nil {
		return err
	}
	if !restricted || issuesTokens == managesRoles || issuesTokens != (role == IdentityRuntime) || managesRoles != (role == ManagementRuntime) {
		return errors.New("use a dedicated restricted database role for this service")
	}
	return nil
}
