package identity

import (
	"fmt"
	"time"
)

const ManagementFreshness = 5 * time.Minute

var ErrRecentAuthentication = fmt.Errorf("%w: recent authentication required", ErrForbidden)

const recentAuthentication = `EXISTS (SELECT 1` + eligibleBindings + `
 AND m.id=$1 AND EXISTS (SELECT 1` + activeMemberGrant + `
 AND (g.data->>'authTime')::timestamptz=(s.verification->>'authenticatedAt')::timestamptz
 AND (g.data->>'authTime')::timestamptz<=clock_timestamp()
 AND date_trunc('second',(g.data->>'authTime')::timestamptz)+`

const recentBearerAuthentication = recentAuthentication + `$3::interval>clock_timestamp() AND g.id=$2))`
