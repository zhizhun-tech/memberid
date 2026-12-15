package identity

import (
	"fmt"
	"time"
)

const ManagementFreshness = 5 * time.Minute

var ErrRecentAuthentication = fmt.Errorf("%w: recent authentication required", ErrForbidden)

// The original grant always has to authorize the operation. Only the evidence
// of presence may also come from a confirmed login in the same live session.
// Require the specific confirmation on a resumed request, even if another tab
// has since confirmed a different operation.
const recentAuthentication = `($3='' OR EXISTS (
 SELECT 1 FROM console_sessions c WHERE c.secret_hash=$3 AND c.member_id=$1 AND c.grant_id=$2
 AND least(c.expires_at,c.absolute_expires_at)>clock_timestamp()
)) AND EXISTS (SELECT 1` + eligibleBindings + `
 AND m.id=$1 AND EXISTS (SELECT 1` + activeMemberGrant + `
 AND g.id IN (
   SELECT $2::uuid WHERE $4=''
   UNION ALL
   SELECT a.grant_id FROM console_action_confirmations a
   WHERE a.session_hash=$3 AND a.consumed_at IS NOT NULL AND a.organization_id=m.organization_id
   AND a.expires_at>clock_timestamp() AND ($4='' OR a.state_hash=$4)
 )
 AND (g.data->>'authTime')::timestamptz=(s.verification->>'authenticatedAt')::timestamptz
 AND (g.data->>'authTime')::timestamptz<=clock_timestamp()
 AND date_trunc('second',(g.data->>'authTime')::timestamptz)+$5::interval>clock_timestamp()
))`
