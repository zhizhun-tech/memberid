package identity

import (
	"context"
	"time"

	"github.com/zhizhun-tech/memberid/internal/authevent"
)

// AccountActivity is the personal view. Raw diagnostics, correlation IDs
// and other actors do not cross this boundary.
type AccountActivity struct {
	When, Operation, Method, Application, Result string
}

func (store *Store) RecentActivity(ctx context.Context, principal Principal, org string, since time.Time, after string) (Page[AccountActivity], error) {
	var page Page[AccountActivity]
	if err := store.AuthorizeAccountView(ctx, principal, org); err != nil {
		return page, err
	}
	const size = 20
	_, _, cursor, err := (AuthenticationEventFilter{After: after, Limit: size}).validate()
	if err != nil {
		return page, err
	}
	// A credential mismatch identifies a target only. In particular, an
	// unverified request must not disclose its application to that target.
	rows, err := store.pool.Query(ctx, `SELECT e.occurred_at,e.event_id,e.event_type,e.outcome,
	 coalesce(e.data->>'method',''),coalesce(e.data->>'reasonCode',''),
	 CASE WHEN e.event_type='saml.assertion.issue' THEN coalesce(s.data->>'displayName','')
	      WHEN e.event_type='authentication.verify' AND e.outcome<>'succeeded' THEN ''
	      ELSE `+authenticationEventClientName+` END
	 FROM authentication_events e
	 LEFT JOIN saml_service_providers s ON e.event_type='saml.assertion.issue' AND s.id=e.client_uuid
	 WHERE e.organization_uuid=$1 AND e.member_uuid=$2 AND e.occurred_at>$3
	   AND (e.event_type='authentication.verify' AND e.data->>'purpose'='login'
	        OR e.event_type IN ('oidc.grant.issue','saml.assertion.issue') AND e.data->>'sessionId' IS NOT NULL)
	   AND e.outcome IN ('succeeded','rejected','failed')
	   AND ($5='' OR (e.occurred_at,e.event_id)<($4,$5))
	 ORDER BY e.occurred_at DESC,e.event_id DESC LIMIT $6`, keyOf[Organization](org), principal.memberID, since, cursor.At, cursor.ID, size+1)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	var last authevent.Event
	for rows.Next() {
		if len(page.Items) == size {
			page.NextAfter = encodeEventCursor(last)
			break
		}
		var item AccountActivity
		if err := rows.Scan(&last.OccurredAt, &last.EventID, &last.Type, &last.Outcome, &last.Method, &last.ReasonCode, &item.Application); err != nil {
			return page, err
		}
		item.When = last.OccurredAt.UTC().Format("2006-01-02 15:04:05 UTC")
		item.Method = map[string]string{"pwd": "Password", "sms": "SMS", "dingtalk": "DingTalk", "feishu": "Feishu"}[last.Method]
		item.Operation = map[string]string{
			"authentication.verify": "Sign-in verification",
			"oidc.grant.issue":      "OIDC grant issuance",
			"saml.assertion.issue":  "SAML assertion issuance",
		}[last.Type]
		item.Result = map[string]string{"succeeded": "Succeeded", "rejected": "Rejected", "failed": "Could not confirm"}[last.Outcome]
		if last.Type == "authentication.verify" && last.Method == "pwd" && last.Outcome == "rejected" && last.ReasonCode == "invalidCredential" {
			item.Result = "Incorrect password"
		}
		page.Items = append(page.Items, item)
	}
	return page, rows.Err()
}
