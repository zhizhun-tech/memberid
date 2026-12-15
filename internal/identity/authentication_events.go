package identity

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/authevent"
)

// Filters only narrow an already-authorized collection. They confer no ownership.
type AuthenticationEventFilter struct {
	Type, Outcome, Method, MemberID, ClientID, GrantID, RequestID, InteractionID string
	From, To, After                                                              string
	Limit                                                                        int
}

type AuthenticationEventPage struct {
	Page[authevent.Event]
	OrganizationNames map[string]string `json:"organizationNames"`
}

var eventReference = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)

func validEventReference(value string) bool { return eventReference.MatchString(value) }

type eventCursor struct {
	At time.Time `json:"at"`
	ID string    `json:"id"`
}

func encodeEventCursor(event authevent.Event) string {
	data, _ := json.Marshal(eventCursor{event.OccurredAt, event.EventID})
	return base64.RawURLEncoding.EncodeToString(data)
}

func (filter AuthenticationEventFilter) validate() (from, to time.Time, cursor eventCursor, err error) {
	invalid := func() (time.Time, time.Time, eventCursor, error) {
		return time.Time{}, time.Time{}, eventCursor{}, ErrInvalid
	}
	if filter.Limit < 1 || filter.Limit > 100 ||
		!slices.Contains([]string{"", "sms.send", "authentication.verify", "oidc.grant.issue", "oidc.token.exchange", "saml.request", "saml.assertion.issue", "saml.request.reuse", "oidc.authorizationCode.reuse", "oidc.refreshToken.reuse", "session.revoke", "grant.revoke"}, filter.Type) ||
		!slices.Contains([]string{"", "succeeded", "rejected", "failed", "detected"}, filter.Outcome) ||
		!slices.Contains([]string{"", "sms", "dingtalk", "feishu", "pwd"}, filter.Method) ||
		filter.MemberID != "" && !ValidID(filter.MemberID, MemberKind) {
		return invalid()
	}
	for _, value := range []string{filter.ClientID, filter.GrantID, filter.RequestID, filter.InteractionID} {
		if value != "" && !validEventReference(value) {
			return invalid()
		}
	}
	if filter.From != "" {
		from, err = time.Parse(time.RFC3339Nano, filter.From)
		if err != nil {
			return invalid()
		}
	}
	if filter.To != "" {
		to, err = time.Parse(time.RFC3339Nano, filter.To)
		if err != nil || !from.IsZero() && !to.After(from) {
			return invalid()
		}
	}
	if filter.After != "" {
		if len(filter.After) > 512 {
			return invalid()
		}
		data, decodeErr := base64.RawURLEncoding.DecodeString(filter.After)
		if decodeErr != nil || json.Unmarshal(data, &cursor) != nil || cursor.At.IsZero() || !validEventReference(cursor.ID) {
			return invalid()
		}
	}
	return from, to, cursor, nil
}

// OIDC and SAML identifiers can overlap. Use the current registration name
// only when the event's own type or purpose identifies an OIDC client.
const authenticationEventClientName = `COALESCE(NULLIF(e.data->>'clientName',''),(
 SELECT c.display_name FROM oidc_clients c WHERE c.client_id=e.client_uuid AND (
   e.event_type LIKE 'oidc.%' OR e.event_type='grant.revoke' OR e.data->>'purpose'='accountLinking'
 )),'')`

const authenticationEventColumns = `e.event_id,e.event_type,e.outcome,e.organization_id,e.member_id,e.client_id,e.interaction_id,e.request_id,e.occurred_at,e.recorded_at,e.data,` + authenticationEventClientName + `,
 ($1::uuid IS NULL OR EXISTS(SELECT 1 FROM authentication_events cause WHERE cause.event_id=e.data->>'causationId' AND cause.organization_uuid=$1 AND cause.occurred_at>$2)),
 EXISTS(SELECT FROM members m WHERE m.id=e.member_uuid AND m.organization_id=e.organization_uuid),
 COALESCE(o.display_name,'')`
const authenticationEventWhere = ` FROM authentication_events e LEFT JOIN organizations o ON o.id=e.organization_uuid
 WHERE ($1::uuid IS NULL OR (e.organization_uuid=$1 AND o.id IS NOT NULL)) AND e.occurred_at>$2`

func readAuthenticationEvent(row pgx.Row, organizationView bool, organizationName *string) (authevent.Event, error) {
	var columns, event authevent.Event
	var data []byte
	var visibleCause, localMember bool
	err := row.Scan(&columns.EventID, &columns.Type, &columns.Outcome, &columns.OrganizationID, &columns.MemberID, &columns.ClientID, &columns.InteractionID, &columns.RequestID, &columns.OccurredAt, &columns.RecordedAt, &data, &columns.ClientName, &visibleCause, &localMember, organizationName)
	if err != nil {
		return event, storageError(err)
	}
	if err := json.Unmarshal(data, &event); err != nil {
		return authevent.Event{}, err
	}
	// Ownership and pagination use indexed database values, including PostgreSQL
	// timestamp precision, rather than potentially different JSON timestamps.
	event.EventID, event.Type, event.Outcome = columns.EventID, columns.Type, columns.Outcome
	event.OrganizationID, event.MemberID, event.ClientID = columns.OrganizationID, columns.MemberID, columns.ClientID
	event.ClientName = columns.ClientName
	event.InteractionID, event.RequestID = columns.InteractionID, columns.RequestID
	event.OccurredAt, event.RecordedAt = columns.OccurredAt.UTC(), columns.RecordedAt.UTC()
	if organizationView {
		event.FactorID, event.SessionID = "", ""
		if event.Actor.Kind == "factor" || event.Actor.Kind == "member" && (!localMember || event.Actor.ID != event.MemberID) {
			event.Actor = authevent.Actor{}
		}
		if !visibleCause {
			event.CausationID = ""
		}
	}
	return event, nil
}

func (service *ManagementService) AuthenticationEvents(ctx context.Context, principal Principal, organizationID string, filter AuthenticationEventFilter) (AuthenticationEventPage, error) {
	page := AuthenticationEventPage{Page: Page[authevent.Event]{Items: []authevent.Event{}}, OrganizationNames: map[string]string{}}
	requirement := authenticationEventsResource.require(actionList)
	if organizationID != "" {
		requirement = organizationAuthenticationEventsResource.require(actionList, organizationID)
	}
	if err := service.store.authorizeManagementRead(ctx, principal, requirement); err != nil {
		return page, err
	}
	from, to, cursor, err := filter.validate()
	if err != nil {
		return page, err
	}
	if service.authenticationEventRetention <= 0 {
		return page, ErrInvalid
	}
	args := []any{OptionalKey[Organization](organizationID), time.Now().UTC().Add(-service.authenticationEventRetention)}
	query := "SELECT " + authenticationEventColumns + authenticationEventWhere
	add := func(expression string, value any) {
		args = append(args, value)
		query += fmt.Sprintf(expression, len(args))
	}
	for _, condition := range []struct{ column, value string }{
		{"e.event_type", filter.Type}, {"e.outcome", filter.Outcome}, {"e.data->>'method'", filter.Method},
		{"e.data->>'grantId'", filter.GrantID},
		{"e.request_id", filter.RequestID}, {"e.interaction_id", filter.InteractionID},
	} {
		if condition.value != "" {
			add(" AND "+condition.column+"=$%d", condition.value)
		}
	}
	if filter.MemberID != "" {
		add(" AND e.member_uuid=$%d", ParseKey[Member](filter.MemberID))
	}
	if filter.ClientID != "" {
		if app := ParseKey[OIDCApplication](filter.ClientID); app.Valid() {
			add(" AND e.client_uuid=$%d", app)
		} else {
			// Opaque historical client references are exact text filters only.
			add(" AND e.client_uuid IS NULL AND e.client_id=$%d", filter.ClientID)
		}
	}
	if !from.IsZero() {
		add(" AND e.occurred_at >= $%d", from)
	}
	if !to.IsZero() {
		add(" AND e.occurred_at < $%d", to)
	}
	if !cursor.At.IsZero() {
		args = append(args, cursor.At, cursor.ID)
		query += fmt.Sprintf(" AND (e.occurred_at,e.event_id)<($%d,$%d)", len(args)-1, len(args))
	}
	add(" ORDER BY e.occurred_at DESC,e.event_id DESC LIMIT $%d", filter.Limit+1)
	rows, err := service.store.pool.Query(ctx, query, args...)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		event, err := readAuthenticationEvent(rows, organizationID != "", &name)
		if err != nil {
			return page, err
		}
		if len(page.Items) == filter.Limit {
			page.NextAfter = encodeEventCursor(page.Items[filter.Limit-1])
			break
		}
		page.Items = append(page.Items, event)
		if name != "" {
			page.OrganizationNames[event.OrganizationID] = name
		}
	}
	return page, rows.Err()
}

func (service *ManagementService) AuthenticationEvent(ctx context.Context, principal Principal, organizationID, eventID string) (authevent.Event, error) {
	requirement := authenticationEventResource.require(actionGet, eventID)
	if organizationID != "" {
		requirement = organizationAuthenticationEventResource.require(actionGet, organizationID, eventID)
	}
	if err := service.store.authorizeManagementRead(ctx, principal, requirement); err != nil {
		return authevent.Event{}, err
	}
	if service.authenticationEventRetention <= 0 {
		return authevent.Event{}, ErrInvalid
	}
	return readAuthenticationEvent(service.store.pool.QueryRow(ctx, "SELECT "+authenticationEventColumns+authenticationEventWhere+" AND e.event_id=$3", OptionalKey[Organization](organizationID), time.Now().UTC().Add(-service.authenticationEventRetention), eventID), organizationID != "", new(string))
}
