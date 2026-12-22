package identity

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

// ManagementEventSnapshot preserves readable names at the time of the write.
// It is display data, never an authority source or a live identity lookup.
type ManagementEventSnapshot struct {
	CallingClientID  string               `json:"callingClientId,omitempty"`
	RequestID        string               `json:"requestId,omitempty"`
	ConfirmedImpact  *AdministratorImpact `json:"confirmedImpact,omitempty"`
	ActorName        string               `json:"actorName"`
	OrganizationName string               `json:"organizationName"`
	TargetName       string               `json:"targetName"`
}

type managementEventActor struct {
	clientID, requestID string
	impact              *AdministratorImpact
	id                  string
	member              *MemberID
	application         *ApplicationIdentityID
}

func managementEvent(ctx context.Context, tx pgx.Tx, principal Principal, organizationID, memberID, action string, changes any, previous map[string]any) error {
	actorID, err := principal.auditID()
	if err != nil {
		return err
	}
	actor := managementEventActor{id: actorID, impact: principal.reviewedImpact, requestID: principal.requestID, clientID: principal.clientID.String()}
	switch principal.kind {
	case memberPrincipal, accountPrincipal:
		actor.member = &principal.memberID
	case applicationPrincipal, directoryApplicationPrincipal:
		actor.application = &principal.applicationID
	}
	return recordManagementEvent(ctx, tx, actor, organizationID, memberID, action, changes, previous)
}

func recordManagementEvent(ctx context.Context, tx pgx.Tx, actor managementEventActor, organizationID, memberID, action string, changes any, previous map[string]any) error {
	data, err := json.Marshal(changes)
	if err != nil {
		return err
	}
	snapshot := ManagementEventSnapshot{ConfirmedImpact: actor.impact, CallingClientID: actor.clientID, RequestID: actor.requestID}
	if err := tx.QueryRow(ctx, `SELECT o.`+currentFormat.organizationNameColumn()+`,CASE WHEN $4 IN ('provider.configure','provider.delete') THEN $5::jsonb->>'displayName'
 WHEN $4='serviceAccount.trust' THEN $5::jsonb->>'serviceAccountName'
 WHEN $4 LIKE 'domain.%' THEN $5::jsonb->>'name'
 WHEN $4 LIKE 'memberField.%' THEN $5::jsonb->>'label'
 WHEN $4 LIKE 'serviceEnrollment.%' THEN $5::jsonb->>'displayName'
 WHEN $4 LIKE 'serviceGrant.%' THEN $5::jsonb->>'displayName'
 WHEN $4 LIKE 'serviceKey.%' THEN $5::jsonb->>'displayName'
 WHEN $4='applicationIdentity.serviceAccess' THEN $5::jsonb->>'clientName'
 WHEN $4 LIKE 'saml.serviceProvider.%' THEN COALESCE(NULLIF($5::jsonb->>'displayName',''),$5::jsonb->>'id')
 WHEN $4 LIKE 'oidc.application.%' OR $4 LIKE 'oauth.resource.%' OR $4 LIKE 'oauth.access.%' OR $4 LIKE 'group.%' OR $4 LIKE 'serviceAccount.%' THEN $5::jsonb->>'displayName'
 ELSE COALESCE(m.display_name,o.`+currentFormat.organizationNameColumn()+`) END,COALESCE(a.display_name,ac.display_name,'')
 FROM organizations o
 LEFT JOIN members m ON m.id=$2 AND m.organization_id=o.id
 LEFT JOIN members a ON a.id=$3
 LEFT JOIN management_application_identities ai ON ai.id=$6
 LEFT JOIN oidc_clients ac ON ac.client_id=ai.client_id
 WHERE o.id=$1`, keyOf[Organization](organizationID), OptionalKey[Member](memberID), actor.member, action, data, actor.application).Scan(&snapshot.OrganizationName, &snapshot.TargetName, &snapshot.ActorName); err != nil {
		return err
	}
	contextData, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	if previous == nil {
		previous = map[string]any{}
	}
	previousData, err := json.Marshal(previous)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, "INSERT INTO management_events(actor,organization_id,member_id,action,changes,snapshot,previous) VALUES($1,$2,NULLIF($3,''),$4,$5,$6,$7)", actor.id, organizationID, memberID, action, data, contextData, previousData)
	return err
}

// ManagementEventLinks contains current navigation targets. The evidence
// fields beside it retain their original spelling and operation-time names.
type ManagementEventLinks struct {
	OrganizationID string `json:"organizationId,omitempty"`
	MemberID       string `json:"memberId,omitempty"`
	ApplicationID  string `json:"applicationId,omitempty"`
	ProviderID     string `json:"providerId,omitempty"`
}

type ManagementEvent struct {
	Links          ManagementEventLinks    `json:"links"`
	ID             int64                   `json:"id"`
	Actor          string                  `json:"actor"`
	OrganizationID string                  `json:"organizationId"`
	MemberID       string                  `json:"memberId"`
	GroupID        string                  `json:"groupId,omitempty"`
	Action         string                  `json:"action"`
	Changes        json.RawMessage         `json:"changes"`
	Snapshot       ManagementEventSnapshot `json:"snapshot"`
	Previous       json.RawMessage         `json:"previous"`
	CreatedAt      time.Time               `json:"createdAt"`
}

func (store *Store) ManagementEvents(ctx context.Context, organizationID, memberID string, before int64) ([]ManagementEvent, error) {
	return store.managementEvents(ctx, HistoryFilter{OrganizationID: organizationID, MemberID: memberID, Before: before})
}

func (store *Store) managementEvents(ctx context.Context, filter HistoryFilter) ([]ManagementEvent, error) {
	// Groups postdate the ID cutover. Resolve only recorded group events with
	// matching ownership and a permanent reservation, including retired IDs.
	rows, err := store.pool.Query(ctx, `SELECT e.id,e.actor,e.organization_id,COALESCE(e.member_id,''),e.action,e.changes,e.snapshot,e.previous,e.created_at,
    o.id,m.id,coalesce(c.client_id,sp.id),p.id,gr.id
 FROM management_events e
 LEFT JOIN organizations o ON o.id=e.organization_uuid
 LEFT JOIN members m ON m.organization_id=o.id AND m.id=e.member_uuid
 LEFT JOIN oidc_clients c ON o.id IS NOT NULL AND e.action LIKE 'oidc.application.%' AND c.client_id=e.target_uuid
    AND (c.owner_organization_id=o.id OR EXISTS (SELECT FROM oidc_application_enablements a WHERE a.client_id=c.client_id AND a.organization_id=o.id))
 LEFT JOIN saml_service_providers sp ON o.id IS NOT NULL AND e.action LIKE 'saml.serviceProvider.%'
    AND sp.id=e.target_uuid AND (sp.organization_id=o.id OR (sp.retired_at IS NULL AND EXISTS (
        SELECT FROM saml_application_enablements a WHERE a.service_provider_id=sp.id AND a.organization_id=o.id)))
 LEFT JOIN authentication_providers p ON e.action='provider.configure' AND p.organization_id=o.id
    AND p.id=e.target_uuid AND p.deleted_at IS NULL
 LEFT JOIN resource_ids gr ON e.action IN ('group.create','group.update','group.delete','group.member.add','group.member.remove')
    AND gr.kind='memberGroup' AND gr.id=event_reference_uuid(e.changes->>'id','')
    AND e.changes->>'organizationId'=o.id::text
    AND (gr.retired OR EXISTS (SELECT FROM member_groups g WHERE g.id=gr.id AND g.organization_id=o.id))
 WHERE ($1::uuid IS NULL OR (e.organization_uuid=$1 AND o.id IS NOT NULL))
    AND ($2::uuid IS NULL OR e.member_uuid=$2) AND ($3::bigint=0 OR e.id<$3)
    AND ($4::uuid IS NULL OR gr.id=$4)
    AND ($5::text='' OR e.action=$5 OR ($5='group.member' AND e.action IN ('group.member.add','group.member.remove')))
 ORDER BY e.id DESC LIMIT 50`,
		OptionalKey[Organization](filter.OrganizationID), OptionalKey[Member](filter.MemberID), filter.Before, OptionalKey[MemberGroup](filter.GroupID), filter.Action)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []ManagementEvent{}
	for rows.Next() {
		var v ManagementEvent
		if err := rows.Scan(&v.ID, &v.Actor, &v.OrganizationID, &v.MemberID, &v.Action, &v.Changes, &v.Snapshot, &v.Previous, &v.CreatedAt,
			ScanOptionalKey[Organization](&v.Links.OrganizationID), ScanOptionalKey[Member](&v.Links.MemberID),
			ScanOptionalKey[OIDCApplication](&v.Links.ApplicationID), ScanOptionalKey[Provider](&v.Links.ProviderID), ScanOptionalKey[MemberGroup](&v.GroupID)); err != nil {
			return nil, err
		}
		items = append(items, v)
	}
	return items, rows.Err()
}

// Capture previous editable values under the same locks as the mutation. Do not
// include credentials, binding proofs, or other unneeded identity attributes.
func managementPrevious(ctx context.Context, tx pgx.Tx, organizationID, memberID, action string) (map[string]any, error) {
	if action != "organization.update" && action != "member.update" {
		return nil, nil
	}
	if err := managementLock(ctx, tx); err != nil {
		return nil, err
	}
	if action == "organization.update" {
		var name, status string
		var allowed bool
		err := tx.QueryRow(ctx, "SELECT "+currentFormat.organizationNameColumn()+",status,allow_self_service_username FROM organizations WHERE id=$1 FOR UPDATE", keyOf[Organization](organizationID)).Scan(&name, &status, &allowed)
		return map[string]any{"displayName": name, "status": status, "allowSelfServiceUsername": allowed}, storageError(err)
	}
	var name string
	var blocked bool
	err := tx.QueryRow(ctx, "SELECT display_name,manual_block FROM members WHERE id=$1 AND organization_id=$2 FOR UPDATE", keyOf[Member](memberID), keyOf[Organization](organizationID)).Scan(&name, &blocked)
	return map[string]any{"displayName": name, "manualBlocked": blocked}, storageError(err)
}
