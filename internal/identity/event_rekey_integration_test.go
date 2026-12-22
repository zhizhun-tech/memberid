//go:build integration

package identity

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/authevent"
	"github.com/zhizhun-tech/memberid/internal/testdb"
)

func eventClient(t *testing.T, s *Store, org string) string {
	t.Helper()
	raw, err := newResourceKey[OIDCApplication]()
	if err != nil {
		t.Fatal(err)
	}
	var id string
	if err := s.pool.QueryRow(t.Context(), `INSERT INTO oidc_clients(client_id,display_name,enabled,system,revision,registration,owner_organization_id)
        VALUES($2,'Current client',true,false,1,'{}',$1) RETURNING client_id`, ParseKey[Organization](org), raw).Scan(ScanKey[OIDCApplication](&id)); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestEventReferenceUpgradeAndReassignment(t *testing.T) {
	ctx, s := t.Context(), Schema52Fixture(t)
	org, member := organizationAndMember(t, s)
	name := "Recorded Member"
	if _, err := s.UpdateMember(ctx, OperatorPrincipal(), org.ID, member.ID, MemberChange{DisplayName: &name}); err != nil {
		t.Fatal(err)
	}
	client := eventClient(t, s, org.ID)
	sp := checkpointSAMLProvider(t, s, org.ID, "https://event.example.test")
	if _, err := s.pool.Exec(ctx, `INSERT INTO management_events(actor,organization_id,action,changes)
		VALUES ('operator',$1,'saml.serviceProvider.configure',jsonb_build_object('id',$2::text))`, org.ID, sp.ID); err != nil {
		t.Fatal(err)
	}
	dsn := s.pool.Config().ConnString()
	event := authevent.Event{EventID: "grant", Type: "oidc.grant.issue", Outcome: "succeeded", OrganizationID: org.ID, MemberID: member.ID, ClientID: client, OccurredAt: time.Now().UTC()}
	insertQueryEvent(t, s, event)
	event.EventID, event.OrganizationID = "opaque-owner", ParseKey[Organization](org.ID).canonicalUUID()
	insertQueryEvent(t, s, event)
	event.OrganizationID = org.ID
	event.EventID, event.ClientID = "wrong-protocol", sp.ID
	insertQueryEvent(t, s, event)
	event.EventID, event.Type = "saml", "saml.assertion.issue"
	insertQueryEvent(t, s, event)
	event.EventID, event.MemberID, event.ClientID = "deleted", s.RootMemberID(), "unknown"
	insertQueryEvent(t, s, event)
	installation := IDManifestInstallation{Issuer: "https://issuer.example.test", ProtocolKey: bytes.Repeat([]byte{7}, 32)}
	plan, _, err := PlanIDReassignment(ctx, dsn, installation, "create", nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	conn := recoveryConnection(t, dsn)
	dump := recoveryTool(t, conn, nil, "pg_dump", "--format=custom", "--no-owner", "--no-acl")
	evidence := func(q queryer) string {
		t.Helper()
		var result string
		if err := q.QueryRow(ctx, `SELECT jsonb_build_array(
            (SELECT jsonb_agg(to_jsonb(e)-'organization_uuid'-'member_uuid'-'target_uuid' ORDER BY id) FROM management_events e),
            (SELECT jsonb_agg(to_jsonb(e)-'organization_uuid'-'member_uuid'-'client_uuid' ORDER BY event_id) FROM authentication_events e))::text`).Scan(&result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	before := evidence(conn)
	abort := errors.New("rollback after translation")
	for _, conflict := range []bool{true, false} {
		err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			verified, _, err := matchIDManifest(ctx, tx, installation, "verify", plan)
			if err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, registrySchema); err != nil {
				return err
			}
			ids := map[string]string{}
			for i, a := range verified.Mappings {
				ids[a.ID] = a.TargetUUID
				if conflict && a.ID == client {
					verified.Mappings[i].Protocol = "saml"
				}
			}
			if err := rekeyEventReferences(ctx, tx, verified); err != nil {
				return err
			}
			if evidence(tx) != before {
				t.Fatal("reassignment rewrote evidence")
			}
			var ok bool
			err = tx.QueryRow(ctx, `SELECT
                EXISTS(SELECT FROM authentication_events WHERE event_id='grant' AND organization_uuid=$1 AND member_uuid=$2 AND client_uuid=$3)
                AND EXISTS(SELECT FROM authentication_events WHERE event_id='saml' AND client_uuid=$4)
                AND EXISTS(SELECT FROM authentication_events WHERE event_id='opaque-owner' AND organization_uuid IS NULL)
                AND EXISTS(SELECT FROM authentication_events WHERE event_id='wrong-protocol' AND client_uuid IS NULL)
                AND EXISTS(SELECT FROM authentication_events WHERE event_id='deleted' AND member_uuid IS NULL AND client_uuid IS NULL)
                AND EXISTS(SELECT FROM management_events WHERE action='member.update' AND organization_uuid=$1 AND member_uuid=$2)
                AND EXISTS(SELECT FROM management_events WHERE action='saml.serviceProvider.configure' AND organization_uuid=$1 AND target_uuid=$4)`,
				ids[org.ID], ids[member.ID], ids[client], ids[sp.ID]).Scan(&ok)
			if err != nil || !ok {
				t.Fatal("unexpected event projections", ok, err)
			}
			return abort
		})
		if (conflict && !errors.Is(err, errInvalidManifest)) || (!conflict && !errors.Is(err, abort)) || evidence(conn) != before {
			t.Fatal("unsafe reassignment or rollback", err)
		}
	}
	closeUpgradeFixture(t, conn)
	if _, err := UpgradeDatabase(ctx, dsn, cutoverBackup(installation, plan)); err != nil {
		t.Fatal(err)
	}
	upgraded := recoveryConnection(t, dsn)
	if evidence(upgraded) != before {
		t.Fatal("normal upgrade changed history")
	}
	restored := testdb.Create(t)
	dest := recoveryConnection(t, restored)
	recoveryTool(t, dest, dump, "pg_restore", "--exit-on-error", "--no-owner", "--no-acl")
	if evidence(dest) != before {
		t.Fatal("recovery changed history")
	}
	if _, _, err := PlanIDReassignment(ctx, restored, installation, "verify", plan); err != nil {
		t.Fatal(err)
	}
}

func TestEventReferenceMixedHistory(t *testing.T) {
	ctx, s := t.Context(), testStore(t)
	org, member := organizationAndMember(t, s)
	other, foreign := organizationAndMember(t, s)
	admin, factor := administratorMember(t, s, org.ID, 81)
	local := administratorActor(t, s, admin, factor).Principal()
	admin, factor = administratorMember(t, s, other.ID, 82)
	remote := administratorActor(t, s, admin, factor).Principal()
	service := NewManagementService(s, nil, nil, time.Hour)
	app := eventClient(t, s, org.ID)
	orgKey, memberKey, appKey := ParseKey[Organization](org.ID), ParseKey[Member](member.ID), ParseKey[OIDCApplication](app)
	oldOrg, _ := newV1ID(OrganizationKind)
	oldMember, _ := newV1ID(MemberKind)
	oldClient, _ := newV1ID(ApplicationKind)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := s.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	// Retain the original event payload alongside the mapped projections.
	old := authevent.Event{EventID: "z-old", Type: "grant.revoke", Outcome: "succeeded", OccurredAt: time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond),
		OrganizationID: oldOrg, MemberID: oldMember, ClientID: oldClient, Actor: authevent.Actor{Kind: "member", ID: oldMember}, CausationID: "foreign"}
	insertQueryEvent(t, s, old)
	exec("UPDATE authentication_events SET organization_uuid=$1,member_uuid=$2,client_uuid=$3 WHERE event_id=$4", orgKey, memberKey, appKey, old.EventID)
	exec(`INSERT INTO management_events(actor,organization_id,member_id,action,changes,snapshot)
        VALUES ('operator',$1,$2,'member.update','{}','{"targetName":"Original name"}')`, oldOrg, oldMember)
	exec("UPDATE management_events SET organization_uuid=$1,member_uuid=$2 WHERE organization_id=$3", orgKey, memberKey, oldOrg)
	exec(`INSERT INTO management_events(actor,organization_id,member_id,action,changes)
        VALUES ('operator',$1,$2,'member.update','{}')`, orgKey.canonicalUUID(), memberKey.canonicalUUID())
	current := old
	current.EventID, current.CausationID = "a-new", old.EventID
	current.OrganizationID, current.MemberID, current.ClientID = orgKey.canonicalUUID(), memberKey.canonicalUUID(), appKey.canonicalUUID()
	current.Actor.ID = foreign.ID
	current.ClientName = "Recorded client"
	insertQueryEvent(t, s, current)
	for _, e := range []authevent.Event{
		{EventID: "foreign", OrganizationID: other.ID, MemberID: foreign.ID},
		{EventID: "conflict", OrganizationID: org.ID, MemberID: foreign.ID},
		{EventID: "wrong-kind", OrganizationID: org.ID, MemberID: appKey.canonicalUUID()},
		{EventID: "unknown", OrganizationID: member.ID},
		{EventID: "missing", OrganizationID: oldOrg},
	} {
		e.OccurredAt, e.Type, e.Outcome = old.OccurredAt, old.Type, old.Outcome
		insertQueryEvent(t, s, e)
		if _, err := service.AuthenticationEvent(ctx, local, org.ID, e.EventID); !errors.Is(err, ErrNotFound) {
			t.Fatal("unsafe detail", e.EventID, err)
		}
	}
	exec(`INSERT INTO authentication_events(event_id,event_type,outcome,organization_id,occurred_at,data)
        VALUES ('contradiction','grant.revoke','succeeded',$1,now(),jsonb_build_object('organizationId',$2::text))`, org.ID, other.ID)
	if page, err := service.AuthenticationEvents(ctx, local, org.ID, AuthenticationEventFilter{Limit: 100}); err != nil || len(page.Items) != 2 {
		t.Fatal("unexpected scope", page, err)
	}
	filter := AuthenticationEventFilter{MemberID: member.ID, ClientID: app, Limit: 1}
	for i, want := range []authevent.Event{old, current} {
		page, err := service.AuthenticationEvents(ctx, local, org.ID, filter)
		if err != nil || len(page.Items) != 1 || page.OrganizationNames[want.OrganizationID] != org.DisplayName || (page.NextAfter != "") != (i == 0) {
			t.Fatal("mixed history page", page, err)
		}
		got := page.Items[0]
		detail, err := service.AuthenticationEvent(ctx, local, org.ID, want.EventID)
		if err != nil || !reflect.DeepEqual(detail, got) || got.EventID != want.EventID || got.OrganizationID != want.OrganizationID || got.MemberID != want.MemberID || got.ClientID != want.ClientID {
			t.Fatal("changed evidence", got, err)
		}
		if i == 0 && (got.CausationID != "" || got.Actor != old.Actor || got.ClientName != "Current client") ||
			i == 1 && (got.CausationID != old.EventID || got.Actor != (authevent.Actor{}) || got.ClientName != current.ClientName) {
			t.Fatal("unsafe metadata", got)
		}
		if _, err := service.AuthenticationEvent(ctx, remote, other.ID, want.EventID); !errors.Is(err, ErrNotFound) {
			t.Fatal("foreign detail", err)
		}
		filter.After = page.NextAfter
	}
	if page, err := service.AuthenticationEvents(ctx, remote, other.ID, filter); err != nil || len(page.Items) != 0 {
		t.Fatal("foreign filter", page, err)
	}
	history, err := service.History(ctx, local, HistoryFilter{OrganizationID: org.ID, MemberID: member.ID})
	if err != nil || len(history) < 2 {
		t.Fatal(history, err)
	}
	page, err := service.History(ctx, local, HistoryFilter{OrganizationID: org.ID, MemberID: member.ID, Before: history[0].ID})
	if err != nil || len(page) == 0 || page[0].MemberID != oldMember || page[0].Snapshot.TargetName != "Original name" ||
		page[0].Links != (ManagementEventLinks{OrganizationID: org.ID, MemberID: member.ID}) || !reflect.DeepEqual(page, history[1:]) {
		t.Fatal("management navigation", page, err)
	}
	if rows, err := service.History(ctx, remote, HistoryFilter{OrganizationID: other.ID, MemberID: member.ID}); err != nil || len(rows) != 0 {
		t.Fatal("foreign history", rows, err)
	}
	if _, err := service.Member(ctx, local, org.ID, oldMember); !errors.Is(err, ErrInvalid) {
		t.Fatal("live alias", err)
	}
}

func TestEventReferenceNavigationRequiresLiveTargets(t *testing.T) {
	ctx, s := t.Context(), testStore(t)
	org, _ := organizationAndMember(t, s)
	other, _ := organizationAndMember(t, s)
	app := eventClient(t, s, org.ID)
	sp := nameIDProvider(t, s, org.ID, "navigation", "persistent")
	for _, tc := range []struct{ org, action, target, want string }{
		{org.ID, "oidc.application.create", app, app},
		{org.ID, "saml.serviceProvider.configure", sp.ID, sp.ID},
		{org.ID, "saml.serviceProvider.configure", app, ""},
		{other.ID, "oidc.application.create", app, ""},
		{other.ID, "saml.serviceProvider.configure", sp.ID, ""},
	} {
		if _, err := s.pool.Exec(ctx, `INSERT INTO management_events(actor,organization_id,action,changes)
            VALUES ('operator',$1,$2,jsonb_build_object('id',$3::text))`, tc.org, tc.action, tc.target); err != nil {
			t.Fatal(err)
		}
		events, err := s.ManagementEvents(ctx, tc.org, "", 0)
		if err != nil || len(events) == 0 || events[0].Links.ApplicationID != tc.want {
			t.Fatal(tc, events, err)
		}
	}
	if _, err := s.pool.Exec(ctx, `UPDATE saml_service_providers SET retired_at=now()`); err != nil {
		t.Fatal(err)
	}
	events, err := s.ManagementEvents(ctx, org.ID, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	// The owner can still inspect the registration after retirement.
	if len(events) < 2 || events[0].Links.ApplicationID != "" || events[1].Links.ApplicationID != sp.ID {
		t.Fatal("wrong-kind link or missing owner history", events)
	}
}
