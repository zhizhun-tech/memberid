package oidcprovider

import (
	"net/http"
	"strings"
	"time"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

type logoutImpact struct {
	Method, Account, Time string
	Members               []logoutMember
	Grants                []logoutGrants
	Scoped                bool
}

type logoutMember struct{ Name, Alternatives string }
type logoutGrants struct {
	App, ClientID, Member string
	Offline               bool
	Count                 int
}

// Resolve effects exclusively from a live session held by this browser.
// Application-specific reviews keep the same organization boundary as the chooser.
func (service *Service) logoutImpact(r *http.Request, selected browserSignIn, org string) (*logoutImpact, error) {
	method, account, err := service.signInLabel(r, selected.verified)
	if err != nil {
		return nil, err
	}
	impact := &logoutImpact{Method: method, Account: account, Time: selected.verified.AuthenticatedAt.UTC().Format("2006-01-02 15:04:05 UTC"), Scoped: org != ""}
	sessions, err := service.browserSignIns(r)
	if err != nil {
		return nil, err
	}
	alternatives := map[string][]string{}
	for _, session := range sessions {
		if session.id == selected.id {
			continue
		}
		members, err := service.store.SessionMembers(r.Context(), session.verified.Factor.ID, session.id)
		if err != nil {
			return nil, err
		}
		label, _, err := service.signInLabel(r, session.verified)
		if err != nil {
			return nil, err
		}
		for _, m := range members {
			alternatives[m.ID] = append(alternatives[m.ID], label)
		}
	}
	members, err := service.store.SessionMembers(r.Context(), selected.verified.Factor.ID, selected.id)
	if err != nil {
		return nil, err
	}
	labels := map[string]string{}
	for _, m := range members {
		if org != "" && m.OrganizationID != org {
			continue
		}
		organization, err := service.store.Organization(r.Context(), identity.ParseKey[identity.Organization](m.OrganizationID))
		if err != nil {
			return nil, err
		}
		labels[m.ID] = organization.DisplayName + " — " + m.DisplayName
		impact.Members = append(impact.Members, logoutMember{labels[m.ID], strings.Join(alternatives[m.ID], ", ")})
	}
	rows, err := service.store.Database().Query(r.Context(), `SELECT coalesce(c.display_name,g.data->>'clientName',''),
  g.client_id,g.member_id,`+offlineGrant+`,count(*)
  FROM oidc_grants g LEFT JOIN oidc_clients c ON c.client_id=g.client_id
  WHERE g.session_id=$1 AND g.revoked_at IS NULL AND least(g.expires_at,g.absolute_expires_at)>$2
  AND ($3::uuid IS NULL OR g.organization_id=$3)
  GROUP BY 1,2,3,4 ORDER BY 1,2,3,4`, identity.ParseRuntimeUUID(selected.id), service.now(), identity.OptionalKey[identity.Organization](org))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var group logoutGrants
		var member string
		var client identity.ApplicationID
		if err := rows.Scan(&group.App, &client, identity.ScanOptionalKey[identity.Member](&member), &group.Offline, &group.Count); err != nil {
			return nil, err
		}
		group.ClientID = client.String()
		if group.App == "" {
			group.App = group.ClientID
		}
		group.Member = labels[member]
		impact.Grants = append(impact.Grants, group)
	}
	return impact, rows.Err()
}

func (service *Service) forgetSignIn(w http.ResponseWriter, r *http.Request, secret string) {
	if secret != "" {
		service.cookie(w, signInSlot(secret), "", -time.Second)
	}
	if secret == service.cookieValue(r, "session") {
		service.cookie(w, "session", "", -time.Second)
	}
}
