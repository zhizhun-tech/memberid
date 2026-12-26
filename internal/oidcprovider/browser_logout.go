package oidcprovider

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

type logoutImpact struct {
	Title, Action, Method, Account, Time string
	SignIns                              int
	Members                              []logoutMember
	Grants                               []logoutGrants
	Scoped                               bool
}

type logoutMember struct{ Name, MemberID, OrgID, Alternatives string }
type logoutGrants struct {
	App, ClientID, Member string
	Offline               bool
	Count                 int
}

// A sealed review identifies the exact sign-ins presented by this browser.
// A later login changes the digest and needs a new review.
type logoutScope struct {
	MemberID string `json:"memberId,omitempty"`
	FactorID string `json:"factorId,omitempty"`
	Digest   string `json:"digest"`
}

func (service *Service) logoutTargets(r *http.Request, scope logoutScope) ([]browserSignIn, string, error) {
	sessions, err := service.browserSignIns(r)
	if err != nil {
		return nil, "", err
	}
	var targets []browserSignIn
	var hashes []string
	for _, s := range sessions {
		if scope.FactorID != "" && s.verified.Factor.ID != scope.FactorID {
			continue
		}
		if scope.MemberID != "" {
			members, err := service.store.SessionMembers(r.Context(), s.verified.Factor.ID, s.id)
			if err != nil {
				return nil, "", err
			}
			if !slices.ContainsFunc(members, func(m identity.Member) bool { return m.ID == scope.MemberID }) {
				continue
			}
		}
		targets = append(targets, s)
		hashes = append(hashes, s.hash)
	}
	slices.Sort(hashes)
	return targets, config.SecretHash(strings.Join(hashes, ":")), nil
}

func (service *Service) reviewBrowserLogout(w http.ResponseWriter, r *http.Request, scope logoutScope) {
	targets, digest, err := service.logoutTargets(r, scope)
	if err != nil {
		service.logoutFeedback(w, 503, "Sign-out temporarily unavailable")
		return
	}
	if len(targets) == 0 {
		service.logoutFeedback(w, 403, "This sign-in is no longer available.")
		return
	}
	scope.Digest = digest
	confirmation := logoutConfirmation{Scope: &scope, FromChooser: true, RedirectURI: "/login"}
	service.renderLogoutReview(w, r, confirmation, targets, "")
}

func (service *Service) confirmBrowserLogout(w http.ResponseWriter, r *http.Request, scope logoutScope) {
	targets, digest, err := service.logoutTargets(r, scope)
	if err != nil {
		service.logoutFeedback(w, 503, "Sign-out temporarily unavailable")
		return
	}
	if len(targets) == 0 || !sameSecret(scope.Digest, digest) {
		service.logoutFeedback(w, 403, "The signed-in accounts changed. Review sign-out again.")
		return
	}
	if err := service.storage.endBrowserSessions(r.Context(), targets, scope.MemberID); err != nil {
		service.logoutFeedback(w, 503, "Sign-out could not be confirmed. Reopen the account list.")
		return
	}
	selected := service.selection(r)
	proof := service.browserProof(r)
	for _, s := range targets {
		if scope.MemberID == "" {
			if secret := proof.direct[s.hash]; secret != "" && service.cookieValue(r, signInSlot(secret)) == secret {
				service.cookie(w, signInSlot(secret), "", -time.Second)
			}
		}
		if selected.hash != s.hash {
			continue
		}
		active := selected.memberID
		if active == "" {
			active = s.memberID
		}
		if scope.MemberID == "" || scope.MemberID == active {
			service.cookie(w, "session", "", -time.Second)
		}
	}
	if scope.MemberID == "" && scope.FactorID == "" {
		for _, value := range proof.inventories {
			service.cookie(w, inventorySlot(value), "", -time.Second)
		}
	}
	http.Redirect(w, r, "/login#signed-out", http.StatusFound)
}

// Application-specific reviews keep the same organization boundary as the chooser.
func (service *Service) logoutImpact(r *http.Request, targets []browserSignIn, org string, scope *logoutScope) (*logoutImpact, error) {
	selected := targets[0]
	method, account, err := service.signInLabel(r, selected.verified)
	if err != nil {
		return nil, err
	}
	impact := &logoutImpact{
		Title: "End this sign-in?", Action: "Sign out", SignIns: len(targets), Scoped: org != "",
		Method: method, Account: account, Time: selected.verified.AuthenticatedAt.UTC().Format("2006-01-02 15:04:05 UTC"),
	}
	if scope != nil && scope.FactorID != "" {
		impact.Title, impact.Action = "Sign out this method?", "Sign out method"
		if len(targets) > 1 {
			impact.Time = ""
		}
	}
	memberID := ""
	if scope != nil && scope.FactorID == "" {
		memberID = scope.MemberID
		impact.Title, impact.Action = "Sign out all accounts?", "Sign out all accounts"
		impact.Method = "All accounts in this browser"
		if memberID != "" {
			impact.Title, impact.Action = "Sign out of this account?", "Sign out of this account"
			impact.Method = "This account in this browser"
		}
		impact.Account = ""
		impact.Time = ""
	}
	ids := make([]pgtype.UUID, 0, len(targets))
	ending := map[string]bool{}
	for _, s := range targets {
		ids = append(ids, identity.ParseRuntimeUUID(s.id))
		ending[s.id] = true
	}
	sessions, err := service.browserSignIns(r)
	if err != nil {
		return nil, err
	}
	labels := map[string]string{}
	alternatives := map[string][]string{}
	var affected []identity.Member
	for _, session := range sessions {
		members, err := service.store.SessionMembers(r.Context(), session.verified.Factor.ID, session.id)
		if err != nil {
			return nil, err
		}
		for _, m := range members {
			if org != "" && m.OrganizationID != org || memberID != "" && m.ID != memberID {
				continue
			}
			if !ending[session.id] {
				label, _, err := service.signInLabel(r, session.verified)
				if err != nil {
					return nil, err
				}
				if !slices.Contains(alternatives[m.ID], label) {
					alternatives[m.ID] = append(alternatives[m.ID], label)
				}
				continue
			}
			if _, ok := labels[m.ID]; ok {
				continue
			}
			organization, err := service.store.Organization(r.Context(), identity.ParseKey[identity.Organization](m.OrganizationID))
			if err != nil {
				return nil, err
			}
			labels[m.ID] = organization.DisplayName + " — " + m.DisplayName
			affected = append(affected, m)
		}
	}
	for _, m := range affected {
		impact.Members = append(impact.Members, logoutMember{Name: labels[m.ID], MemberID: m.ID, OrgID: m.OrganizationID, Alternatives: strings.Join(alternatives[m.ID], ", ")})
	}
	rows, err := service.store.Database().Query(r.Context(), `SELECT coalesce(c.display_name,g.data->>'clientName',''),
  g.client_id,g.member_id,`+offlineGrant+`,count(*)
  FROM oidc_grants g LEFT JOIN oidc_clients c ON c.client_id=g.client_id
  WHERE g.session_id=ANY($1) AND ($4::uuid IS NULL OR g.member_id=$4) AND g.revoked_at IS NULL AND least(g.expires_at,g.absolute_expires_at)>$2
  AND ($3::uuid IS NULL OR g.organization_id=$3)
  GROUP BY 1,2,3,4 ORDER BY 1,2,3,4`, ids, service.now(), identity.OptionalKey[identity.Organization](org), identity.OptionalKey[identity.Member](memberID))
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

func (service *Service) forgetSignIn(w http.ResponseWriter, r *http.Request, hash string) {
	if secret := service.browserProof(r).direct[hash]; secret != "" && service.cookieValue(r, signInSlot(secret)) == secret {
		service.cookie(w, signInSlot(secret), "", -time.Second)
	}
	if hash == service.selection(r).hash {
		service.cookie(w, "session", "", -time.Second)
	}
}
