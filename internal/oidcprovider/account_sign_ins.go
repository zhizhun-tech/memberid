package oidcprovider

import (
	"cmp"
	"crypto/hmac"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/authevent"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

const signInsPath = "/account/sign-ins"
const permissionsPath = "/account/permissions"

type signInGrant struct {
	ID, Name, APIAccess string
	Offline             bool
}
type memberSignIn struct {
	ID, Time                                  string
	Current, Here, Expired, SignedOut, CanEnd bool
	Apps                                      []signInGrant
}
type applicationApprovals struct {
	ClientID, Name string
	Permissions    []identity.PersonalConsent
}
type signInsView struct {
	accountNavigation
	Footer                     []config.FooterItem
	CSRF, Nonce, Login, Result string
	EndedCurrent, RevokedAll   bool
	Sessions                   []memberSignIn
	Activity                   identity.Page[identity.AccountActivity]
	ActivityUnavailable        bool
	OtherMembers               []identity.AccountSessionMember
	Applications               []applicationApprovals
	Continuing                 []identity.ContinuingReview
}

// PersonalConsents orders permissions by application name and client ID.
// Two applications with the same display name have independent approvals.
func groupApprovals(consents []identity.PersonalConsent) []applicationApprovals {
	var groups []applicationApprovals
	for _, consent := range consents {
		if len(groups) == 0 || groups[len(groups)-1].ClientID != consent.ClientID {
			groups = append(groups, applicationApprovals{ClientID: consent.ClientID, Name: consent.Name})
		}
		app := &groups[len(groups)-1]
		app.Permissions = append(app.Permissions, consent)
	}
	return groups
}

// A factor-level or another Member's grant prevents account-wide revocation
// of the underlying SSO session. Older sessions have no recorded origin. Once
// their browser cookie expires, exclusively owned grants prove what remains.
const memberCanEndSession = `(s.account_member_id=$1 OR
	(s.account_member_id IS NULL AND s.expires_at<=$3 AND EXISTS
	(SELECT 1 FROM oidc_grants g WHERE g.session_id=s.id AND g.member_id=$1 AND g.organization_id=$2)))
	AND NOT EXISTS (SELECT 1 FROM oidc_grants g WHERE g.session_id=s.id
	AND (g.member_id IS DISTINCT FROM $1 OR g.organization_id IS DISTINCT FROM $2))`

func (service *Service) memberSignIns(r *http.Request, member identity.Member, current string) ([]memberSignIn, error) {
	const query = `WITH owned AS (
		SELECT id FROM authentication_sessions WHERE account_member_id=$1 OR id=$4
		UNION SELECT session_id FROM oidc_grants WHERE member_id=$1 AND organization_id=$2
	)
	SELECT s.id,(s.verification->>'authenticatedAt')::timestamptz,s.expires_at<=$3,$1=ANY(s.browser_signed_out_members),
		coalesce((` + memberCanEndSession + `),false),g.id,g.client_id,coalesce(c.display_name,g.data->>'clientName',''),
		CASE WHEN g.data ? 'apiAccess' THEN g.data END,` + offlineGrant + `,
		coalesce(s.secret_hash=ANY($5),false) OR EXISTS (
			SELECT 1 FROM browser_sign_ins b WHERE b.session_id=s.id AND b.inventory_hash=ANY($6) AND b.expires_at>$3)
	FROM owned JOIN authentication_sessions s ON s.id=owned.id
	LEFT JOIN oidc_grants g ON g.session_id=s.id AND g.member_id=$1 AND g.organization_id=$2
		AND g.revoked_at IS NULL AND least(g.expires_at,g.absolute_expires_at)>$3
		AND (s.expires_at>$3 OR EXISTS (SELECT 1 FROM oidc_refresh_tokens t WHERE t.grant_id=g.id AND t.expires_at>$3))
	LEFT JOIN oidc_clients c ON c.client_id=g.client_id
	WHERE s.sign_in_order >= (SELECT sign_in_floor FROM members WHERE id=$1)
 AND s.revoked_at IS NULL AND s.absolute_expires_at>$3 AND (s.id=$4 OR (s.account_member_id=$1 AND s.expires_at>$3 AND NOT $1=ANY(s.browser_signed_out_members)) OR g.id IS NOT NULL)
	ORDER BY (s.id=$4) DESC,2 DESC,s.id,g.id`
	proof := service.browserProof(r)
	rows, err := service.store.Database().Query(r.Context(), query, identity.ParseKey[identity.Member](member.ID), identity.ParseKey[identity.Organization](member.OrganizationID), service.now(), identity.ParseRuntimeUUID(current), slices.Collect(maps.Keys(proof.direct)), slices.Collect(maps.Keys(proof.inventories)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sessions []memberSignIn
	for rows.Next() {
		var item memberSignIn
		var at time.Time
		var grantID *string
		var clientID, name string
		var access *signInAccess
		var offline bool
		if err := rows.Scan(&item.ID, &at, &item.Expired, &item.SignedOut, &item.CanEnd, &grantID, identity.ScanOptionalKey[identity.OIDCApplication](&clientID), &name, &access, &offline, &item.Here); err != nil {
			return nil, err
		}
		if len(sessions) == 0 || sessions[len(sessions)-1].ID != item.ID {
			item.Time, item.Current = at.UTC().Format("2006-01-02 15:04:05 UTC"), item.ID == current
			sessions = append(sessions, item)
		}
		if grantID != nil {
			last := &sessions[len(sessions)-1]
			last.Apps = append(last.Apps, signInGrant{ID: *grantID, Name: cmp.Or(name, clientID), APIAccess: access.summary(clientID), Offline: offline})
		}
	}
	for _, session := range sessions {
		slices.SortStableFunc(session.Apps, func(a, b signInGrant) int { return cmp.Compare(a.Name, b.Name) })
	}
	return sessions, rows.Err()
}

// Preserve the original audiences and scopes shown at issuance. The client ID
// comes from the grant's UUID column, independently of the stored snapshot.
type signInAccess struct {
	Audience   []string                `json:"audience"`
	Scopes     []string                `json:"scopes"`
	Delegation *identity.APIDelegation `json:"delegation"`
}

func (access *signInAccess) summary(clientID string) string {
	if access == nil {
		return ""
	}
	summary := clientID + " | " + strings.Join(access.Audience, ", ") + " | " + strings.Join(access.Scopes, " ")
	if d := access.Delegation; d != nil {
		summary += " | " + d.Source.ResourceURI + " acting on your behalf at " + d.Target.ResourceURI + " (" + strings.Join(d.TargetScopes, ", ") + ")"
	}
	return summary
}

func (service *Service) accountSignIns(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == permissionsPath && r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "Method not allowed", 405)
		return
	}
	fields := []string{"memberId"}
	decision := r.PostForm.Has("policyId")
	switch r.Method {
	case http.MethodGet:
		if r.URL.Path == permissionsPath {
			fields = append(fields, "policyId")
		} else {
			fields = append(fields, "after")
		}
	case http.MethodPost:
		if decision {
			fields = append(fields, "csrf", "policyId", "review", "decision", "deadline")
		} else {
			fields = append(fields, "csrf", "sessionId", "grantId", "revokeAll", "consentId")
		}
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed", 405)
		return
	}
	id := r.Form.Get("memberId")
	if !identity.ValidID(id, identity.MemberKind) || !accountFields(r, fields...) || r.Method == http.MethodPost && r.URL.RawQuery != "" {
		http.Error(w, "Invalid account request", 400)
		return
	}
	view := signInsView{Nonce: config.RandomSecret(), Footer: service.configuration.Footer.Items}
	view.Current = "activity"
	if r.URL.Path == permissionsPath || r.PostForm.Has("consentId") || decision {
		view.Current = "permissions"
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'nonce-"+view.Nonce+"'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	session, err := service.accountSession(r, service.store.Database(), false)
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, identity.ErrIneligible) || err == nil && session.memberID != id {
		view.Login = "/login?reauth=1"
		writeHTMLPageStatus(w, signInsPage, view, 401)
		return
	}
	if err != nil {
		http.Error(w, "Sign-ins temporarily unavailable", 503)
		return
	}
	member, binding, err := service.accountMember(r, session, id)
	if errors.Is(err, identity.ErrIneligible) {
		view.Login = "/login?reauth=1"
		writeHTMLPageStatus(w, signInsPage, view, 401)
		return
	}
	if err != nil {
		http.Error(w, "Member identity unavailable", 403)
		return
	}
	if !service.freshAccountSession(session) {
		view.Login = "/login/" + member.OrganizationID + "?reauth=1"
		writeHTMLPageStatus(w, signInsPage, view, 401)
		return
	}
	org, err := service.store.Organization(r.Context(), identity.ParseKey[identity.Organization](member.OrganizationID))
	if err != nil {
		http.Error(w, "Sign-ins temporarily unavailable", 503)
		return
	}
	view.MemberID, view.Name, view.OrgID, view.OrgName = member.ID, member.DisplayName, org.ID, org.DisplayName
	principal := identity.AccountPrincipal(session.id, member.ID, session.verified.Factor.ID, binding)
	if view.Current == "activity" {
		view.OtherMembers, err = service.store.OtherAccountSessionMembers(r.Context(), principal, org.ID)
		if err != nil {
			http.Error(w, "Sign-ins temporarily unavailable", 503)
			return
		}
	}
	view.CSRF = service.accountCSRF("account-sign-ins", r, session, id, binding)
	if r.Method == http.MethodGet {
		if view.Current == "permissions" {
			var consents []identity.PersonalConsent
			consents, err = service.store.PersonalConsents(r.Context(), principal, org.ID)
			view.Applications = groupApprovals(consents)
			if err == nil {
				view.Continuing, err = service.store.ContinuingReviews(r.Context(), principal, org.ID, r.Form.Get("policyId"))
			}
			if err == nil && r.Form.Has("policyId") && len(view.Continuing) == 0 {
				http.Error(w, "Delegation unavailable", 404)
				return
			}
		} else {
			// Bind the continuation to this browser, Member and sign-in.
			cursorTag := func(cursor string) string {
				return service.accountCSRF("activity/"+cursor, r, session, member.ID, binding)
			}
			var after string
			if r.Form.Has("after") {
				cursor, tag, _ := strings.Cut(r.Form.Get("after"), ".")
				if len(r.Form["after"]) != 1 || cursor == "" || !hmac.Equal([]byte(tag), []byte(cursorTag(cursor))) {
					http.Error(w, "Invalid activity page", 400)
					return
				}
				after = cursor
			}
			view.Sessions, err = service.memberSignIns(r, member, session.id)
			if err == nil {
				since := service.now().Add(-service.configuration.AuthenticationEventRetention())
				history, readErr := service.store.RecentActivity(r.Context(), principal, org.ID, since, after)
				if readErr != nil {
					view.ActivityUnavailable = true
				} else {
					if cursor := history.NextAfter; cursor != "" {
						history.NextAfter = cursor + "." + cursorTag(cursor)
					}
					view.Activity = history
				}
			}
		}
		if err != nil {
			http.Error(w, "Sign-ins temporarily unavailable", 503)
			return
		}
		writeHTMLPage(w, signInsPage, view)
		return
	}
	if !validLoginSubmission(r, service.configuration.Issuer, view.CSRF) {
		http.Error(w, "Invalid account submission", 403)
		return
	}
	if decision {
		var deadline *time.Time
		if date := r.PostForm.Get("deadline"); date != "" {
			t, parseErr := time.Parse(time.DateOnly, date)
			if parseErr != nil {
				http.Error(w, "Invalid deadline", 400)
				return
			}
			deadline = &t
		}
		err = service.store.DecideContinuingGrant(r.Context(), principal, org.ID, r.PostForm.Get("policyId"), r.PostForm.Get("review"), r.PostForm.Get("decision"), deadline)
		switch {
		case errors.Is(err, identity.ErrInvalid):
			http.Error(w, "Choose a valid decision and a future date.", 400)
		case errors.Is(err, identity.ErrConflict), errors.Is(err, identity.ErrForbidden), errors.Is(err, identity.ErrNotFound), errors.Is(err, identity.ErrIneligible):
			http.Error(w, "Delegation changed or unavailable. Review it again.", 403)
		case err != nil:
			http.Error(w, "Decision could not be confirmed. Reopen Application permissions.", 503)
		default:
			http.Redirect(w, r, permissionsPath+"?memberId="+id+"#continuing", http.StatusSeeOther)
		}
		return
	}
	if r.PostForm.Has("consentId") {
		target := r.PostForm.Get("consentId")
		if len(r.PostForm) != 3 || !validTokenID(target) {
			http.Error(w, "Invalid consent", 400)
			return
		}
		err := service.store.WithdrawOwnConsent(r.Context(), principal, org.ID, target)
		switch {
		case errors.Is(err, identity.ErrForbidden), errors.Is(err, identity.ErrIneligible), errors.Is(err, identity.ErrNotFound):
			http.Error(w, "Approval unavailable. Reopen Application permissions.", 403)
		case err != nil:
			http.Error(w, "Withdrawal could not be confirmed. Reopen Application permissions.", 503)
		default:
			view.Result = "Personal approval withdrawn on all devices. Independent organization approvals still apply."
			writeHTMLPage(w, signInsPage, view)
		}
		return
	}
	if r.PostForm.Has("revokeAll") {
		if len(r.PostForm) != 3 || r.PostForm.Get("revokeAll") != "confirm" {
			http.Error(w, "Invalid revocation confirmation", 400)
			return
		}
		err := service.store.RevokeOwnSignIns(r.Context(), principal, org.ID)
		event := authevent.Event{EventID: authevent.NewID(), OccurredAt: service.now().UTC(), Type: "session.revoke", Trigger: "memberRequest", MemberID: id, OrganizationID: org.ID,
			Actor: authevent.Actor{Kind: "member", ID: id}, RequestID: authevent.FromContext(r.Context()).RequestID}
		service.events.Offer(operationResult(event, err, false))
		switch {
		case errors.Is(err, identity.ErrForbidden), errors.Is(err, identity.ErrIneligible), errors.Is(err, identity.ErrNotFound):
			http.Error(w, "Sign in again before revoking access.", 403)
		case err != nil:
			http.Error(w, "Revocation could not be confirmed. Reopen My sign-ins.", 503)
		default:
			// Preserve the cookie for independent Members sharing this sign-in.
			view.RevokedAll = true
			view.Result = "Revoked all sign-ins and app grants for this Member."
			writeHTMLPage(w, signInsPage, view)
		}
		return
	}
	target, grantID := r.PostForm.Get("sessionId"), r.PostForm.Get("grantId")
	if !validTokenID(target) || r.PostForm.Has("grantId") && !validTokenID(grantID) {
		http.Error(w, "Invalid sign-in or grant", 400)
		return
	}
	appName, err := service.revokeAccountSignIn(r, member, binding, session, target, grantID)
	switch {
	case errors.Is(err, identity.ErrForbidden), errors.Is(err, identity.ErrIneligible), errors.Is(err, identity.ErrNotFound), errors.Is(err, pgx.ErrNoRows):
		http.Error(w, "Sign-in or grant unavailable. Reopen My sign-ins.", 403)
	case err != nil:
		http.Error(w, "Sign-ins temporarily unavailable", 503)
	default:
		if grantID != "" {
			view.Result = "Revoked the app grant for " + appName + ". Other grants are unaffected."
		} else {
			view.Result = "Ended the selected sign-in and its app grants."
		}
		view.EndedCurrent = target == session.id && grantID == ""
		if view.EndedCurrent {
			service.forgetSignIn(w, r, service.selection(r).hash)
			view.OtherMembers = nil
		}
		writeHTMLPage(w, signInsPage, view)
	}
}

func (service *Service) revokeAccountSignIn(r *http.Request, member identity.Member, binding string, actor accountSession, target, grantID string) (string, error) {
	ctx := r.Context()
	var effects sessionGrantEffects
	event := authevent.Event{EventID: authevent.NewID(), Type: "session.revoke", Trigger: "memberRequest", MemberID: member.ID, OrganizationID: member.OrganizationID,
		Actor: authevent.Actor{Kind: "member", ID: member.ID}, RequestID: authevent.FromContext(ctx).RequestID, SessionID: target}
	err := pgx.BeginFunc(ctx, service.store.Database(), func(tx pgx.Tx) error {
		// Match issuance's session-before-grant order. Two devices ending one
		// another's sign-ins take their session locks in the same order.
		if _, err := tx.Exec(ctx, "SELECT id FROM authentication_sessions WHERE id IN ($1,$2) ORDER BY id FOR UPDATE", identity.ParseRuntimeUUID(actor.id), identity.ParseRuntimeUUID(target)); err != nil {
			return err
		}
		current, err := service.accountSession(r, tx, false)
		if err != nil {
			return err
		}
		if current.id != actor.id || current.memberID != member.ID || !service.freshAccountSession(current) {
			return identity.ErrForbidden
		}
		if _, err := tx.Exec(ctx, "SELECT id FROM organizations WHERE id=$1 FOR SHARE", identity.ParseKey[identity.Organization](member.OrganizationID)); err != nil {
			return err
		}
		if err := identity.CheckMemberSignIn(ctx, tx, member.ID, current.id); err != nil {
			return err
		}
		evidence, err := identity.MemberEvidence(ctx, tx, current.verified.Factor.ID, member.ID, member.OrganizationID)
		if err != nil {
			return err
		}
		if evidence != binding {
			return identity.ErrForbidden
		}
		now := service.now()
		if grantID != "" {
			var data []byte
			err := tx.QueryRow(ctx, `UPDATE oidc_grants SET revoked_at=$5 WHERE id=$1 AND session_id=$2
				AND member_id=$3 AND organization_id=$4 AND revoked_at IS NULL RETURNING data`,
				identity.ParseRuntimeUUID(grantID), identity.ParseRuntimeUUID(target), identity.ParseKey[identity.Member](member.ID), identity.ParseKey[identity.Organization](member.OrganizationID), now).Scan(&data)
			if err == nil {
				event = revokedGrantEvent(ctx, grantID, data, event.Actor, event.Trigger)
			}
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE authentication_sessions s SET revoked_at=$3
			WHERE s.id=$4 AND s.revoked_at IS NULL AND (`+memberCanEndSession+`)`, identity.ParseKey[identity.Member](member.ID), identity.ParseKey[identity.Organization](member.OrganizationID), now, identity.ParseRuntimeUUID(target))
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return identity.ErrForbidden
		}
		return effects.revoke(ctx, tx, target, now, event, explicitRevocation)
	})
	if err == nil {
		event.OccurredAt, event.Outcome = service.now().UTC(), "succeeded"
		service.events.Offer(event)
		effects.record(service.events, event.OccurredAt)
	}
	appName := event.ClientName
	if appName == "" {
		appName = event.ClientID
	}
	return appName, err
}
