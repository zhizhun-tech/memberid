package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"

	"github.com/jackc/pgx/v5"
)

type APIScopeSelection struct {
	Scope     string   `json:"scope"`
	Mode      string   `json:"mode"`
	MemberIDs []string `json:"memberIds"`
	GroupIDs  []string `json:"groupIds"`
}

// Keep the management endpoint's exact, unique field names inside the
// nested arrays too. In particular a second mode must not open a list.
func decodeAccessFields(raw []byte, fields map[string]any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return ErrInvalid
	}
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		var value json.RawMessage
		if err != nil || !ok || fields[name] == nil || d.Decode(&value) != nil ||
			string(value) == "null" || json.Unmarshal(value, fields[name]) != nil {
			return ErrInvalid
		}
		delete(fields, name)
	}
	return nil
}

func (d *APIDecision) UnmarshalJSON(raw []byte) error {
	return decodeAccessFields(raw, map[string]any{
		"authority": &d.Authority, "scopes": &d.Scopes, "preauthorized": &d.Preauthorized, "offlineConsent": &d.OfflineConsent, "selections": &d.Selections, "useDefaults": &d.UseDefaults,
	})
}

func (s *APIScopeSelection) UnmarshalJSON(raw []byte) error {
	return decodeAccessFields(raw, map[string]any{
		"scope": &s.Scope, "mode": &s.Mode, "memberIds": &s.MemberIDs, "groupIds": &s.GroupIDs,
	})
}

func (d APIDecision) selection(name string) APIScopeSelection {
	for _, s := range d.Selections {
		if s.Scope == name {
			return s
		}
	}
	return APIScopeSelection{}
}

func sameScopeSelection(a, b APIScopeSelection) bool {
	return a.Scope == b.Scope && a.Mode == b.Mode && slices.Equal(a.MemberIDs, b.MemberIDs) && slices.Equal(a.GroupIDs, b.GroupIDs)
}

// Read only current approvals for the acting consumer. A missing row on an
// existing approval means the unrestricted policy carried over from schema 57.
func (p *apiPolicy) reviewSelections(ctx context.Context, tx pgx.Tx) (APIAccessReview, error) {
	view, err := p.review()
	if err != nil || currentFormat == source52 {
		return view, err
	}
	d := &view.Decisions[len(view.Decisions)-1]
	if d.Authority != "consumer" || len(d.Scopes) == 0 {
		return view, nil
	}
	rows, err := tx.Query(ctx, `SELECT local_name,coalesce(p.revision::text,''),coalesce(p.selected,false),
 coalesce((SELECT jsonb_agg(jsonb_build_object('id',m.id,'displayName',m.display_name) ORDER BY m.id)
   FROM oauth_api_scope_members a JOIN members m ON m.organization_id=a.organization_id AND m.id=a.member_id
   WHERE a.organization_id=$1 AND a.client_id=$2 AND a.resource_id=$3 AND a.scope=local_name),'[]'),
 coalesce((SELECT jsonb_agg(jsonb_build_object('id',g.id,'displayName',g.display_name) ORDER BY g.id)
   FROM oauth_api_scope_groups a JOIN member_groups g ON g.organization_id=a.organization_id AND g.id=a.group_id
   WHERE a.organization_id=$1 AND a.client_id=$2 AND a.resource_id=$3 AND a.scope=local_name),'[]')
 FROM unnest($4::text[]) AS requested(local_name) LEFT JOIN oauth_api_scope_policies p
 ON p.organization_id=$1 AND p.client_id=$2 AND p.resource_id=$3 AND p.scope=local_name ORDER BY local_name`,
		p.consumerID, p.applicationID, p.apiID, d.Scopes)
	if err != nil {
		return APIAccessReview{}, err
	}
	defer rows.Close()
	revisions := map[string]string{}
	view.SelectionNames = map[string]string{}
	for rows.Next() {
		var scope, revision string
		var selected bool
		var members, groups []AdmissionEntry
		if err := rows.Scan(&scope, &revision, &selected, &members, &groups); err != nil {
			return APIAccessReview{}, err
		}
		mode := "all"
		if selected {
			mode = "selected"
		}
		d.Selections = append(d.Selections, APIScopeSelection{scope, mode, entryIDs(members), entryIDs(groups)})
		revisions[scope] = revision
		for _, e := range append(members, groups...) {
			view.SelectionNames[e.ID] = e.DisplayName
		}
	}
	view.Review = reviewKey("access selections", view.Review, revisions)
	return view, rows.Err()
}

type apiDecisionEdit struct{ before, next APIDecision }

// Use the same approval ceilings and stale-write checks for preview and save.
// Coincident authorities can approve together, in upstream order.
func (p *apiPolicy) prepareDecisions(ctx context.Context, tx pgx.Tx, in APIAccessChange) ([]apiDecisionEdit, error) {
	if in.ExpectedReview == "" || len(in.Decisions) == 0 || len(in.Decisions) > 3 {
		return nil, ErrInvalid
	}
	view, err := p.reviewSelections(ctx, tx)
	if err != nil {
		return nil, err
	}
	if in.ExpectedReview != view.Review {
		return nil, ErrConflict
	}
	p.Review = view.Review
	var edits []apiDecisionEdit
	offered, selected := p.offered(), p.client.current(p.clientKey())
	pending := in.Decisions
	for _, before := range view.Decisions {
		if len(pending) == 0 || pending[0].Authority != before.Authority {
			continue
		}
		next := pending[0]
		pending = pending[1:]
		if next.OfflineConsent && (!p.OfflineEligible || !next.Preauthorized) || next.Scopes == nil || next.Preauthorized && (next.Authority != "consumer" || len(next.Scopes) == 0) ||
			next.Selections != nil && next.Authority != "consumer" {
			return nil, ErrInvalid
		}
		slices.Sort(next.Scopes)
		if next.UseDefaults && (next.Authority != "resource" || !slices.Equal(next.Scopes, p.defaultOffers())) {
			return nil, ErrInvalid
		}
		for i, name := range next.Scopes {
			if i > 0 && name == next.Scopes[i-1] ||
				!slices.ContainsFunc(p.Available, func(s APIScope) bool { return s.Name == name }) ||
				next.Authority != "resource" && !slices.Contains(offered, name) ||
				currentFormat == source52 && next.Authority == "consumer" && !slices.Contains(selected, name) && !slices.Contains(before.Scopes, name) {
				return nil, ErrInvalid
			}
		}
		switch next.Authority {
		case "resource":
			offered = next.Scopes
		case "client":
			selected = next.Scopes
		case "consumer":
			if currentFormat != source52 {
				if err := next.completeSelections(ctx, tx, *p.consumerID, before); err != nil {
					return nil, err
				}
			}
		}
		// During suspension only withdrawals are available. Keep the
		// selections of any permissions that remain approved.
		if (!p.resourceEnabled || p.applicationPaused) && (next.Preauthorized && !before.Preauthorized || next.OfflineConsent && !before.OfflineConsent ||
			p.applicationPaused && next.UseDefaults && !before.UseDefaults ||
			slices.ContainsFunc(next.Scopes, func(name string) bool { return !slices.Contains(before.Scopes, name) }) ||
			slices.ContainsFunc(next.Selections, func(s APIScopeSelection) bool { return !sameScopeSelection(s, before.selection(s.Scope)) })) {
			return nil, ErrConflict
		}
		edits = append(edits, apiDecisionEdit{before, next})
	}
	if len(pending) != 0 {
		return nil, ErrForbidden
	}
	return edits, nil
}

func (d *APIDecision) completeSelections(ctx context.Context, tx pgx.Tx, org OrganizationID, before APIDecision) error {
	changes := map[string]APIScopeSelection{}
	var members, groups []string
	for _, s := range d.Selections {
		if !slices.Contains(d.Scopes, s.Scope) || changes[s.Scope].Scope != "" {
			return ErrInvalid
		}
		switch s.Mode {
		case "all":
			if len(s.MemberIDs)+len(s.GroupIDs) != 0 {
				return ErrInvalid
			}
			s.MemberIDs, s.GroupIDs = []string{}, []string{}
		case "selected":
			if !validSelection[Member](s.MemberIDs) || !validSelection[MemberGroup](s.GroupIDs) {
				return ErrInvalid
			}
			members = append(members, s.MemberIDs...)
			groups = append(groups, s.GroupIDs...)
		default:
			return ErrInvalid
		}
		changes[s.Scope] = s
	}
	d.Selections = nil
	for _, name := range d.Scopes {
		s, ok := changes[name]
		if !ok {
			s = before.selection(name)
			if s.Scope == "" {
				return ErrInvalid
			}
		}
		d.Selections = append(d.Selections, s)
	}
	if len(members)+len(groups) == 0 {
		return nil
	}
	var valid bool
	err := tx.QueryRow(ctx, `SELECT
 NOT EXISTS(SELECT unnest($2::uuid[]) EXCEPT SELECT id FROM members WHERE organization_id=$1 AND id=ANY($2) AND NOT external_departure)
 AND NOT EXISTS(SELECT unnest($3::uuid[]) EXCEPT SELECT id FROM member_groups WHERE organization_id=$1 AND id=ANY($3))`,
		org, ParseKeys[Member](members), ParseKeys[MemberGroup](groups)).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return ErrNotFound
	}
	return nil
}

type APIScopeMatch struct {
	Scope    string   `json:"scope"`
	Mode     string   `json:"mode"`
	Direct   bool     `json:"direct"`
	GroupIDs []string `json:"groupIds"`
	Eligible bool     `json:"eligible"`
}
type APIScopePreview struct {
	Blocked  bool            `json:"blocked"`
	Admitted bool            `json:"admitted"`
	Before   []APIScopeMatch `json:"before"`
	After    []APIScopeMatch `json:"after"`
}

func (d APIDecision) matches(member string, groups []string, allowed bool) []APIScopeMatch {
	matches := make([]APIScopeMatch, 0, len(d.Selections))
	for _, s := range d.Selections {
		m := APIScopeMatch{Scope: s.Scope, Mode: s.Mode, Direct: slices.Contains(s.MemberIDs, member), GroupIDs: []string{}}
		for _, id := range s.GroupIDs {
			if slices.Contains(groups, id) {
				m.GroupIDs = append(m.GroupIDs, id)
			}
		}
		m.Eligible = allowed && (s.Mode == "all" || m.Direct || len(m.GroupIDs) > 0)
		matches = append(matches, m)
	}
	return matches
}

// Preview a new authorization for one Member, conditional on sign-in and
// consent. Intervening losses on older grants cannot be undone by this edit.
func (service *ManagementService) PreviewAPIAccess(ctx context.Context, principal Principal, org, clientID, resourceID, memberID string, in APIAccessChange) (APIScopePreview, error) {
	var preview APIScopePreview
	if principal.kind != memberPrincipal {
		return preview, ErrForbidden
	}
	member := ParseKey[Member](memberID)
	if !member.Valid() {
		return preview, ErrInvalid
	}
	err := pgx.BeginTxFunc(ctx, service.store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := authorizeAll(ctx, tx, principal, apiAccessResource.require(actionGet, org, clientID, resourceID),
			membersResource.require(actionList, org), groupsResource.require(actionList, org)); err != nil {
			return err
		}
		p, err := readReviewPolicy(ctx, tx, org, clientID, resourceID)
		if err != nil {
			return err
		}
		edits, err := p.prepareDecisions(ctx, tx, in)
		if err != nil {
			return err
		}
		consumer := edits[len(edits)-1]
		if consumer.next.Authority != "consumer" {
			return ErrForbidden
		}
		var groups []string
		if err := tx.QueryRow(ctx, `SELECT manual_block OR external_departure,
 NOT EXISTS (SELECT FROM member_admissions WHERE organization_id=$1 AND client_id=$2 AND selected)
 OR EXISTS (SELECT FROM admission_paths WHERE organization_id=$1 AND client_id=$2 AND member_id=$3),
 ARRAY(SELECT group_id::text FROM member_group_memberships WHERE organization_id=$1 AND member_id=$3)
 FROM members WHERE organization_id=$1 AND id=$3`, p.consumerID, p.applicationID, member).Scan(&preview.Blocked, &preview.Admitted, &groups); err != nil {
			return storageError(err)
		}
		allowed := !p.applicationPaused && p.resourceEnabled && preview.Admitted && !preview.Blocked
		preview.Before = consumer.before.matches(memberID, groups, allowed)
		preview.After = consumer.next.matches(memberID, groups, allowed)
		return nil
	})
	return preview, err
}
