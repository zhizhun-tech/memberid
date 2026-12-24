package identity

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Each use can be approved and withdrawn independently. Keep the last
// decision (including a withdrawal) in the review to reject stale forms.
type ContinuingGrant struct {
	ID                     string
	GrantedAt              time.Time
	ExpiresAt, WithdrawnAt *time.Time
	Eligibility            int64
	lastWithdrawal         *time.Time
}

type ContinuingChoice struct {
	Permission                     APIScope
	Presentation, Review, Deadline string
	Granted                        bool
	current                        ContinuingGrant
}

type ContinuingReview struct {
	Policy  ContinuingPolicy
	Choices []ContinuingChoice
}

func continuingEligibility(ctx context.Context, db queryer, org, member string) (int64, error) {
	var revision int64
	err := db.QueryRow(ctx, "SELECT m.eligibility_revision"+eligibleBindings+" AND m.id=$1 AND m.organization_id=$2 LIMIT 1",
		ParseKey[Member](member), ParseKey[Organization](org)).Scan(&revision)
	return revision, storageError(err)
}

func continuingChoices(ctx context.Context, db pgx.Tx, d ContinuingPolicy, member string, revision int64, now time.Time) ([]ContinuingChoice, error) {
	rows, err := db.Query(ctx, `SELECT DISTINCT ON (scope_id,presentation) scope_id::text,presentation,id::text,
 granted_at,expires_at,withdrawn_at,eligibility_revision,
 max(withdrawn_at) OVER(PARTITION BY scope_id,presentation) FROM continuing_grants
 WHERE member_id=$1 AND policy_id=$2 ORDER BY scope_id,presentation,withdrawn_at DESC,granted_at DESC`, ParseKey[Member](member), ParseKey[ContinuingPolicy](d.ID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	latest := map[[2]string]ContinuingGrant{}
	for rows.Next() {
		var k [2]string
		var g ContinuingGrant
		if err := rows.Scan(&k[0], &k[1], &g.ID, &g.GrantedAt, &g.ExpiresAt, &g.WithdrawnAt, &g.Eligibility, &g.lastWithdrawal); err != nil {
			return nil, err
		}
		latest[k] = g
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []ContinuingChoice
	for _, s := range d.Scopes {
		for _, use := range d.Presentations {
			g := latest[[2]string{s.ID, use}]
			if d.MaxDays > 0 && g.ID != "" {
				limit := g.GrantedAt.Add(time.Duration(d.MaxDays) * 24 * time.Hour)
				if g.ExpiresAt == nil || limit.Before(*g.ExpiresAt) {
					g.ExpiresAt = &limit
				}
			}
			granted := g.ID != "" && g.WithdrawnAt == nil && g.Eligibility == revision && (g.ExpiresAt == nil || now.Before(*g.ExpiresAt))
			if !granted && !d.Active {
				continue
			}
			item := ContinuingChoice{Permission: s, Presentation: use, Granted: granted, current: g}
			if granted && g.ExpiresAt != nil {
				item.Deadline = g.ExpiresAt.UTC().Format(time.RFC3339)
			}
			out = append(out, item)
		}
	}
	return out, nil
}

// Only the account UI needs a stale-form check. Bind it to this decision
// and the displayed policy without invalidating forms for unrelated uses.
func (item ContinuingChoice) review(member string, revision int64, d ContinuingPolicy) string {
	return reviewKey("continuing consent", member, revision, d, item.Permission, item.Presentation, item.current, item.Granted)
}

func (store *Store) ContinuingReviews(ctx context.Context, p Principal, org, policy string) ([]ContinuingReview, error) {
	if p.kind != accountPrincipal {
		return nil, ErrForbidden
	}
	var reviews []ContinuingReview
	err := pgx.BeginTxFunc(ctx, store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		member := p.memberID.String()
		if err := authorizeAll(ctx, tx, p, memberConsentResource.require(actionList, org, member)); err != nil {
			return err
		}
		ids, err := continuingIDs(ctx, tx, org, false)
		if err != nil {
			return err
		}
		revision, err := continuingEligibility(ctx, tx, org, member)
		if err != nil {
			return err
		}
		for _, id := range ids {
			if policy != "" && policy != id {
				continue
			}
			d, err := readContinuingPolicy(ctx, tx, id)
			if err != nil {
				return err
			}
			choices, err := continuingChoices(ctx, tx, d, member, revision, time.Now())
			if err != nil {
				return err
			}
			if len(choices) > 0 {
				for i := range choices {
					choices[i].Review = choices[i].review(member, revision, d)
				}
				reviews = append(reviews, ContinuingReview{d, choices})
			}
		}
		return nil
	})
	return reviews, err
}

func (store *Store) DecideContinuingGrant(ctx context.Context, p Principal, org, policy, review, operation string, deadline *time.Time) error {
	if !ParseKey[ContinuingPolicy](policy).Valid() || review == "" {
		return ErrInvalid
	}
	return store.changeAccountAccess(ctx, p, org, memberConsentResource, actionUpdate, nil, func(tx pgx.Tx) error {
		d, err := readContinuingPolicy(ctx, tx, policy)
		if err != nil {
			return err
		}
		if d.OrganizationID != org || d.Withdrawn {
			return ErrIneligible
		}
		member := p.memberID.String()
		revision, err := continuingEligibility(ctx, tx, org, member)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		choices, err := continuingChoices(ctx, tx, d, member, revision, now)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(choices, func(c ContinuingChoice) bool { return c.review(member, revision, d) == review })
		if i < 0 {
			return ErrConflict
		}
		choice := choices[i]
		prior := choice.current
		if operation == "approve" {
			if !d.Active || choice.Granted || deadline != nil && !deadline.After(now) {
				return ErrInvalid
			}
		} else if operation != "withdraw" || !choice.Granted || deadline != nil {
			return ErrInvalid
		}
		if prior.ID != "" && prior.WithdrawnAt == nil {
			if _, err := tx.Exec(ctx, "UPDATE continuing_grants SET withdrawn_at=$2 WHERE id=$1", ParseKey[ContinuingGrant](prior.ID), now); err != nil {
				return err
			}
		}
		id := prior.ID
		if operation == "approve" {
			err := tx.QueryRow(ctx, `INSERT INTO continuing_grants(policy_id,member_id,eligibility_revision,scope_id,presentation,granted_at,expires_at)
 VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id::text`, ParseKey[ContinuingPolicy](policy), p.memberID, revision, ParseKey[APIScope](choice.Permission.ID), choice.Presentation, now, deadline).Scan(&id)
			if err != nil {
				return err
			}
		}
		evidence := d.audit()
		evidence["decisionId"], evidence["scopeId"], evidence["presentation"], evidence["expiresAt"] = id, choice.Permission.ID, choice.Presentation, deadline
		return managementEvent(ctx, tx, p, org, member, "member.consent.continuing."+operation, evidence, nil)
	})
}

var (
	ErrContinuingTarget = errors.New("different continuing delegation target")
	ErrContinuingScope  = errors.New("invalid continuing delegation scope")
)

type ContinuingAuthorization struct {
	Subject   ServiceSubject
	Version   string
	Decisions []string
	Deadline  time.Time
}

// AuthorizeContinuing is shared by issuance under the service-use lock and
// online checks in a consistent snapshot. Only issuance supplies assertion time.
func AuthorizeContinuing(ctx context.Context, tx pgx.Tx, policy, client, member, resource, use string, scopes []string, now time.Time, issued int64) (ContinuingAuthorization, error) {
	var out ContinuingAuthorization
	d, err := readContinuingPolicy(ctx, tx, policy)
	if err != nil {
		return out, err
	}
	if !d.Active || d.ClientID != client || !slices.Contains(d.Presentations, use) {
		return out, ErrIneligible
	}
	if d.ResourceID != resource {
		return out, ErrContinuingTarget
	}
	// Policy errors must be independent of whether the Member exists.
	if len(scopes) == 0 {
		return out, ErrContinuingScope
	}
	names := make([]string, len(scopes))
	for i, scope := range scopes {
		name, ok := strings.CutPrefix(scope, resource+"/")
		if !ok || !slices.Contains(d.Permissions, name) {
			return out, ErrContinuingScope
		}
		names[i] = name
	}
	revision, err := continuingEligibility(ctx, tx, d.OrganizationID, member)
	if err != nil {
		return out, err
	}
	choices, err := continuingChoices(ctx, tx, d, member, revision, now)
	if err != nil {
		return out, err
	}
	for _, name := range names {
		i := slices.IndexFunc(choices, func(c ContinuingChoice) bool { return c.Permission.Name == name && c.Presentation == use && c.Granted })
		if i < 0 {
			return out, ErrIneligible
		}
		g := choices[i].current
		if issued != 0 {
			// iat is in seconds. A replacement cannot distinguish two assertions
			// from the withdrawal second, so neither is usable in that second.
			if issued < g.GrantedAt.Unix() || g.lastWithdrawal != nil && issued <= g.lastWithdrawal.Unix() {
				return out, ErrIneligible
			}
		}
		out.Decisions = append(out.Decisions, g.ID)
		if g.ExpiresAt != nil && (out.Deadline.IsZero() || g.ExpiresAt.Before(out.Deadline)) {
			out.Deadline = *g.ExpiresAt
		}
	}
	out.Subject = d.subject
	out.Version = reviewKey("continuing token", d.version, out.Decisions)
	return out, nil
}

func (s *Store) ContinuingEnabled(ctx context.Context) (bool, error) {
	var ids []string
	err := s.pool.QueryRow(ctx, `SELECT ARRAY(SELECT id::text FROM continuing_policies
 WHERE NOT withdrawn AND approved_by @> ARRAY[organization_id,controller_id,owner_id])`).Scan(&ids)
	if err != nil {
		return false, err
	}
	for _, id := range ids {
		d, err := readContinuingPolicy(ctx, s.pool, id)
		if err != nil {
			return false, err
		}
		if d.Active {
			return true, nil
		}
	}
	return false, nil
}
