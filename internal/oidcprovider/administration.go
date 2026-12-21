package oidcprovider

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zhizhun-tech/memberid/internal/authevent"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

// GrantInfo contains operator-visible metadata, never credential values or verifiers.
// State describes persisted lifecycle only; token use still checks current eligibility and client policy.
type GrantInfo struct {
	grant             grant
	ID                string     `json:"id"`
	ClientID          string     `json:"clientId"`
	SessionID         string     `json:"sessionId"`
	SubjectKind       string     `json:"subjectKind"`
	Subject           string     `json:"subject"`
	OrganizationID    string     `json:"organizationId,omitempty"`
	FactorID          string     `json:"authenticationFactorId"`
	FactorType        string     `json:"authenticationFactorType"`
	AuthenticatedAt   time.Time  `json:"authenticatedAt"`
	OriginalScopes    []string   `json:"originalScopes"`
	Audience          []string   `json:"audience"`
	State             string     `json:"state"`
	ExpiresAt         time.Time  `json:"expiresAt"`
	AbsoluteExpiresAt time.Time  `json:"absoluteExpiresAt"`
	RevokedAt         *time.Time `json:"revokedAt"`
	SessionRevokedAt  *time.Time `json:"sessionRevokedAt"`
}

type GrantFilter struct {
	ClientID    string
	SubjectKind string
	Subject     string
	After       string
	Limit       int
}

const grantInfoColumns = `g.id,g.client_id,g.session_id,g.data,g.expires_at,g.absolute_expires_at,g.revoked_at,s.revoked_at,least(s.absolute_expires_at,g.absolute_expires_at)`

func readGrantInfo(row pgx.Row) (GrantInfo, error) {
	var result GrantInfo
	var data []byte
	var sessionDeadline time.Time
	err := row.Scan(&result.ID, identity.ScanKey[identity.OIDCApplication](&result.ClientID), &result.SessionID, &data, &result.ExpiresAt, &result.AbsoluteExpiresAt, &result.RevokedAt, &result.SessionRevokedAt, &sessionDeadline)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, identity.ErrNotFound
	}
	if err != nil {
		return result, err
	}
	var stored grant
	if json.Unmarshal(data, &stored) != nil {
		return result, errors.New("invalid stored grant metadata")
	}
	result.grant = stored
	result.Subject = stored.GetSubject()
	result.SubjectKind = "factor"
	if stored.MemberID != "" {
		result.SubjectKind = "member"
	}
	result.OrganizationID = stored.OrganizationID
	result.FactorID, result.FactorType = stored.FactorID, stored.FactorType
	result.AuthenticatedAt = stored.AuthTime.UTC()
	result.OriginalScopes, result.Audience = stored.Scopes, stored.Audience
	result.ExpiresAt, result.AbsoluteExpiresAt = result.ExpiresAt.UTC(), result.AbsoluteExpiresAt.UTC()
	if result.RevokedAt != nil {
		value := result.RevokedAt.UTC()
		result.RevokedAt = &value
	}
	if result.SessionRevokedAt != nil {
		value := result.SessionRevokedAt.UTC()
		result.SessionRevokedAt = &value
	}
	result.State = "active"
	now := time.Now()
	if result.RevokedAt != nil || result.SessionRevokedAt != nil {
		result.State = "revoked"
	} else if !result.ExpiresAt.After(now) || !result.AbsoluteExpiresAt.After(now) || !sessionDeadline.After(now) {
		result.State = "expired"
	}
	return result, nil
}

func InspectGrant(ctx context.Context, store *identity.Store, id string) (GrantInfo, error) {
	if !validTokenID(id) {
		return GrantInfo{}, identity.ErrInvalid
	}
	return readGrantInfo(store.Database().QueryRow(ctx, "SELECT "+grantInfoColumns+" FROM oidc_grants g JOIN authentication_sessions s ON s.id=g.session_id WHERE g.id=$1", identity.ParseRuntimeUUID(id)))
}

func (filter GrantFilter) subjectKeys(ctx context.Context, db databaseReader) (*identity.MemberID, *identity.FactorID, error) {
	if filter.SubjectKind != "" && filter.SubjectKind != "member" && filter.SubjectKind != "factor" {
		return nil, nil, identity.ErrInvalid
	}
	if filter.Subject == "" {
		return nil, nil, nil
	}
	if filter.SubjectKind != "" {
		return subjectKeys(filter.SubjectKind, filter.Subject)
	}

	// An unqualified operator query has no authenticated client policy.
	// Resolve the candidates against actual identities, independent of the
	// current page, matching grants, or their eligibility.
	member, _, memberErr := subjectKeys("member", filter.Subject)
	_, factor, factorErr := subjectKeys("factor", filter.Subject)
	if memberErr != nil && factorErr != nil {
		return nil, nil, identity.ErrInvalid
	}
	var isMember, isFactor bool
	err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM members WHERE id=$1),
		EXISTS (SELECT 1 FROM authentication_factors WHERE id=$2)`, member, factor).Scan(&isMember, &isFactor)
	switch {
	case err != nil:
		return nil, nil, err
	case isMember && isFactor:
		return nil, nil, identity.ErrInvalid
	case isMember:
		return member, nil, nil
	case isFactor:
		return nil, factor, nil
	default:
		return nil, nil, identity.ErrNotFound
	}
}

func ListGrants(ctx context.Context, store *identity.Store, filter GrantFilter) (identity.Page[GrantInfo], error) {
	result := identity.Page[GrantInfo]{Items: []GrantInfo{}}
	if filter.Limit < 1 || filter.Limit > 100 || filter.After != "" && !validTokenID(filter.After) {
		return result, identity.ErrInvalid
	}
	if filter.ClientID != "" && !identity.ParseKey[identity.OIDCApplication](filter.ClientID).Valid() {
		return result, identity.ErrInvalid
	}
	member, factor, err := filter.subjectKeys(ctx, store.Database())
	if errors.Is(err, identity.ErrNotFound) {
		return result, nil
	}
	if err != nil {
		return result, err
	}
	rows, err := store.Database().Query(ctx, "SELECT "+grantInfoColumns+` FROM oidc_grants g JOIN authentication_sessions s ON s.id=g.session_id
        WHERE ($1::uuid IS NULL OR g.client_id=$1) AND ($2 <> 'member' OR g.member_id IS NOT NULL)
        AND ($2 <> 'factor' OR g.member_id IS NULL)
        AND ($3::uuid IS NULL OR g.member_id=$3)
        AND ($4::uuid IS NULL OR (g.member_id IS NULL AND g.authentication_factor_id=$4))
        AND ($5::uuid IS NULL OR g.id>$5) ORDER BY g.id LIMIT $6`, identity.OptionalKey[identity.OIDCApplication](filter.ClientID), filter.SubjectKind, member, factor, identity.ParseRuntimeUUID(filter.After), filter.Limit+1)
	if err != nil {
		return result, err
	}
	defer rows.Close()
	for rows.Next() {
		info, err := readGrantInfo(rows)
		if err != nil {
			return result, err
		}
		if len(result.Items) == filter.Limit {
			result.NextAfter = result.Items[filter.Limit-1].ID
			break
		}
		result.Items = append(result.Items, info)
	}
	return result, rows.Err()
}

// RevokeGrant serializes with token rotation on the grant row, so refresh cannot resurrect it.
func RevokeGrant(ctx context.Context, store *identity.Store, id string, events *authevent.Recorder) (GrantInfo, error) {
	if !validTokenID(id) {
		return GrantInfo{}, identity.ErrInvalid
	}
	var result GrantInfo
	changed, commitReady := false, false
	var now time.Time
	event := authevent.Event{RequestID: authevent.FromContext(ctx).RequestID}
	err := pgx.BeginFunc(ctx, store.Database(), func(tx pgx.Tx) error {
		var err error
		result, err = readGrantInfo(tx.QueryRow(ctx, "SELECT "+grantInfoColumns+" FROM oidc_grants g JOIN authentication_sessions s ON s.id=g.session_id WHERE g.id=$1 FOR UPDATE OF g", identity.ParseRuntimeUUID(id)))
		if err != nil || result.RevokedAt != nil {
			return err
		}
		event = grantEvent(ctx, &result.grant)
		event.GrantID = id
		changed = true
		err = tx.QueryRow(ctx, "UPDATE oidc_grants SET revoked_at=clock_timestamp() WHERE id=$1 RETURNING revoked_at", identity.ParseRuntimeUUID(id)).Scan(&now)
		commitReady = err == nil
		return err
	})
	if changed || err != nil && !errors.Is(err, identity.ErrNotFound) {
		event.Type, event.Trigger = "grant.revoke", "operatorRequest"
		event.Actor = authevent.Actor{Kind: "operator", ID: "installation"}
		events.Offer(operationResult(event, err, commitReady))
	}
	if err != nil {
		return GrantInfo{}, err
	}
	if changed {
		now = now.UTC()
		result.RevokedAt, result.State = &now, "revoked"
	}
	return result, nil
}
