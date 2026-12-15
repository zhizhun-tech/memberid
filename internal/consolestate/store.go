// Package consolestate persists console login transactions and opaque sessions.
// It exposes no general identity queries or management operations.
package consolestate

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zhizhun-tech/memberid/internal/browserauth"
	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/identity"
)

// LoginLifetime includes time for both redirects around the provider interaction.
const LoginLifetime = browserauth.OIDCLoginLifetime + 2*time.Minute

const sessionIdleTimeout = 4 * time.Hour

var (
	ErrInvalidLogin = errors.New("invalid console login")
	ErrExpiredLogin = errors.New("expired console login")
)

type Store struct {
	pool *pgxpool.Pool
}

func New(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

type Login struct {
	Verifier, Nonce, ReturnTo         string
	SwitchMemberID, SourceSessionHash string
}

type Session struct {
	MemberID, GrantID, CSRF string
	Deadlines
}

type Deadlines struct {
	ServerTime        time.Time `json:"serverTime"`
	ExpiresAt         time.Time `json:"expiresAt"`
	AbsoluteExpiresAt time.Time `json:"absoluteExpiresAt"`
}

func (store *Store) BeginLogin(ctx context.Context, state, browser string, login Login) error {
	_, err := store.pool.Exec(ctx, "DELETE FROM console_logins WHERE expires_at<clock_timestamp()")
	if err == nil {
		_, err = store.pool.Exec(ctx, "DELETE FROM console_sessions WHERE expires_at<clock_timestamp() OR absolute_expires_at<clock_timestamp()")
	}
	if err == nil {
		_, err = store.pool.Exec(ctx, "INSERT INTO console_logins(state_hash,browser_hash,verifier,nonce,return_to,switch_member_id,source_session_hash,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,clock_timestamp()+$8::interval)", config.SecretHash(state), config.SecretHash(browser), login.Verifier, login.Nonce, login.ReturnTo, identity.OptionalKey[identity.Member](login.SwitchMemberID), login.SourceSessionHash, LoginLifetime)
	}
	return err
}

func (store *Store) ConsumeLogin(ctx context.Context, state, browser string) (Login, error) {
	var login Login
	var expired bool
	err := store.pool.QueryRow(ctx, `DELETE FROM console_logins WHERE state_hash=$1 AND browser_hash=$2
 RETURNING verifier,nonce,return_to,switch_member_id,source_session_hash,expires_at<=clock_timestamp()`,
		config.SecretHash(state), config.SecretHash(browser)).Scan(&login.Verifier, &login.Nonce, &login.ReturnTo, identity.ScanOptionalKey[identity.Member](&login.SwitchMemberID), &login.SourceSessionHash, &expired)
	if errors.Is(err, pgx.ErrNoRows) {
		return Login{}, ErrInvalidLogin
	}
	if err != nil {
		return Login{}, err
	}
	if expired {
		// Only the matching browser can recover the destination, once.
		return Login{ReturnTo: login.ReturnTo}, ErrExpiredLogin
	}
	return login, nil
}

// Grant resolves the exact access token verified by the OIDC callback. The MemberID
// management service checks the Member's current eligibility and management role separately.
func (store *Store) Grant(ctx context.Context, sessionID, clientID, memberID, accessTokenID string) (string, error) {
	var grantID string
	err := store.pool.QueryRow(ctx, `SELECT g.id FROM oidc_grants g JOIN oidc_access_tokens a ON a.grant_id=g.id
 WHERE a.id=$4 AND a.expires_at>clock_timestamp() AND g.session_id=$1 AND g.client_id=$2
 AND g.member_id=$3 AND g.revoked_at IS NULL AND g.expires_at>clock_timestamp()
 AND NOT EXISTS (SELECT 1 FROM management_application_tokens WHERE id=a.id)
 AND NOT EXISTS (SELECT 1 FROM oidc_refresh_tokens WHERE id=a.id)`, identity.ParseRuntimeUUID(sessionID), identity.ParseKey[identity.OIDCApplication](clientID), identity.ParseKey[identity.Member](memberID), identity.ParseRuntimeUUID(accessTokenID)).Scan(&grantID)
	return grantID, err
}

func (store *Store) CreateSession(ctx context.Context, secret string, session Session, absolute time.Time) error {
	_, err := store.pool.Exec(ctx, `INSERT INTO console_sessions(secret_hash,grant_id,member_id,csrf,expires_at,absolute_expires_at) VALUES($1,$2,$3,$4,LEAST($5,clock_timestamp()+$6::interval),$5)`, config.SecretHash(secret), identity.ParseRuntimeUUID(session.GrantID), identity.ParseKey[identity.Member](session.MemberID), session.CSRF, absolute, sessionIdleTimeout)
	return err
}

// Session observes a live cookie without counting the request as activity.
func (store *Store) Session(ctx context.Context, secret string) (Session, error) {
	var session Session
	err := store.pool.QueryRow(ctx, `SELECT member_id,grant_id,csrf,clock_timestamp(),LEAST(expires_at,absolute_expires_at),absolute_expires_at
 FROM console_sessions WHERE secret_hash=$1`, config.SecretHash(secret)).Scan(
		identity.ScanKey[identity.Member](&session.MemberID), &session.GrantID, &session.CSRF,
		&session.ServerTime, &session.ExpiresAt, &session.AbsoluteExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !session.ServerTime.Before(session.ExpiresAt)) {
		return Session{}, identity.ErrManagementSession
	}
	return session, err
}

// RecordActivity samples database time after acquiring the row lock. A request
// queued before expiry cannot revive a session once either deadline has passed.
func (store *Store) RecordActivity(ctx context.Context, secret string) (Deadlines, error) {
	var d Deadlines
	err := store.pool.QueryRow(ctx, `WITH locked AS MATERIALIZED (
 SELECT secret_hash,expires_at,absolute_expires_at FROM console_sessions WHERE secret_hash=$1 FOR UPDATE
), activity AS MATERIALIZED (
 SELECT *,clock_timestamp() AS observed FROM locked
)
 UPDATE console_sessions s SET expires_at=LEAST(a.absolute_expires_at,a.observed+$2::interval)
 FROM activity a WHERE s.secret_hash=a.secret_hash
 AND a.expires_at>a.observed AND a.absolute_expires_at>a.observed
 RETURNING a.observed,s.expires_at,s.absolute_expires_at`, config.SecretHash(secret), sessionIdleTimeout).
		Scan(&d.ServerTime, &d.ExpiresAt, &d.AbsoluteExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Deadlines{}, identity.ErrManagementSession
	}
	return d, err
}

func (store *Store) DeleteSession(ctx context.Context, secret string) error {
	_, err := store.pool.Exec(ctx, "DELETE FROM console_sessions WHERE secret_hash=$1", config.SecretHash(secret))
	return err
}

// SwitchSession replaces only the initiating console session. Competing switches
// and a logout invalidate that source, while a failed insert preserves it.
func (store *Store) SwitchSession(ctx context.Context, previous, secret string, session Session, absolute time.Time) error {
	return pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		// Check the source after any lock wait, and preserve even a shorter
		// stored cap when replacing the session. A failed switch rolls back.
		var live bool
		err := tx.QueryRow(ctx, `DELETE FROM console_sessions WHERE secret_hash=$1
 RETURNING LEAST(expires_at,absolute_expires_at)>clock_timestamp(),LEAST(absolute_expires_at,$2)`,
			config.SecretHash(previous), absolute).Scan(&live, &absolute)
		if err != nil {
			return err
		}
		if !live {
			return pgx.ErrNoRows
		}
		_, err = tx.Exec(ctx, `INSERT INTO console_sessions(secret_hash,grant_id,member_id,csrf,expires_at,absolute_expires_at)
 VALUES($1,$2,$3,$4,LEAST($5,clock_timestamp()+$6::interval),$5)`, config.SecretHash(secret), identity.ParseRuntimeUUID(session.GrantID), identity.ParseKey[identity.Member](session.MemberID), session.CSRF, absolute, sessionIdleTimeout)
		return err
	})
}
