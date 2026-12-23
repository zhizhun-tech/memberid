package portalstore

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const MaxSessionAge = 24 * time.Hour

// Logout receipts must also cover callbacks started on a replica with a longer timeout.
const MaxLoginLifetime = time.Hour

// Bound the exchange beyond the issuer HTTP timeout. Only a subsequent
// request can reclaim an interrupted exchange.
const RotationTimeout = 16 * time.Second

var (
	ErrLogin    = errors.New("missing or expired BFF login")
	ErrSession  = errors.New("missing or expired BFF session")
	ErrRotation = errors.New("BFF session is rotating or has already rotated")
	ErrBinding  = errors.New("invalid BFF record binding")
)

func hash(secret string) []byte {
	digest := sha256.Sum256([]byte(secret))
	return digest[:]
}

func (s *Store) encrypt(purpose string, key []byte, value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return s.seal.Seal(nil, nil, raw, append([]byte(purpose), key...)), nil
}

func (s *Store) decrypt(purpose string, key, sealed []byte, value any) error {
	raw, err := s.seal.Open(nil, nil, sealed, append([]byte(purpose), key...))
	if err != nil || json.Unmarshal(raw, value) != nil {
		return ErrBinding
	}
	return nil
}

// Login retains the relying party's validated authorization transaction.
// The BFF checks the issuer, callback, nonce and redirect before using it.
type Login struct {
	PreviousSession      [sha256.Size]byte `json:"previousSession,omitzero"`
	ClientID             string            `json:"clientId"`
	Issuer               string            `json:"issuer"`
	Callback             string            `json:"callback"`
	Verifier             string            `json:"verifier"`
	Nonce                string            `json:"nonce"`
	ReturnTo             string            `json:"returnTo"`
	Action               string            `json:"action,omitempty"`
	TargetMemberID       string            `json:"targetMemberId,omitempty"`
	TargetOrganizationID string            `json:"targetOrganizationId,omitempty"`
	StartedAt            int64             `json:"startedAt,omitempty"`
	Code                 string            `json:"code,omitempty"`
	Digest               string            `json:"digest,omitempty"`
	Verifying            bool              `json:"verifying,omitempty"`
	Review               *Review           `json:"review,omitempty"`
	Reference            string            `json:"-"`
}

// NewLogin binds the prior local session before the cross-site redirect.
// The Strict session cookie may be absent from the callback.
func NewLogin(returnTo, previous string) Login {
	login := Login{ReturnTo: returnTo}
	if previous != "" {
		login.PreviousSession = sha256.Sum256([]byte(previous))
	}
	return login
}

// Review holds a separate management grant for one exact submission.
// The session's grant and deadlines remain unchanged.
type Review struct {
	Tokens
	AuthenticatedAt time.Time `json:"authenticatedAt"`
}

func (s *Store) BeginLogin(ctx context.Context, state, browser string, login Login, lifetime time.Duration) error {
	if lifetime <= 0 || lifetime > MaxLoginLifetime || state == "" || browser == "" || login.Verifier == "" || login.Nonce == "" || login.Issuer == "" || login.Callback == "" {
		return ErrLogin
	}
	key, binding := hash(state), hash(browser)
	sealed, err := s.encrypt("login", append(key, binding...), login)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO admin_portal.logins (state_hash,browser_hash,sealed,expires_at)
 VALUES ($1,$2,$3,clock_timestamp()+$4::interval)`, key, binding, sealed, lifetime)
	return err
}

func (s *Store) ConsumeLogin(ctx context.Context, state, browser string) (Login, error) {
	return s.advanceLogin(ctx, state, browser, func(Login) (*Login, error) { return nil, nil })
}

// StageAction keeps OAuth parameters off the clean return page. Only the
// original session can reproduce the transaction binding on a same-site POST.
func (s *Store) StageAction(ctx context.Context, state, browser, code string) error {
	_, err := s.advanceLogin(ctx, state, browser, func(next Login) (*Login, error) {
		if next.Action == "" || next.Code != "" || next.Verifying || next.Review != nil {
			return nil, ErrLogin
		}
		if code == "" {
			return nil, nil
		}
		next.Code = code
		return &next, nil
	})
	return err
}

// TakeAction consumes the code. While a verification exchange is in flight,
// retain a cancellable marker so a late callback cannot undo a cancellation.
func (s *Store) TakeAction(ctx context.Context, state, browser string) (Login, error) {
	login, err := s.advanceLogin(ctx, state, browser, func(next Login) (*Login, error) {
		if next.Code == "" {
			return nil, ErrLogin
		}
		if next.Digest == "" {
			return nil, nil
		}
		next.Verifying = true
		next.Code, next.Verifier, next.Nonce = "", "", ""
		return &next, nil
	})
	login.Reference = state
	return login, err
}

func (s *Store) SaveReview(ctx context.Context, state, browser string, review Review) error {
	_, err := s.advanceLogin(ctx, state, browser, func(next Login) (*Login, error) {
		if !next.Verifying {
			return nil, ErrLogin
		}
		next.Verifying = false
		next.Review = &review
		return &next, nil
	})
	return err
}

// ConsumeReview also cancels a pending transaction before its callback.
func (s *Store) ConsumeReview(ctx context.Context, state, browser string) (Login, error) {
	return s.advanceLogin(ctx, state, browser, func(login Login) (*Login, error) {
		if login.Digest == "" {
			return nil, ErrLogin
		}
		return nil, nil
	})
}

func (s *Store) advanceLogin(ctx context.Context, state, browser string, transition func(Login) (*Login, error)) (Login, error) {
	var login Login
	key, binding := hash(state), hash(browser)
	err := s.withSessionLock(ctx, key, func(tx pgx.Tx) error {
		var sealed []byte
		var expiry time.Time
		err := tx.QueryRow(ctx, `DELETE FROM admin_portal.logins
 WHERE state_hash=$1 AND browser_hash=$2 AND expires_at>clock_timestamp()
 RETURNING sealed,expires_at`, key, binding).Scan(&sealed, &expiry)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrLogin
		}
		if err != nil {
			return err
		}
		if err := s.decrypt("login", append(key, binding...), sealed, &login); err != nil {
			return err
		}
		next, err := transition(login)
		if err != nil || next == nil {
			return err
		}
		if next.Review != nil {
			if limit := next.Review.AuthenticatedAt.Add(5 * time.Minute); limit.Before(expiry) {
				expiry = limit
			}
		}
		sealed, err = s.encrypt("login", append(key, binding...), next)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "INSERT INTO admin_portal.logins (state_hash,browser_hash,sealed,expires_at) VALUES ($1,$2,$3,$4)", key, binding, sealed, expiry)
		return err
	})
	return login, err
}

type Tokens struct {
	Access          string    `json:"access"`
	Refresh         string    `json:"refresh"`
	AccessExpiresAt time.Time `json:"accessExpiresAt"`
	RefreshAtExpiry bool      `json:"refreshAtExpiry,omitempty"`
}

// RevocationToken covers renewable sessions and access-only reviews.
func (t Tokens) RevocationToken() string {
	if t.Refresh != "" {
		return t.Refresh
	}
	return t.Access
}

type Identity struct {
	Issuer         string `json:"issuer"`
	ClientID       string `json:"clientId"`
	Subject        string `json:"subject"`
	OrganizationID string `json:"organizationId"`
	GrantID        string `json:"grantId"`
	SID            string `json:"sid"`
	CSRF           string `json:"csrf"`
}

type payload struct {
	Identity
	Tokens
}

type Session struct {
	Identity                                 `json:"-"`
	Access                                   string `json:"-"`
	CanRefresh, RefreshAtExpiry              bool
	AccessExpiresAt                          time.Time
	AuthenticatedAt                          time.Time
	ServerTime, ExpiresAt, AbsoluteExpiresAt time.Time
	Generation                               int64
	RotatingSince                            *time.Time
}

// CreateSession starts one rotation stream per grant. A shorter issuer limit
// or a preserved original deadline may further restrict the 24-hour ceiling.
func (s *Store) CreateSession(ctx context.Context, login Login, secret string, actor Identity, tokens Tokens, authenticated, deadline time.Time) error {
	var previous []byte
	if login.PreviousSession != [sha256.Size]byte{} {
		previous = login.PreviousSession[:]
	}
	return s.createSession(ctx, previous, false, secret, actor, tokens, authenticated, deadline)
}

// SwitchSession consumes exactly one live source and queues only its grant
// for revocation. A failed target insert rolls both changes back.
func (s *Store) SwitchSession(ctx context.Context, source, secret string, actor Identity, tokens Tokens, authenticated, deadline time.Time) error {
	if source == "" || source == secret {
		return ErrSession
	}
	return s.createSession(ctx, hash(source), true, secret, actor, tokens, authenticated, deadline)
}

func (s *Store) createSession(ctx context.Context, previous []byte, switching bool, secret string, actor Identity, tokens Tokens, authenticated, deadline time.Time) error {
	if secret == "" || actor.Issuer == "" || actor.ClientID == "" || actor.Subject == "" || actor.SID == "" || actor.GrantID == "" || actor.CSRF == "" || tokens.Access == "" || tokens.AccessExpiresAt.IsZero() || authenticated.IsZero() || deadline.IsZero() {
		return ErrSession
	}
	deadline = minTime(deadline, authenticated.Add(MaxSessionAge))
	key := hash(secret)
	sealed, err := s.encrypt("session", key, payload{actor, tokens})
	if err != nil {
		return err
	}
	binding := tupleHash(actor.Issuer, actor.ClientID, actor.Subject, actor.SID)
	return s.withSessionLock(ctx, binding, func(tx pgx.Tx) error {
		if switching {
			var original time.Time
			err := tx.QueryRow(ctx, `WITH locked AS MATERIALIZED (
 SELECT expires_at,absolute_expires_at FROM admin_portal.sessions WHERE secret_hash=$1 AND rotation_id IS NULL FOR UPDATE
 ) SELECT absolute_expires_at FROM locked WHERE expires_at>clock_timestamp()`, previous).Scan(&original)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrSession
			}
			if err != nil {
				return err
			}
			deadline = minTime(deadline, original)
		}
		if previous != nil {
			if err := s.retireSessions(ctx, tx, "secret_hash=$1", previous); err != nil {
				return err
			}
		}
		result, err := tx.Exec(ctx, `INSERT INTO admin_portal.sessions
 (secret_hash,grant_hash,sealed,authenticated_at,absolute_expires_at,expires_at,logout_hash)
 SELECT $1,$2,$3,$4,$5,least(clock_timestamp()+interval '4 hours',$5),$6
 WHERE $5::timestamptz>clock_timestamp() AND NOT EXISTS
 (SELECT FROM admin_portal.logout_receipts WHERE logout_hash=$6 AND expires_at>clock_timestamp())`,
			key, hash(actor.GrantID), sealed, authenticated, deadline, binding)
		if err == nil && result.RowsAffected() == 0 {
			return ErrSession
		}
		return err
	})
}

func tupleHash(fields ...string) []byte {
	raw, _ := json.Marshal(fields)
	return hash(string(raw))
}

// A logout can arrive before the first local session exists. Serialize
// creation and invalidation even in that case, taking a fresh snapshot
// after the lock. Only the full digest selects a session.
func (s *Store) withSessionLock(ctx context.Context, binding []byte, fn func(pgx.Tx) error) error {
	return pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", int64(binary.BigEndian.Uint64(binding))); err != nil {
			return err
		}
		return fn(tx)
	})
}

// BackchannelLogout accepts only verified events. Keep the receipt through
// token expiry and any in-flight login. A duplicate succeeds without
// processing its payload again. Revoke our own independent grants.
func (s *Store) BackchannelLogout(ctx context.Context, issuer, clientID, subject, sid, jti string, expiry time.Time) error {
	binding := tupleHash(issuer, clientID, subject, sid)
	return s.withSessionLock(ctx, binding, func(tx pgx.Tx) error {
		var valid bool
		if err := tx.QueryRow(ctx, "SELECT $1::timestamptz>clock_timestamp()", expiry).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return ErrBinding
		}
		result, err := tx.Exec(ctx, `INSERT INTO admin_portal.logout_receipts(event_hash,logout_hash,expires_at)
 VALUES ($1,$2,greatest($3,clock_timestamp()+$4::interval)) ON CONFLICT DO NOTHING`,
			tupleHash(issuer, clientID, jti), binding, expiry, MaxLoginLifetime)
		if err != nil || result.RowsAffected() == 0 {
			return err
		}
		return s.retireSessions(ctx, tx, "logout_hash=$1", binding)
	})
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// Session never discloses a refresh token or extends a deadline. An in-flight
// marker lets the caller wait for another replica while still permitting logout.
func (s *Store) Session(ctx context.Context, secret string) (Session, error) {
	var session Session
	var sealed []byte
	key := hash(secret)
	err := s.pool.QueryRow(ctx, `SELECT sealed,authenticated_at,clock_timestamp(),expires_at,absolute_expires_at,generation,rotating_since
 FROM admin_portal.sessions WHERE secret_hash=$1`, key).Scan(&sealed, &session.AuthenticatedAt, &session.ServerTime, &session.ExpiresAt, &session.AbsoluteExpiresAt, &session.Generation, &session.RotatingSince)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !session.ServerTime.Before(session.ExpiresAt)) {
		return Session{}, ErrSession
	}
	if err != nil {
		return Session{}, err
	}
	var data payload
	if err := s.decrypt("session", key, sealed, &data); err != nil {
		return Session{}, err
	}
	session.Identity = data.Identity
	if session.RotatingSince == nil {
		session.Access, session.AccessExpiresAt = data.Access, data.AccessExpiresAt
		session.CanRefresh = data.Refresh != ""
		session.RefreshAtExpiry = data.RefreshAtExpiry
	}
	return session, nil
}

// RecordActivity is for verified foreground activity only. Sample database
// time after waiting on the row, so a queued request cannot restore access.
func (s *Store) RecordActivity(ctx context.Context, secret string) error {
	result, err := s.pool.Exec(ctx, `WITH locked AS MATERIALIZED (
 SELECT secret_hash,expires_at,absolute_expires_at FROM admin_portal.sessions WHERE secret_hash=$1 FOR UPDATE
 ), activity AS MATERIALIZED (SELECT *,clock_timestamp() AS observed FROM locked)
 UPDATE admin_portal.sessions s SET expires_at=least(a.absolute_expires_at,a.observed+interval '4 hours')
 FROM activity a WHERE s.secret_hash=a.secret_hash AND a.observed<a.expires_at`, hash(secret))
	if err == nil && result.RowsAffected() == 0 {
		return ErrSession
	}
	return err
}

type Rotation struct {
	id       uuid.UUID
	key      []byte
	previous payload
	Token    string `json:"-"`
}

// BeginRefresh commits the claim before returning a credential. Only the
// current generation is eligible. A replacement claim fences a late writer
// even if the previous holder resumes after a crash.
func (s *Store) BeginRefresh(ctx context.Context, secret string, generation int64) (Rotation, error) {
	claim := Rotation{id: uuid.New(), key: hash(secret)}
	var sealed []byte
	err := s.pool.QueryRow(ctx, `WITH locked AS MATERIALIZED (
 SELECT secret_hash,expires_at FROM admin_portal.sessions
 WHERE secret_hash=$1 AND generation=$3 AND (rotation_id IS NULL OR rotating_since<=clock_timestamp()-$4::interval) FOR UPDATE
 )
 UPDATE admin_portal.sessions s SET rotation_id=$2,rotating_since=clock_timestamp()
 FROM locked l WHERE s.secret_hash=l.secret_hash AND l.expires_at>clock_timestamp()
 RETURNING s.sealed`, claim.key, claim.id, generation, RotationTimeout).Scan(&sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return Rotation{}, ErrRotation
	}
	if err != nil {
		return Rotation{}, err
	}
	var data payload
	if err := s.decrypt("session", claim.key, sealed, &data); err != nil {
		return Rotation{}, err
	}
	if data.Refresh == "" {
		return Rotation{}, ErrSession
	}
	claim.previous, claim.Token = data, data.Refresh
	return claim, nil
}

func (s *Store) FinishRefresh(ctx context.Context, claim Rotation, next Tokens, deadline time.Time) error {
	if claim.id == uuid.Nil || next.Refresh == "" || next.Refresh == claim.Token || next.Access == "" || next.AccessExpiresAt.IsZero() {
		return ErrRotation
	}
	return s.saveRefresh(ctx, claim, next, deadline)
}

// ReleaseRefresh keeps the last saved RT after uncertain delivery. Suppress
// another early attempt with the same AT. A later request may try at expiry.
func (s *Store) ReleaseRefresh(ctx context.Context, claim Rotation) error {
	prior := claim.previous.Tokens
	prior.RefreshAtExpiry = true
	return s.saveRefresh(ctx, claim, prior, time.Time{})
}

// RejectRefresh cannot terminate a session already renewed by another replica.
func (s *Store) RejectRefresh(ctx context.Context, claim Rotation) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		return s.retireSessions(ctx, tx, "secret_hash=$1 AND rotation_id=$2", claim.key, claim.id)
	})
}

func (s *Store) saveRefresh(ctx context.Context, claim Rotation, next Tokens, deadline time.Time) error {
	sealed, err := s.encrypt("session", claim.key, payload{claim.previous.Identity, next})
	if err != nil {
		return err
	}
	var limit *time.Time
	if !deadline.IsZero() {
		limit = &deadline
	}
	result, err := s.pool.Exec(ctx, `UPDATE admin_portal.sessions
 SET sealed=$3,rotation_id=NULL,rotating_since=NULL,generation=generation+1,
 expires_at=least(expires_at,$4),absolute_expires_at=least(absolute_expires_at,$4)
 WHERE secret_hash=$1 AND rotation_id=$2 AND least(expires_at,$4)>clock_timestamp()`, claim.key, claim.id, sealed, limit)
	if err == nil && result.RowsAffected() == 0 {
		return ErrRotation
	}
	return err
}

type Revocation struct {
	ID    uuid.UUID
	Token string `json:"-"`
}

// Logout invalidates the cookie and saves just the encrypted token needed
// for grant revocation. A rotation completing after logout cannot reinsert
// the session. This queue is never a source of credentials for renewal.
func (s *Store) Logout(ctx context.Context, secret string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		return s.retireSessions(ctx, tx, "secret_hash=$1", hash(secret))
	})
}

// All termination paths remove local access and preserve a revocation
// credential in the same transaction. The predicate is an internal SQL
// fragment. Bind every identifier separately.
func (s *Store) retireSessions(ctx context.Context, tx pgx.Tx, predicate string, args ...any) error {
	rows, err := tx.Query(ctx, "DELETE FROM admin_portal.sessions WHERE "+predicate+" RETURNING secret_hash,sealed", args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var tokens []string
	for rows.Next() {
		var key, sealed []byte
		if err := rows.Scan(&key, &sealed); err != nil {
			return err
		}
		var data payload
		if err := s.decrypt("session", key, sealed, &data); err != nil {
			return err
		}
		tokens = append(tokens, data.RevocationToken())
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, token := range tokens {
		if err := s.queueRevocation(ctx, tx, token); err != nil {
			return err
		}
	}
	return nil
}

// QueueRevocation also covers a completed exchange that could not be
// attached to a local session, for example after a denied /me check.
func (s *Store) QueueRevocation(ctx context.Context, token string) error {
	return s.queueRevocation(ctx, s.pool, token)
}

func (s *Store) queueRevocation(ctx context.Context, db interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}, token string) error {
	id := uuid.New()
	protected, err := s.encrypt("revocation", id[:], token)
	if err != nil {
		return err
	}
	// A grant may survive local expiry or a concurrent exchange. Keep
	// retries through the full RT lifetime, deleting on acknowledgement.
	_, err = db.Exec(ctx, `INSERT INTO admin_portal.revocations (id,sealed,expires_at) VALUES ($1,$2,clock_timestamp()+interval '2160 hours')`, id, protected)
	return err
}

func (s *Store) Revocations(ctx context.Context) ([]Revocation, error) {
	rows, err := s.pool.Query(ctx, `SELECT id,sealed FROM admin_portal.revocations
 WHERE expires_at>clock_timestamp() ORDER BY expires_at LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var pending []Revocation
	for rows.Next() {
		var r Revocation
		var sealed []byte
		if err := rows.Scan(&r.ID, &sealed); err != nil {
			return nil, err
		}
		if err := s.decrypt("revocation", r.ID[:], sealed, &r.Token); err != nil {
			return nil, err
		}
		pending = append(pending, r)
	}
	return pending, rows.Err()
}

func (s *Store) ConfirmRevocation(ctx context.Context, id uuid.UUID) error {
	_, err := s.pool.Exec(ctx, "DELETE FROM admin_portal.revocations WHERE id=$1", id)
	return err
}

// Cleanup removes at most 100 expired records of each kind per call.
func (s *Store) Cleanup(ctx context.Context) error {
	if err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		return s.retireSessions(ctx, tx, `secret_hash IN (
 SELECT secret_hash FROM admin_portal.sessions WHERE expires_at<=statement_timestamp()
 ORDER BY expires_at LIMIT 100 FOR UPDATE SKIP LOCKED)`)
	}); err != nil {
		return err
	}
	for _, table := range []string{"admin_portal.revocations", "admin_portal.logout_receipts"} {
		_, err := s.pool.Exec(ctx, `DELETE FROM `+table+` WHERE ctid IN
 (SELECT ctid FROM `+table+` WHERE expires_at<=statement_timestamp() ORDER BY expires_at LIMIT 100)`)
		if err != nil {
			return err
		}
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `DELETE FROM admin_portal.logins WHERE ctid IN
 (SELECT ctid FROM admin_portal.logins WHERE expires_at<=statement_timestamp() ORDER BY expires_at LIMIT 100)
 RETURNING state_hash,browser_hash,sealed`)
		if err != nil {
			return err
		}
		var pending []string
		for rows.Next() {
			var state, binding, sealed []byte
			if err := rows.Scan(&state, &binding, &sealed); err != nil {
				rows.Close()
				return err
			}
			var login Login
			// A damaged expired record can no longer be used or revoked.
			if s.decrypt("login", append(state, binding...), sealed, &login) == nil && login.Review != nil {
				pending = append(pending, login.Review.RevocationToken())
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, token := range pending {
			if err := s.queueRevocation(ctx, tx, token); err != nil {
				return err
			}
		}
		return nil
	})
}
