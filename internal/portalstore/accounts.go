package portalstore

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// The browser cookie rotates when accounts are added or switched. Each grant
// keeps its original encryption key, refresh stream and pair of deadlines.
const accountQuery = `SELECT secret_hash,active,sealed,authenticated_at,clock_timestamp(),expires_at,absolute_expires_at,generation,rotating_since
 FROM admin_portal.sessions WHERE coalesce(browser_hash,secret_hash)=$1`

func (s *Store) readAccount(row pgx.Row, browser []byte) (Session, error) {
	var session Session
	var sealed []byte
	err := row.Scan(&session.key, &session.Active, &sealed, &session.AuthenticatedAt, &session.ServerTime, &session.ExpiresAt, &session.AbsoluteExpiresAt, &session.Generation, &session.RotatingSince)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !session.ServerTime.Before(session.ExpiresAt) {
		return Session{}, ErrSession
	}
	if err != nil {
		return Session{}, err
	}
	var data payload
	if err := s.decrypt("session", session.key, sealed, &data); err != nil {
		return Session{}, err
	}
	session.Identity = data.Identity
	if !bytes.Equal(browser, session.key) {
		// Returning to a saved account must never revive an earlier form.
		mac := hmac.New(sha256.New, []byte(data.CSRF))
		mac.Write(browser)
		session.CSRF = base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	}
	if session.RotatingSince == nil {
		session.Access, session.AccessExpiresAt = data.Access, data.AccessExpiresAt
		session.CanRefresh = data.Refresh != ""
		session.RefreshAtExpiry = data.RefreshAtExpiry
	}
	return session, nil
}

// Session resolves only the active account. Expiry and removal never
// promote another account.
func (s *Store) Session(ctx context.Context, secret string) (Session, error) {
	browser := hash(secret)
	return s.readAccount(s.pool.QueryRow(ctx, accountQuery+" AND active", browser), browser)
}

// Reload follows the original account during a foreground refresh, even
// when it is the proposed target of a switch. A new cookie fences old work.
func (s *Store) Reload(ctx context.Context, secret string, account Session) (Session, error) {
	browser := hash(secret)
	return s.readAccount(s.pool.QueryRow(ctx, accountQuery+" AND secret_hash=$2", browser, account.key), browser)
}

func (s *Store) Accounts(ctx context.Context, secret string) ([]Session, error) {
	if secret == "" {
		return nil, nil
	}
	return s.accounts(ctx, nil, hash(secret))
}

func (s *Store) accounts(ctx context.Context, tx pgx.Tx, browser []byte) ([]Session, error) {
	var rows pgx.Rows
	var err error
	if tx != nil {
		rows, err = tx.Query(ctx, accountQuery+" ORDER BY secret_hash FOR UPDATE", browser)
	} else {
		rows, err = s.pool.Query(ctx, accountQuery+" AND expires_at>statement_timestamp() ORDER BY active DESC,authenticated_at DESC,secret_hash", browser)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []Session
	for rows.Next() {
		session, err := s.readAccount(rows, browser)
		if errors.Is(err, ErrSession) {
			continue
		}
		if err != nil {
			return nil, err
		}
		result = append(result, session)
	}
	return result, rows.Err()
}

// BindLogin captures the active grant as well as the cookie. An expired
// cookie without any live accounts can start an independent sign-in.
func (s *Store) BindLogin(ctx context.Context, path, secret string) (Login, error) {
	accounts, err := s.Accounts(ctx, secret)
	if err != nil || len(accounts) == 0 {
		return Login{ReturnTo: path}, err
	}
	login := NewLogin(path, secret)
	if accounts[0].Active {
		login.PreviousGrant = accounts[0].GrantID
	}
	return login, nil
}

// attach runs inside grant creation. The old handle stops working in the
// same commit that exposes the new grant. Only a verified duplicate of
// the same issuer and subject replaces a grant.
func (s *Store) attach(ctx context.Context, tx pgx.Tx, prior, next []byte, expected string, switching bool, actor Identity, deadline time.Time) (bool, time.Time, error) {
	accounts, err := s.accounts(ctx, tx, prior)
	if err != nil {
		return false, deadline, err
	}
	var current string
	activate := switching
	for _, a := range accounts {
		if a.Issuer != actor.Issuer || a.ClientID != actor.ClientID {
			return false, deadline, ErrSession
		}
		if a.Active {
			current = a.GrantID
			if switching {
				deadline = minTime(deadline, a.AbsoluteExpiresAt)
			}
		}
		if a.Subject == actor.Subject {
			activate = activate || a.Active
			if err := s.retireSessions(ctx, tx, "secret_hash=$1", a.key); err != nil {
				return false, deadline, err
			}
		}
	}
	if len(accounts) == 0 || expected != "" && expected != current || switching && current == "" {
		return false, deadline, ErrSession
	}
	_, err = tx.Exec(ctx, `UPDATE admin_portal.sessions SET browser_hash=$2,active=active AND NOT $3
 WHERE coalesce(browser_hash,secret_hash)=$1 AND expires_at>clock_timestamp()`, prior, next, switching)
	// An explicit new login may establish the first active account after logout.
	return activate || current == "", deadline, err
}

// Activate compares the validated target and source against the locked
// browser inventory. Concurrent changes can have only one winner.
func (s *Store) Activate(ctx context.Context, secret, next, sourceGrant string, target Session) error {
	if secret == "" || next == "" || secret == next || target.Active {
		return ErrSession
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		browser := hash(secret)
		accounts, err := s.accounts(ctx, tx, browser)
		if err != nil {
			return err
		}
		var current string
		found := false
		for _, a := range accounts {
			if a.Active {
				current = a.GrantID
			}
			if bytes.Equal(a.key, target.key) && a.Identity == target.Identity && !a.Active {
				found = true
			}
		}
		if !found || current != sourceGrant {
			return ErrSession
		}
		var activated bool
		err = tx.QueryRow(ctx, `WITH moved AS (
 UPDATE admin_portal.sessions SET browser_hash=$2, active=(secret_hash=$3)
 WHERE coalesce(browser_hash,secret_hash)=$1 AND expires_at>clock_timestamp() RETURNING active
 ) SELECT coalesce(bool_or(active),false) FROM moved`, browser, hash(next), target.key).Scan(&activated)
		if err == nil && !activated {
			return ErrSession
		}
		return err
	})
}
