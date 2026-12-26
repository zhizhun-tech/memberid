package identity

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

const passwordIterations = 600000

var (
	passwordUsername      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	ErrPasswordCredential = errors.New("invalid organization, username, or password")
)

type passwordHash struct {
	salt, digest []byte
	iterations   int
}

// PasswordMismatch identifies the credential's target for audit only. The
// presenter remains unknown and receives the usual invalid-credential response.
type PasswordMismatch struct{ MemberID string }

func (*PasswordMismatch) Error() string { return ErrPasswordCredential.Error() }
func (*PasswordMismatch) Unwrap() error { return ErrPasswordCredential }

func randomPassword() (string, passwordHash, error) {
	var secret [24]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return "", passwordHash{}, err
	}
	password := base64.RawURLEncoding.EncodeToString(secret[:])
	hash, err := hashPassword(password)
	return password, hash, err
}

func hashPassword(password string) (passwordHash, error) {
	hash := passwordHash{salt: make([]byte, 16), iterations: passwordIterations}
	if _, err := rand.Read(hash.salt); err != nil {
		return passwordHash{}, err
	}
	var err error
	hash.digest, err = pbkdf2.Key(sha256.New, password, hash.salt, hash.iterations, 32)
	return hash, err
}

// HasPasswordCredentials controls whether password entry is offered to a Member
// client. It never reveals which usernames exist.
func (store *Store) HasPasswordCredentials(ctx context.Context, organizationID string) (bool, error) {
	var found bool
	err := store.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM password_credentials c
		JOIN authentication_factors f ON f.id=c.authentication_factor_id
		WHERE ($1::uuid IS NULL OR f.organization_id=$1))`, OptionalKey[Organization](organizationID)).Scan(&found)
	return found, err
}

// SetMemberPassword provisions a credential or rotates it under its current username.
func (store *Store) SetMemberPassword(ctx context.Context, principal Principal, organizationID, memberID, username string) (string, error) {
	if principal.kind != operatorPrincipal {
		return "", ErrForbidden
	}
	username = CanonicalLoginName(username)
	if !ValidID(organizationID, OrganizationKind) || !ValidID(memberID, MemberKind) || !passwordUsername.MatchString(username) {
		return "", ErrInvalid
	}
	password, hash, err := randomPassword()
	if err != nil {
		return "", err
	}
	err = pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if _, err := readMember(tx.QueryRow(ctx, "SELECT "+memberColumns+" FROM members WHERE id=$1 AND organization_id=$2", keyOf[Member](memberID), keyOf[Organization](organizationID))); err != nil {
			return err
		}
		var configured bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1"+memberPasswordBinding+")", ParseKey[Organization](organizationID), ParseKey[Member](memberID)).Scan(&configured); err != nil {
			return err
		}
		if !configured {
			if organizationID == store.systemOrganizationID && username == RootUsername {
				return ErrForbidden
			}
			return insertMemberPassword(ctx, tx, principal, organizationID, memberID, username, hash)
		}
		return rotateMemberPassword(ctx, tx, organizationID, memberID, username, hash)
	})
	if err != nil {
		return "", err
	}
	return password, nil
}

func insertMemberPassword(ctx context.Context, tx pgx.Tx, principal Principal, organizationID, memberID, username string, hash passwordHash) error {
	var factorID, assigned string
	var configured bool
	err := tx.QueryRow(ctx, "SELECT f.id,f.subject,c.authentication_factor_id IS NOT NULL"+memberLoginBinding, ParseKey[Organization](organizationID), ParseKey[Member](memberID)).Scan(ScanKey[Factor](&factorID), &assigned, &configured)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		factorID, err = insertLoginBinding(ctx, tx, organizationID, memberID, username)
		if err != nil {
			return err
		}
	case err != nil:
		return err
	case configured || assigned != username:
		return ErrConflict
	}
	if _, err := tx.Exec(ctx, "INSERT INTO password_credentials(authentication_factor_id,salt,digest,iterations) VALUES($1,$2,$3,$4)", keyOf[Factor](factorID), hash.salt, hash.digest, hash.iterations); err != nil {
		return storageError(err)
	}
	return managementEvent(ctx, tx, principal, organizationID, memberID, "password.create", struct{}{}, nil)
}

func insertLoginBinding(ctx context.Context, tx pgx.Tx, organizationID, memberID, username string) (string, error) {
	org := ParseKey[Organization](organizationID)
	factor, err := insertFactor(ctx, tx, "password", &org, nil, username)
	if err != nil {
		return "", loginNameError(err)
	}
	if _, err := insertBinding(ctx, tx, org, ParseKey[Member](memberID), factor); err != nil {
		return "", err
	}
	return factor.ID, nil
}

func rotateMemberPassword(ctx context.Context, tx pgx.Tx, organizationID, memberID, username string, hash passwordHash) error {
	var factorID string
	err := tx.QueryRow(ctx, `SELECT f.id`+currentFormat.eligibleBindings()+` AND m.id=$1 AND m.organization_id=$2
		AND f.type='password' AND f.subject=$3`, ParseKey[Member](memberID), ParseKey[Organization](organizationID), username).Scan(ScanKey[Factor](&factorID))
	if err != nil {
		return storageError(err)
	}
	return rotatePassword(ctx, tx, OperatorPrincipal(), organizationID, memberID, factorID, username, hash)
}

func rotatePassword(ctx context.Context, tx pgx.Tx, principal Principal, organizationID, memberID, factorID, username string, hash passwordHash) error {
	if _, err := tx.Exec(ctx, "UPDATE password_credentials SET salt=$2,digest=$3,iterations=$4 WHERE authentication_factor_id=$1", keyOf[Factor](factorID), hash.salt, hash.digest, hash.iterations); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "UPDATE authentication_sessions SET revoked_at=clock_timestamp() WHERE revoked_at IS NULL AND authentication_factor_id=$1", ParseKey[Factor](factorID)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "UPDATE oidc_grants SET revoked_at=clock_timestamp() WHERE revoked_at IS NULL AND member_id=$1", ParseKey[Member](memberID)); err != nil {
		return err
	}
	key := passwordAttemptKey(ParseKey[Organization](organizationID), username)
	if _, err := tx.Exec(ctx, "DELETE FROM password_attempt_windows WHERE account_hash=$1", key[:]); err != nil {
		return err
	}
	return managementEvent(ctx, tx, principal, organizationID, memberID, "password.reset", struct{}{}, nil)
}

func passwordAttemptKey(org OrganizationID, username string) [sha256.Size]byte {
	return sha256.Sum256([]byte("password-attempt-v2\x00" + org.canonicalUUID() + "\x00" + username))
}

func (store *Store) reservePasswordAttempt(ctx context.Context, org OrganizationID, username string) error {
	key := passwordAttemptKey(org, username)
	tag, err := store.pool.Exec(ctx, `INSERT INTO password_attempt_windows(account_hash,attempts,expires_at)
		VALUES($1,1,clock_timestamp()+interval '5 minutes')
		ON CONFLICT (account_hash) DO UPDATE SET
		attempts=CASE WHEN password_attempt_windows.expires_at <= clock_timestamp() THEN 1 ELSE password_attempt_windows.attempts+1 END,
		expires_at=CASE WHEN password_attempt_windows.expires_at <= clock_timestamp() THEN EXCLUDED.expires_at ELSE password_attempt_windows.expires_at END
		WHERE password_attempt_windows.expires_at <= clock_timestamp() OR password_attempt_windows.attempts<10`, key[:])
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrRateLimited
	}
	return nil
}

type checkedPassword struct {
	factorID string
	salt     []byte
}

func (store *Store) checkPassword(ctx context.Context, org OrganizationID, username, password, expectedMember string) (checkedPassword, error) {
	if !org.Valid() || !passwordUsername.MatchString(username) || len(password) == 0 || len(password) > 1024 {
		return checkedPassword{}, ErrPasswordCredential
	}
	if err := store.reservePasswordAttempt(ctx, org, username); err != nil {
		return checkedPassword{}, err
	}
	hash := passwordHash{salt: make([]byte, 16), digest: make([]byte, 32), iterations: passwordIterations}
	var factorID, target string
	// Resolve the target in the same snapshot as the credential. A later
	// lookup could name a different Member after a rename.
	err := store.pool.QueryRow(ctx, `SELECT f.id,c.salt,c.digest,c.iterations,
		coalesce((SELECT min(b.member_id::text) FROM member_auth_factor_bindings b
		 WHERE b.authentication_factor_id=f.id AND b.organization_id=f.organization_id
		 AND b.factor_type='password' HAVING count(*)=1),'')
		FROM password_credentials c
		JOIN authentication_factors f ON f.id=c.authentication_factor_id
		WHERE f.type='password' AND f.organization_id=$1 AND f.subject=$2`, org, username).Scan(ScanKey[Factor](&factorID), &hash.salt, &hash.digest, &hash.iterations, &target)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return checkedPassword{}, err
	}
	if expectedMember != "" && target != expectedMember {
		return checkedPassword{}, ErrConflict
	}
	actual, err := pbkdf2.Key(sha256.New, password, hash.salt, hash.iterations, 32)
	if err != nil {
		return checkedPassword{}, err
	}
	if subtle.ConstantTimeCompare(actual, hash.digest) != 1 || factorID == "" {
		if target != "" {
			return checkedPassword{}, &PasswordMismatch{MemberID: target}
		}
		return checkedPassword{}, ErrPasswordCredential
	}
	return checkedPassword{factorID: factorID, salt: hash.salt}, nil
}

// VerifyPasswordAndApply commits the caller's session changes only while the
// verified credential is still current. Password reset and username changes
// take an exclusive lock on the same credential.
func (store *Store) VerifyPasswordAndApply(ctx context.Context, organizationID, username, password string, apply func(pgx.Tx, MemberAdmission) error) error {
	username = CanonicalLoginName(username)
	org := ParseKey[Organization](organizationID)
	checked, err := store.checkPassword(ctx, org, username, password, "")
	if err != nil {
		return err
	}
	factorID := checked.factorID
	return pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		var current []byte
		if err := tx.QueryRow(ctx, "SELECT salt FROM password_credentials WHERE authentication_factor_id=$1 FOR SHARE", keyOf[Factor](factorID)).Scan(&current); err != nil {
			return err
		}
		if subtle.ConstantTimeCompare(current, checked.salt) != 1 {
			return ErrPasswordCredential
		}
		var admission MemberAdmission
		admission.OrganizationID = organizationID
		err := tx.QueryRow(ctx, "SELECT m.id,b.id::text"+currentFormat.eligibleBindings()+" AND o.id=$1 AND f.id=$2 AND f.subject=$3", org, ParseKey[Factor](factorID), username).Scan(ScanKey[Member](&admission.MemberID), &admission.BindingID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrPasswordCredential
		}
		if err != nil {
			return err
		}
		factor, err := readFactor(tx.QueryRow(ctx, "SELECT "+factorColumns+" FROM authentication_factors WHERE id=$1", keyOf[Factor](factorID)))
		if err != nil {
			return err
		}
		admission.Verification = Verification{Factor: factor, Method: "pwd", AuthenticatedAt: time.Now().UTC().Truncate(time.Second)}
		return apply(tx, admission)
	})
}

// AccountPasswordName returns the selected Member's active password login,
// or an empty name when no password is available to change.
func (store *Store) AccountPasswordName(ctx context.Context, principal Principal, org string) (string, error) {
	if err := store.AuthorizeAccountView(ctx, principal, org); err != nil {
		return "", err
	}
	var name string
	err := store.pool.QueryRow(ctx, "SELECT f.subject"+eligibleBindings+" AND o.id=$1 AND m.id=$2 AND f.type='password'",
		keyOf[Organization](org), principal.memberID).Scan(&name)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return name, err
}

// ChangeAccountPassword verifies the current password for this operation.
// Keep existing sign-ins and grants independent of this credential edit.
func (store *Store) ChangeAccountPassword(ctx context.Context, principal Principal, org, current, next string) error {
	if principal.kind != accountPrincipal {
		return ErrForbidden
	}
	n := utf8.RuneCountInString(next)
	if n < 15 || n > 128 || !utf8.ValidString(next) || strings.ContainsAny(next, "\r\n") || current == next {
		return ErrInvalid
	}
	name, err := store.AccountPasswordName(ctx, principal, org)
	if err != nil {
		return err
	}
	if name == "" {
		return ErrForbidden
	}
	organization := keyOf[Organization](org)
	checked, err := store.checkPassword(ctx, organization, name, current, principal.memberID.String())
	if err != nil {
		return err
	}
	hash, err := hashPassword(next)
	if err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		if err := managementLock(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "SELECT 1 FROM authentication_sessions WHERE id=$1 FOR SHARE", ParseRuntimeUUID(principal.sessionID)); err != nil {
			return err
		}
		member := principal.memberID.String()
		if err := authorizeAll(ctx, tx, principal, memberPasswordResource.require(actionUpdate, org, member)); err != nil {
			return err
		}
		// Compare the verified generation and its eligible owner at the write.
		tag, err := tx.Exec(ctx, `UPDATE password_credentials SET salt=$1,digest=$2,iterations=$3
 WHERE authentication_factor_id=$4 AND salt=$5 AND EXISTS(
 SELECT 1`+eligibleBindings+` AND f.id=$4 AND f.type='password' AND f.subject=$6 AND m.id=$7 AND o.id=$8)`,
			hash.salt, hash.digest, hash.iterations, keyOf[Factor](checked.factorID), checked.salt, name, principal.memberID, organization)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		return managementEvent(ctx, tx, principal, org, member, "password.change", struct{}{}, nil)
	})
}
