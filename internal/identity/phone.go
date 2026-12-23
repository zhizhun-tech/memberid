package identity

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/zhizhun-tech/memberid/internal/authevent"
)

var (
	ErrVerificationCommitUnconfirmed = errors.New("phone verification commit unconfirmed")
	ErrPhoneChallenge                = errors.New("invalid or expired phone challenge")
	ErrRateLimited                   = errors.New("phone verification rate limit reached")
	ErrDeliveryUnavailable           = errors.New("phone delivery unavailable")
)

type SMSSender interface {
	Send(ctx context.Context, phone, code string, minutes int) error
}

// Verification is server-local evidence. It is neither a token nor Member authorization.
type Verification struct {
	Factor          Factor    `json:"factor"`
	AuthenticatedAt time.Time `json:"authenticatedAt"`
	Method          string    `json:"method"`
	// ProviderName is a display-only snapshot from the verified provider response.
	ProviderName string `json:"providerName,omitempty"`
}

func verifiedProviderName(name string) string {
	if !validText(name, 128) {
		return ""
	}
	return name
}

type PhoneChallenge struct {
	ID         string
	ExpiresAt  time.Time
	RetryAfter time.Duration
}

type PhoneVerifier struct {
	events *authevent.Recorder
	store  *Store
	key    []byte
	sender SMSSender
	now    func() time.Time
	limits PhoneSendLimits
}

func NewPhoneVerifier(store *Store, key []byte, sender SMSSender, limits PhoneSendLimits) (*PhoneVerifier, error) {
	if store == nil || len(key) != 32 || sender == nil {
		return nil, ErrInvalid
	}
	limits, err := limits.WithDefaults()
	if err != nil {
		return nil, err
	}
	return &PhoneVerifier{limits: limits, store: store, key: append([]byte(nil), key...), sender: sender, now: time.Now}, nil
}

func NormalizePhone(number string) (string, error) {
	value := strings.TrimPrefix(number, "+86")
	if len(value) != 11 || value[0] != '1' || value[1] < '3' || value[1] > '9' {
		return "", ErrInvalid
	}
	for _, digit := range value {
		if digit < '0' || digit > '9' {
			return "", ErrInvalid
		}
	}
	return "+86" + value, nil
}

func (verifier *PhoneVerifier) codeMAC(id, phone, binding, code string) []byte {
	mac := hmac.New(sha256.New, verifier.key)
	_, _ = mac.Write([]byte(id + "\x00" + phone + "\x00" + binding + "\x00" + code))
	return mac.Sum(nil)
}

func (verifier *PhoneVerifier) Start(ctx context.Context, binding, number string, source PhoneSendSource, minutes int) (challengeResult PhoneChallenge, resultErr error) {
	accepted := false
	defer func() {
		if !accepted && resultErr != nil {
			verifier.recordSend(ctx, resultErr)
		}
	}()
	phone, err := NormalizePhone(number)
	if err != nil || minutes < 1 || minutes > 10 || !validText(binding, 256) || len(binding) < 32 {
		return PhoneChallenge{}, ErrInvalid
	}
	hashes, err := verifier.sendHashes(source)
	if err != nil {
		return PhoneChallenge{}, err
	}
	var entropy [32]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return PhoneChallenge{}, err
	}
	id := base64.RawURLEncoding.EncodeToString(entropy[:])
	value, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return PhoneChallenge{}, err
	}
	code := fmt.Sprintf("%06d", value.Int64())
	var challenge PhoneChallenge
	bindingHash := sha256.Sum256([]byte(binding))
	err = pgx.BeginFunc(ctx, verifier.store.pool, func(tx pgx.Tx) error {
		// Serialize quota admission across replicas, releasing before provider I/O.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('phone-send-budget',0))"); err != nil {
			return err
		}
		now := verifier.now().UTC()
		challenge = PhoneChallenge{ID: id, ExpiresAt: now.Add(time.Duration(minutes) * time.Minute), RetryAfter: time.Minute}
		if err := verifier.checkSendLimits(ctx, tx, phone, bindingHash[:], hashes, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE phone_challenges SET consumed_at=$2 WHERE phone_number=$1 AND consumed_at IS NULL", phone, now); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "INSERT INTO phone_challenges(id,phone_number,binding_hash,code_mac,created_at,expires_at,browser_hash,source_hash,client_hash) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)", id, phone, bindingHash[:], verifier.codeMAC(id, phone, binding, code), now, challenge.ExpiresAt, hashes.browser, hashes.source, hashes.client)
		return err
	})
	if err != nil {
		return PhoneChallenge{}, err
	}
	if err := verifier.sender.Send(ctx, phone, code, minutes); err != nil {
		return PhoneChallenge{}, ErrDeliveryUnavailable
	}
	accepted = true
	verifier.recordSend(ctx, nil)
	result, err := verifier.store.pool.Exec(ctx, "UPDATE phone_challenges SET ready=true WHERE id=$1 AND consumed_at IS NULL AND expires_at>$2", id, verifier.now())
	if err != nil {
		return PhoneChallenge{}, err
	}
	if result.RowsAffected() != 1 {
		return PhoneChallenge{}, ErrDeliveryUnavailable
	}
	return challenge, nil
}

func (verifier *PhoneVerifier) Verify(ctx context.Context, binding, id, code string) (Verification, error) {
	return verifier.VerifyAndApply(ctx, binding, id, code, nil)
}

// VerifyAndApply consumes a correct challenge and applies its account operation
// in one transaction. A failed operation creates no factor or binding. Incorrect
// codes commit their attempt count without calling apply. The result stays internal.
func (verifier *PhoneVerifier) VerifyAndApply(ctx context.Context, binding, id, code string, apply func(pgx.Tx, Verification) error) (Verification, error) {
	if len(id) != 43 || len(code) != 6 || !validText(binding, 256) || len(binding) < 32 {
		return Verification{}, ErrPhoneChallenge
	}
	for _, digit := range code {
		if digit < '0' || digit > '9' {
			return Verification{}, ErrPhoneChallenge
		}
	}
	now := verifier.now().UTC()
	bindingHash := sha256.Sum256([]byte(binding))
	denied := false
	applied := false
	var verified Verification
	err := pgx.BeginFunc(ctx, verifier.store.pool, func(tx pgx.Tx) error {
		var phone string
		var expected []byte
		err := tx.QueryRow(ctx, "SELECT phone_number,code_mac FROM phone_challenges WHERE id=$1 AND binding_hash=$2 AND ready AND consumed_at IS NULL AND expires_at>$3 AND attempts<5 FOR UPDATE", id, bindingHash[:], now).Scan(&phone, &expected)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrPhoneChallenge
		}
		if err != nil {
			return err
		}
		if !hmac.Equal(expected, verifier.codeMAC(id, phone, binding, code)) {
			denied = true
			_, err := tx.Exec(ctx, "UPDATE phone_challenges SET attempts=attempts+1 WHERE id=$1", id)
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE phone_challenges SET consumed_at=$2 WHERE id=$1", id, now); err != nil {
			return err
		}
		factor, err := ensureFactor(ctx, tx, "phone", "", phone)
		if err != nil {
			return err
		}
		verified = Verification{Factor: factor, AuthenticatedAt: now.Truncate(time.Second), Method: "sms"}
		if apply != nil {
			if err := apply(tx, verified); err != nil {
				return err
			}
		}
		applied = true
		return nil
	})
	// A failed attempt write is operational failure too. Only a confirmed
	// commit can turn a wrong code into the ordinary credential rejection.
	if err != nil {
		var serverError *pgconn.PgError
		if applied && !errors.As(err, &serverError) && !errors.Is(err, pgx.ErrTxCommitRollback) {
			return Verification{}, fmt.Errorf("%w: %w", ErrVerificationCommitUnconfirmed, err)
		}
		return Verification{}, err
	}
	if denied {
		return Verification{}, ErrPhoneChallenge
	}
	return verified, nil
}

func (store *Store) CleanupPhoneChallenges(ctx context.Context) error {
	_, err := store.pool.Exec(ctx, "DELETE FROM phone_challenges WHERE expires_at<clock_timestamp()-interval '1 hour'")
	return err
}

// SetEventRecorder configures delivery before serving requests.
func (verifier *PhoneVerifier) SetEventRecorder(recorder *authevent.Recorder) {
	verifier.events = recorder
}

func (verifier *PhoneVerifier) recordSend(ctx context.Context, err error) {
	event := authevent.FromContext(ctx)
	event.Type, event.Method, event.Outcome = "sms.send", "sms", "succeeded"
	if err != nil {
		event.Outcome, event.ReasonCode = "failed", "backendUnavailable"
		switch {
		case errors.Is(err, ErrRateLimited):
			event.Outcome, event.ReasonCode = "rejected", "sendRateLimited"
		case errors.Is(err, ErrInvalid):
			event.Outcome, event.ReasonCode = "rejected", "invalidRequest"
		case errors.Is(err, ErrDeliveryUnavailable):
			event.ReasonCode = "providerUnavailable"
		}
	}
	verifier.events.Offer(event)
}
