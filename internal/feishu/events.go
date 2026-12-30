package feishu

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
)

var ErrEvent = errors.New("invalid Feishu directory event")

type Event struct {
	ID, Kind, OpenID string
	CreatedMS        int64
}

func (e Event) Departure() bool { return e.Kind == "contact.user.deleted_v3" }

type EventHandler func(context.Context, Event) error

type envelope struct {
	Schema                 string
	Type, Challenge, Token string
	Header                 struct {
		App     string `json:"app_id"`
		Tenant  string `json:"tenant_key"`
		Token   string
		ID      string `json:"event_id"`
		Kind    string `json:"event_type"`
		Created string `json:"create_time"`
	}
	Event struct {
		Object struct {
			OpenID string `json:"open_id"`
		}
	}
}

func (v envelope) directoryEvent(app, tenant string) (Event, error) {
	h := v.Header
	at, err := strconv.ParseInt(h.Created, 10, 64)
	id := v.Event.Object.OpenID
	if err != nil || at <= 0 || v.Schema != "2.0" || h.App != app || h.Tenant != tenant || !identifier.MatchString(h.ID) || !identifier.MatchString(id) {
		return Event{}, ErrEvent
	}
	switch h.Kind {
	case "contact.user.created_v3", "contact.user.updated_v3", "contact.user.deleted_v3":
		return Event{h.ID, h.Kind, id, at}, nil
	default:
		return Event{}, ErrEvent
	}
}

type Callback struct{ Token, EncryptionKey string }

func (c Callback) Valid() bool { return ValidSecret(c.Token) && ValidSecret(c.EncryptionKey) }

// Verify the signature over the exact request bytes. Feishu's initial
// encrypted URL challenge can omit the signature and never carries an event.
func (c Callback) Receive(header http.Header, body []byte, app, tenant string) (*Event, []byte, error) {
	if !c.Valid() {
		return nil, nil, ErrEvent
	}
	signature := header.Get("X-Lark-Signature")
	if signature != "" {
		ts, nonce := header.Get("X-Lark-Request-Timestamp"), header.Get("X-Lark-Request-Nonce")
		got, err := hex.DecodeString(signature)
		h := sha256.New()
		h.Write([]byte(ts + nonce + c.EncryptionKey))
		h.Write(body)
		if ts == "" || nonce == "" || err != nil || subtle.ConstantTimeCompare(got, h.Sum(nil)) != 1 {
			return nil, nil, ErrEvent
		}
	}
	var outer struct{ Encrypt string }
	if json.Unmarshal(body, &outer) != nil {
		return nil, nil, ErrEvent
	}
	buf, err := base64.StdEncoding.DecodeString(outer.Encrypt)
	if err != nil || len(buf) < 2*aes.BlockSize || len(buf)%aes.BlockSize != 0 {
		return nil, nil, ErrEvent
	}
	key := sha256.Sum256([]byte(c.EncryptionKey))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, nil, ErrEvent
	}
	plain := buf[aes.BlockSize:]
	cipher.NewCBCDecrypter(block, buf[:aes.BlockSize]).CryptBlocks(plain, plain)
	n := int(plain[len(plain)-1])
	if n == 0 || n > aes.BlockSize {
		return nil, nil, ErrEvent
	}
	for _, b := range plain[len(plain)-n:] {
		if int(b) != n {
			return nil, nil, ErrEvent
		}
	}
	var v envelope
	if json.Unmarshal(plain[:len(plain)-n], &v) != nil {
		return nil, nil, ErrEvent
	}
	if v.Type == "url_verification" {
		if v.Challenge == "" || subtle.ConstantTimeCompare([]byte(v.Token), []byte(c.Token)) != 1 {
			return nil, nil, ErrEvent
		}
		reply, err := json.Marshal(map[string]string{"challenge": v.Challenge})
		return nil, reply, err
	}
	if signature == "" || subtle.ConstantTimeCompare([]byte(v.Header.Token), []byte(c.Token)) != 1 {
		return nil, nil, ErrEvent
	}
	event, err := v.directoryEvent(app, tenant)
	if err != nil {
		return nil, nil, err
	}
	return &event, []byte("{}"), nil
}
