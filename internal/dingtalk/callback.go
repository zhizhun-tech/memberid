package dingtalk

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Callback implements DingTalk's application-level HTTP subscription format.
// The envelope owner is the AppKey. Employee events also name the corporation.
// https://github.com/open-dingtalk/DingTalk-Callback-Crypto
type Callback struct {
	Token         string `json:"token"`
	EncryptionKey string `json:"encryptionKey"`
}

// Only fixed categories may cross the logging boundary. Never wrap input
// values, JSON decoder messages or provider errors in a callbackFailure.
type callbackFailure string

func (callbackFailure) Error() string { return "invalid DingTalk callback" }

func CallbackFailureReason(err error) string {
	var failure callbackFailure
	if errors.As(err, &failure) {
		return string(failure)
	}
	return ""
}

const errCallback = callbackFailure("callback_key")

func (c Callback) Valid() bool {
	if !validValue(c.Token, 256) || len(c.EncryptionKey) != 43 {
		return false
	}
	for _, ch := range c.EncryptionKey {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9') {
			return false
		}
	}
	return true
}

func (c Callback) signature(timestamp, nonce, encrypted string) string {
	fields := []string{c.Token, timestamp, nonce, encrypted}
	slices.Sort(fields)
	digest := sha1.Sum([]byte(strings.Join(fields, ""))) // Required by the provider's wire format.
	return hex.EncodeToString(digest[:])
}

func (c Callback) block() (cipher.Block, []byte, error) {
	if !c.Valid() {
		return nil, nil, errCallback
	}
	key, err := base64.RawStdEncoding.DecodeString(c.EncryptionKey)
	if err != nil {
		return nil, nil, errCallback
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, errCallback
	}
	return block, key[:aes.BlockSize], nil
}

func (c Callback) open(query url.Values, body []byte, client string) ([]byte, error) {
	var envelope struct {
		Encrypt string `json:"encrypt"`
	}
	// DingTalk can send the same signature under both names on URL checks.
	signature, alias := query["signature"], query["msg_signature"]
	if len(signature) == 0 {
		signature = alias
	} else if len(alias) != 0 && !slices.Equal(signature, alias) {
		return nil, callbackFailure("signature_alias")
	}
	timestamp, nonce := query.Get("timestamp"), query.Get("nonce")
	if len(signature) != 1 || len(query["timestamp"]) != 1 || len(query["nonce"]) != 1 || !validValue(nonce, 256) {
		return nil, callbackFailure("parameters")
	}
	if json.Unmarshal(body, &envelope) != nil || envelope.Encrypt == "" {
		return nil, callbackFailure("envelope")
	}
	if n, err := strconv.ParseInt(timestamp, 10, 64); err != nil || n <= 0 || subtle.ConstantTimeCompare([]byte(signature[0]), []byte(c.signature(timestamp, nonce, envelope.Encrypt))) != 1 {
		return nil, callbackFailure("signature")
	}
	block, iv, err := c.block()
	if err != nil {
		return nil, err
	}
	data, err := base64.StdEncoding.DecodeString(envelope.Encrypt)
	if err != nil || len(data) == 0 || len(data)%32 != 0 {
		return nil, callbackFailure("ciphertext")
	}
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(data, data)
	pad := int(data[len(data)-1])
	if pad < 1 || pad > 32 || !bytes.Equal(data[len(data)-pad:], bytes.Repeat([]byte{byte(pad)}, pad)) {
		return nil, callbackFailure("ciphertext")
	}
	data = data[:len(data)-pad]
	if len(data) < 20 || uint64(binary.BigEndian.Uint32(data[16:20]))+20+uint64(len(client)) != uint64(len(data)) || !bytes.HasSuffix(data, []byte(client)) {
		return nil, callbackFailure("application")
	}
	return data[20 : len(data)-len(client)], nil
}

// Receive returns no event for a verified URL check or an unrelated subscription.
// Delivery time and query nonce are never used as employee event IDs or clocks.
func (c Callback) Receive(query url.Values, body []byte, client, corp string) (*DirectoryEvent, error) {
	data, err := c.open(query, body, client)
	if err != nil {
		return nil, err
	}
	var raw struct {
		Type      string          `json:"EventType"`
		ID        string          `json:"eventId"`
		Time      int64           `json:"EventTime"`
		Timestamp json.RawMessage `json:"timeStamp"`
		Corp      string          `json:"CorpId"`
		Users     []string        `json:"userId"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		var mismatch *json.UnmarshalTypeError
		if errors.As(err, &mismatch) {
			switch mismatch.Field {
			case "EventType", "eventId", "EventTime", "CorpId", "userId":
				return nil, callbackFailure("type_" + mismatch.Field)
			}
		}
		return nil, callbackFailure("event_json")
	}
	if !validValue(raw.Type, 128) {
		return nil, callbackFailure("event_type")
	}
	if raw.Corp != "" && raw.Corp != corp {
		return nil, callbackFailure("corporation")
	}
	if !supportedDirectoryEvent(raw.Type) {
		return nil, nil
	}
	// Some notifications only carry the event body's millisecond timestamp.
	// The query timestamp belongs to the delivery and can change on retry.
	if raw.Time == 0 && len(raw.Timestamp) != 0 {
		var ms json.Number
		if json.Unmarshal(raw.Timestamp, &ms) != nil || len(ms) != 13 {
			return nil, callbackFailure("invalid_timeStamp")
		}
		raw.Time, err = ms.Int64()
		if err != nil || raw.Time <= 0 {
			return nil, callbackFailure("invalid_timeStamp")
		}
	}
	var invalid []string
	if raw.Corp != corp {
		invalid = append(invalid, "CorpId")
	}
	if raw.Time <= 0 {
		invalid = append(invalid, "EventTime")
	}
	if !validValue(raw.ID, 512) {
		invalid = append(invalid, "eventId")
	}
	if len(raw.Users) == 0 {
		invalid = append(invalid, "userId")
	}
	if len(invalid) != 0 {
		return nil, callbackFailure("invalid_" + strings.Join(invalid, "_"))
	}
	return &DirectoryEvent{ID: raw.ID, Type: raw.Type, CorpID: raw.Corp, UserIDs: raw.Users, BornTime: raw.Time}, nil
}

func (c Callback) seal(client, message string) ([]byte, error) {
	block, iv, err := c.block()
	if err != nil {
		return nil, err
	}
	data := make([]byte, 20, 20+len(message)+len(client)+32)
	rand.Read(data[:16])
	binary.BigEndian.PutUint32(data[16:], uint32(len(message)))
	data = append(data, message...)
	data = append(data, client...)
	pad := 32 - len(data)%32
	data = append(data, bytes.Repeat([]byte{byte(pad)}, pad)...)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(data, data)
	encrypted := base64.StdEncoding.EncodeToString(data)
	timestamp, nonce := strconv.FormatInt(time.Now().Unix(), 10), rand.Text()
	return json.Marshal(map[string]string{"msg_signature": c.signature(timestamp, nonce, encrypted), "timeStamp": timestamp, "nonce": nonce, "encrypt": encrypted})
}

// Acknowledge returns the same encrypted success for a URL check and a committed event.
func (c Callback) Acknowledge(client string) ([]byte, error) { return c.seal(client, "success") }
