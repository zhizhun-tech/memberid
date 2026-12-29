package identity

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

type Kind string

const SystemOrganizationSlug = "system"

const (
	OrganizationKind        Kind = "org"
	MemberKind              Kind = "mbr"
	FactorKind              Kind = "af"
	ApplicationKind         Kind = "app"
	APIResourceKind         Kind = "api"
	ApplicationIdentityKind Kind = "aid"
	idAlphabet                   = "0123456789bcdfghjkmnpqrstvwxz"
	idWidth                      = 27
)

var ErrInvalid = errors.New("invalid identity input")

type ResourceUUID [16]byte

func validProviderID(id string) bool {
	return keyOf[Provider](id).Valid()
}

// newResourceUUID selects the allocator for current resource keys.
func newResourceUUID() (ResourceUUID, error) {
	if currentFormat == source52 {
		return newUUIDv7()
	}
	return newUUIDv4()
}

// Schemas 32 and 38 require UUIDv7 even if the live allocation policy changes.
func newV1ID(kind Kind) (string, error) {
	value, err := newUUIDv7()
	if err != nil {
		return "", err
	}
	id := value.encodeV1(kind)
	if id == "" {
		return "", ErrInvalid
	}
	return id, nil
}

func newUUIDv4() (ResourceUUID, error) {
	var value ResourceUUID
	if _, err := rand.Read(value[:]); err != nil {
		return value, err
	}
	value[6] = value[6]&0x0f | 0x40
	value[8] = value[8]&0x3f | 0x80
	return value, nil
}

func newUUIDv7() (ResourceUUID, error) {
	var value ResourceUUID
	if _, err := rand.Read(value[:]); err != nil {
		return value, err
	}
	stamp := uint64(time.Now().UnixMilli())
	for index := 5; index >= 0; index-- {
		value[index] = byte(stamp)
		stamp >>= 8
	}
	value[6] = value[6]&0x0f | 0x70
	value[8] = value[8]&0x3f | 0x80
	return value, nil
}

// Encode returns the canonical public representation of a current resource.
func (value ResourceUUID) Encode(kind Kind) string {
	if currentFormat == source52 {
		return value.encodeV1(kind)
	}
	if !knownKind(kind) || !value.isUUIDv4() {
		return ""
	}
	return pgtype.UUID{Bytes: value, Valid: true}.String()
}

// V1 is the text format of the pre-UUID schemas, their upgrade manifests
// and historical receipts. Keep it stable when the public codec changes.
func (value ResourceUUID) encodeV1(kind Kind) string {
	if !knownKind(kind) || !value.isUUIDv7() {
		return ""
	}
	number, base, remainder := new(big.Int).SetBytes(value[:]), big.NewInt(int64(len(idAlphabet))), new(big.Int)
	var suffix [idWidth]byte
	for index := len(suffix) - 1; index >= 0; index-- {
		number.QuoRem(number, base, remainder)
		suffix[index] = idAlphabet[remainder.Int64()]
	}
	return string(kind) + "_" + string(suffix[:])
}

func ValidID(id string, kind Kind) bool {
	_, ok := DecodeID(id, kind)
	return ok
}

func (value ResourceUUID) isUUIDv4() bool { return value[6]>>4 == 4 && value[8]>>6 == 2 }

func (value ResourceUUID) isUUIDv7() bool { return value[6]>>4 == 7 && value[8]>>6 == 2 }

func DecodeID(id string, kind Kind) (ResourceUUID, bool) {
	if currentFormat == source52 {
		return decodeV1(id, kind)
	}
	if !knownKind(kind) {
		return ResourceUUID{}, false
	}
	raw := ParseResourceUUID(id)
	return raw.Bytes, raw.Valid
}

// ParseResourceUUID validates a permanent ID before its kind is known.
func ParseResourceUUID(id string) pgtype.UUID {
	raw := ParseRuntimeUUID(id)
	if !raw.Valid || !ResourceUUID(raw.Bytes).isUUIDv4() {
		return pgtype.UUID{}
	}
	return raw
}

func validV1ID(id string, kind Kind) bool {
	_, ok := decodeV1(id, kind)
	return ok
}

func decodeV1(id string, kind Kind) (ResourceUUID, bool) {
	var value ResourceUUID
	prefix, suffix, ok := strings.Cut(id, "_")
	if !ok || !knownKind(kind) || prefix != string(kind) || len(suffix) != idWidth {
		return ResourceUUID{}, false
	}
	number, base := new(big.Int), big.NewInt(int64(len(idAlphabet)))
	for index := range len(suffix) {
		digit := strings.IndexByte(idAlphabet, suffix[index])
		if digit < 0 {
			return ResourceUUID{}, false
		}
		number.Mul(number, base).Add(number, big.NewInt(int64(digit)))
	}
	if number.BitLen() > 128 {
		return ResourceUUID{}, false
	}
	number.FillBytes(value[:])
	return value, value.isUUIDv7()
}

func knownKind(kind Kind) bool {
	return kind == OrganizationKind || kind == MemberKind || kind == FactorKind || kind == ApplicationKind || kind == ApplicationIdentityKind || kind == APIResourceKind
}

// ValidUUID checks UUID shape without case or version restrictions for caller keys and slug exclusion.
func ValidUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	decoded, err := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
	return err == nil && len(decoded) == 16
}
