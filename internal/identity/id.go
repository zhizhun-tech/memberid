package identity

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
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

func NewID(kind Kind) (string, error) {
	if !knownKind(kind) {
		return "", ErrInvalid
	}
	value, err := newResourceUUID()
	if err != nil {
		return "", err
	}
	return value.Encode(kind), nil
}

func validProviderID(id string) bool {
	return ValidUUID(id) && id[14] == '7' && strings.ContainsRune("89ab", rune(id[19])) && id == strings.ToLower(id)
}

func newProviderID() (string, error) {
	v, err := newResourceUUID()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", v[:4], v[4:6], v[6:8], v[8:10], v[10:]), nil
}

func newResourceUUID() (ResourceUUID, error) {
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

// Encode preserves the public spelling, including leading zero digits.
func (value ResourceUUID) Encode(kind Kind) string {
	if !knownKind(kind) || !value.valid() {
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

func (value ResourceUUID) valid() bool { return value[6]>>4 == 7 && value[8]>>6 == 2 }

func DecodeID(id string, kind Kind) (ResourceUUID, bool) {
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
	return value, value.valid()
}

func knownKind(kind Kind) bool {
	return kind == OrganizationKind || kind == MemberKind || kind == FactorKind || kind == ApplicationKind || kind == ApplicationIdentityKind || kind == APIResourceKind
}

// ValidUUID validates the canonical textual shape used by opaque binding and protocol identifiers.
func ValidUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	decoded, err := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
	return err == nil && len(decoded) == 16
}
