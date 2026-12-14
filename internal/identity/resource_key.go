package identity

import (
	"strings"

	"github.com/jackc/pgx/v5/pgtype"
)

// ParseRuntimeUUID binds an opaque protocol handle to a UUID column. Accept
// only its exact wire spelling. Invalid inputs bind NULL, matching no key.
// Callers using an optional filter must reject nonempty invalid values first.
func ParseRuntimeUUID(value string) pgtype.UUID {
	var id pgtype.UUID
	if len(value) != 36 || id.Scan(value) != nil || id.String() != value {
		return pgtype.UUID{}
	}
	return id
}

// Resource keys carry the resource type in Go and only the UUID on the wire to
// PostgreSQL. OIDC and SAML registrations share the application ID space.
type resource interface {
	Organization | Member | Factor | OIDCApplication | SAMLServiceProvider | ApplicationIdentity | APIResource | Provider | Binding | APIDelegation
}

// An invalid key is distinct from a historical all-zero binding UUID.
type resourceKey[T resource] struct{ value pgtype.UUID }

type OrganizationID = resourceKey[Organization]
type MemberID = resourceKey[Member]
type FactorID = resourceKey[Factor]
type ApplicationID = resourceKey[OIDCApplication]
type ApplicationIdentityID = resourceKey[ApplicationIdentity]
type APIResourceID = resourceKey[APIResource]
type ProviderID = resourceKey[Provider]
type BindingID = resourceKey[Binding]

func newResourceKey[T resource]() (resourceKey[T], error) {
	raw, err := newResourceUUID()
	if err != nil {
		return resourceKey[T]{}, err
	}
	return resourceKey[T]{value: pgtype.UUID{Bytes: raw, Valid: true}}, nil
}

func (key resourceKey[T]) kind() Kind {
	var record T
	switch any(record).(type) {
	case Provider, Binding, APIDelegation:
		return ""
	case Organization:
		return OrganizationKind
	case Member:
		return MemberKind
	case Factor:
		return FactorKind
	case OIDCApplication, SAMLServiceProvider:
		return ApplicationKind
	case ApplicationIdentity:
		return ApplicationIdentityKind
	case APIResource:
		return APIResourceKind
	}
	panic("unknown resource type")
}

// ParseKey returns an invalid key on malformed input. Both store operations
// and the pgx encoder reject invalid keys before executing a query.
func ParseKey[T resource](public string) resourceKey[T] {
	var key resourceKey[T]
	if kind := key.kind(); kind != "" {
		value, ok := DecodeID(public, kind)
		key.value = pgtype.UUID{Bytes: value, Valid: ok}
		return key
	}
	var raw pgtype.UUID
	if !ValidUUID(public) || raw.Scan(public) != nil {
		return key
	}
	if _, binding := any(*new(T)).(Binding); !binding && public != strings.ToLower(public) {
		return key
	}
	if err := key.ScanUUID(raw); err != nil {
		return resourceKey[T]{}
	}
	return key
}

func keyOf[T resource](public string) resourceKey[T] {
	return ParseKey[T](public)
}

func (key resourceKey[T]) Valid() bool { return key.value.Valid }

func (key resourceKey[T]) UUIDValue() (pgtype.UUID, error) {
	if !key.Valid() {
		return pgtype.UUID{}, ErrInvalid
	}
	return key.value, nil
}

func (key *resourceKey[T]) ScanUUID(value pgtype.UUID) error {
	_, binding := any(*new(T)).(Binding)
	if !value.Valid || !binding && !ResourceUUID(value.Bytes).isUUIDv7() {
		*key = resourceKey[T]{}
		return ErrInvalid
	}
	key.value = value
	return nil
}

// canonicalUUID is the lowercase, hyphenated UUID used in versioned internal
// inputs. It never invokes a public resource formatter.
func (key resourceKey[T]) canonicalUUID() string {
	return key.value.String()
}

func (key resourceKey[T]) String() string {
	if !key.Valid() {
		return ""
	}
	if kind := key.kind(); kind != "" {
		return ResourceUUID(key.value.Bytes).Encode(kind)
	}
	return key.value.String()
}

// OptionalKey binds an omitted optional input as NULL. A malformed non-empty
// value must still fail encoding instead of disabling a query filter.
func OptionalKey[T resource](public string) *resourceKey[T] {
	if public == "" {
		return nil
	}
	key := ParseKey[T](public)
	return &key
}

// ParseKeys preserves element order and rejects invalid entries during encoding.
func ParseKeys[T resource](values []string) []resourceKey[T] {
	keys := make([]resourceKey[T], len(values))
	for i, value := range values {
		keys[i] = ParseKey[T](value)
	}
	return keys
}

// ScanKey projects a native UUID directly into a public response field.
func ScanKey[T resource](dest *string) pgtype.UUIDScanner { return keyScanner[T]{dest: dest} }

// ScanOptionalKey maps a SQL NULL to an absent public field.
func ScanOptionalKey[T resource](dest *string) pgtype.UUIDScanner {
	return keyScanner[T]{dest: dest, optional: true}
}

type keyScanner[T resource] struct {
	dest     *string
	optional bool
}

func (s keyScanner[T]) ScanUUID(value pgtype.UUID) error {
	if !value.Valid && s.optional {
		*s.dest = ""
		return nil
	}
	var key resourceKey[T]
	if err := key.ScanUUID(value); err != nil {
		return err
	}
	*s.dest = key.String()
	return nil
}

func publicKeys[T resource](keys []resourceKey[T]) []string {
	ids := make([]string, len(keys))
	for i, k := range keys {
		ids[i] = k.String()
	}
	return ids
}
