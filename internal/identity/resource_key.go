package identity

import (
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
	Organization | OrganizationDomain | MemberField | Member | MemberGroup | Factor | OIDCApplication | SAMLServiceProvider | ApplicationIdentity | APIResource | APIScope | Provider | Binding | APIDelegation | APIVerifier | VerifierCredential | LogoutDestination | ServiceAccount | ServiceClient | TrustBinding | ServiceKey | ContinuingPolicy | ContinuingGrant
}

// An invalid key is distinct from a historical all-zero binding UUID.
type resourceKey[T resource] struct{ value pgtype.UUID }

type OrganizationID = resourceKey[Organization]
type MemberID = resourceKey[Member]
type GroupID = resourceKey[MemberGroup]
type FactorID = resourceKey[Factor]
type ApplicationID = resourceKey[OIDCApplication]
type ApplicationIdentityID = resourceKey[ApplicationIdentity]
type ServiceAccountID = resourceKey[ServiceAccount]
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
	case OrganizationDomain, MemberField, APIScope, Provider, Binding, APIDelegation, MemberGroup, APIVerifier, VerifierCredential, LogoutDestination, ServiceAccount, ServiceClient, TrustBinding, ServiceKey, ContinuingPolicy, ContinuingGrant:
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
	return parseResource[T](public, currentFormat)
}

type idFormat int

const (
	canonical idFormat = iota
	source52
)

func parseResource[T resource](public string, format idFormat) resourceKey[T] {
	var key resourceKey[T]
	if kind := key.kind(); format == source52 && kind != "" {
		value, ok := decodeV1(public, kind)
		key.value = pgtype.UUID{Bytes: value, Valid: ok}
		return key
	}
	raw := ParseRuntimeUUID(public)
	if err := key.scan(raw, format); err != nil {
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
	return key.scan(value, currentFormat)
}
func (key *resourceKey[T]) scan(value pgtype.UUID, format idFormat) error {
	ok := ResourceUUID(value.Bytes).isUUIDv4()
	if format == source52 {
		_, binding := any(*new(T)).(Binding)
		ok = binding || ResourceUUID(value.Bytes).isUUIDv7()
	}
	if !value.Valid || !ok {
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
	return key.format(currentFormat)
}
func (key resourceKey[T]) format(format idFormat) string {
	if !key.Valid() {
		return ""
	}
	if kind := key.kind(); format == source52 && kind != "" {
		return ResourceUUID(key.value.Bytes).encodeV1(kind)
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
func ScanKey[T resource](dest *string) pgtype.UUIDScanner {
	return keyScanner[T]{format: currentFormat, dest: dest}
}

// ScanOptionalKey maps a SQL NULL to an absent public field.
func ScanOptionalKey[T resource](dest *string) pgtype.UUIDScanner {
	return keyScanner[T]{format: currentFormat, dest: dest, optional: true}
}

type keyScanner[T resource] struct {
	dest     *string
	format   idFormat
	optional bool
}

func (s keyScanner[T]) ScanUUID(value pgtype.UUID) error {
	if !value.Valid && s.optional {
		*s.dest = ""
		return nil
	}
	var key resourceKey[T]
	if err := key.scan(value, s.format); err != nil {
		return err
	}
	*s.dest = key.format(s.format)
	return nil
}

func publicKeys[T resource](keys []resourceKey[T]) []string {
	ids := make([]string, len(keys))
	for i, k := range keys {
		ids[i] = k.String()
	}
	return ids
}
