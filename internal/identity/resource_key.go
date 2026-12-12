package identity

import (
	"strings"

	"github.com/jackc/pgx/v5/pgtype"
)

// Resource keys carry the resource type in Go and only the UUID on the wire to
// PostgreSQL. OIDC and SAML registrations share the application ID space.
type resource interface {
	Organization | Member | Factor | OIDCApplication | SAMLServiceProvider | ApplicationIdentity | APIResource | Provider | Binding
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

func (key resourceKey[T]) kind() Kind {
	var record T
	switch any(record).(type) {
	case Provider, Binding:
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
	if _, provider := any(*new(T)).(Provider); provider && public != strings.ToLower(public) {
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
	if !value.Valid || !binding && !ResourceUUID(value.Bytes).valid() {
		*key = resourceKey[T]{}
		return ErrInvalid
	}
	key.value = value
	return nil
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
