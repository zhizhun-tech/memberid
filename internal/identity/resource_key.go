package identity

import "github.com/jackc/pgx/v5/pgtype"

// Resource keys carry the resource type in Go and only the UUID on the wire to
// PostgreSQL. OIDC and SAML registrations share the application ID space.
type resource interface {
	Organization | Member | Factor | OIDCApplication | SAMLServiceProvider | ApplicationIdentity | APIResource
}

type resourceKey[T resource] ResourceUUID

func (key resourceKey[T]) kind() Kind {
	var record T
	switch any(record).(type) {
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

func keyOf[T resource](public string) resourceKey[T] {
	var key resourceKey[T]
	value, ok := DecodeID(public, key.kind())
	if !ok {
		return key
	}
	return resourceKey[T](value)
}

func (key resourceKey[T]) UUIDValue() (pgtype.UUID, error) {
	if !ResourceUUID(key).valid() {
		return pgtype.UUID{}, ErrInvalid
	}
	return pgtype.UUID{Bytes: key, Valid: true}, nil
}

func (key *resourceKey[T]) ScanUUID(value pgtype.UUID) error {
	if !value.Valid || !ResourceUUID(value.Bytes).valid() {
		return ErrInvalid
	}
	*key = resourceKey[T](value.Bytes)
	return nil
}

func (key resourceKey[T]) String() string {
	return ResourceUUID(key).Encode(key.kind())
}
