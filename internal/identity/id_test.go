package identity

import (
	"strings"
	"testing"
)

// NewID supplies formatted fixtures for codec and historical schema tests.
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

func requireV1ID(t *testing.T, id string, kind Kind) ResourceUUID {
	t.Helper()
	raw, ok := decodeV1(id, kind)
	if !ok || raw[6]>>4 != 7 || raw[8]>>6 != 2 || raw.encodeV1(kind) != id {
		t.Fatalf("expected a canonical historical %s UUIDv7, got %q", kind, id)
	}
	return raw
}

func TestHistoricalResourceIDCodec(t *testing.T) {
	raw := ResourceUUID{0x01, 0x95, 0x35, 0xd9, 0x3d, 0xf7, 0x79, 0xfb, 0xb4, 0x66, 0xfa, 0x90, 0x7f, 0xa1, 0x7f, 0x9b}
	for kind, prefix := range map[Kind]string{
		OrganizationKind: "org", MemberKind: "mbr", FactorKind: "af",
		ApplicationKind: "app", ApplicationIdentityKind: "aid", APIResourceKind: "api",
	} {
		id := prefix + "_00jsckx0jw4bb31md670kvqht64"
		if decoded, ok := decodeV1(id, kind); !ok || decoded != raw || raw.encodeV1(kind) != id {
			t.Fatalf("historical %s ID changed", prefix)
		}
	}
	for _, id := range []string{"mbr_00jsckx0jw4bb31md670kvqht64", "app_00JSCKX0JW4BB31MD670KVQHT64", "019535d9-3df7-79fb-b466-fa907fa17f9b", "app_000000000000000000000000000"} {
		if validV1ID(id, ApplicationKind) {
			t.Fatalf("accepted invalid historical ID %q", id)
		}
	}
}

func TestIdentifiers(t *testing.T) {
	if ValidID("mbr_root", MemberKind) || ValidID("org_system", OrganizationKind) {
		t.Fatal("accepted legacy identity")
	}
	seen := map[string]bool{}
	for _, kind := range []Kind{OrganizationKind, MemberKind, FactorKind, ApplicationKind, ApplicationIdentityKind, APIResourceKind} {
		for range 100 {
			id, err := NewID(kind)
			if err != nil || !ValidID(id, kind) || seen[id] {
				t.Fatalf("invalid or duplicate generated identifier: %q, %v", id, err)
			}
			decoded, ok := DecodeID(id, kind)
			if !ok || decoded.Encode(kind) != id {
				t.Fatal("resource ID did not round trip")
			}
			seen[id] = true
			if ValidID(id, Kind("unknown")) {
				t.Fatal("accepted unknown identifier kind")
			}
			for _, bad := range []string{"A" + id[1:], id + "0", string(kind) + "_" + strings.Repeat("z", idWidth), string(kind) + "_" + strings.Repeat("0", idWidth)} {
				if ValidID(bad, kind) {
					t.Fatalf("accepted invalid identifier %q", bad)
				}
			}
		}
	}
	if _, err := NewID(Kind("unknown")); err != ErrInvalid {
		t.Fatal("accepted unknown generator kind")
	}
}

func TestNames(t *testing.T) {
	for _, test := range []struct {
		value string
		valid bool
	}{
		{"Example team", true}, {"示例组织", true}, {"", false}, {"  ", false}, {"line\nbreak", false}, {string([]byte{0xff}), false}, {strings.Repeat("a", 129), false},
	} {
		if validText(test.value, 128) != test.valid {
			t.Errorf("unexpected validity for %q", test.value)
		}
	}
}

func TestTypedResourceKeys(t *testing.T) {
	value, err := newResourceUUID()
	if err != nil {
		t.Fatal(err)
	}
	org := ParseKey[Organization](value.Encode(OrganizationKind))
	if !org.Valid() || !ParseKey[Member](org.String()).Valid() {
		t.Fatal("UUID spelling must not determine resource kind")
	}
	if _, err := ParseKey[Member]("mbr_" + org.String()).UUIDValue(); err != ErrInvalid {
		t.Fatal("invalid key reached database")
	}
	app := ParseKey[OIDCApplication](value.Encode(ApplicationKind))
	if !app.Valid() || ParseKey[SAMLServiceProvider](app.String()).String() != app.String() {
		t.Fatal("application ID spaces diverged")
	}
	var api APIResourceID
	raw, err := ParseKey[APIResource](value.Encode(APIResourceKind)).UUIDValue()
	if err != nil || api.ScanUUID(raw) != nil || api.String() != value.Encode(APIResourceKind) {
		t.Fatal("API key changed")
	}
	provider := ParseKey[Provider](raw.String())
	if !provider.Valid() || provider.String() != raw.String() {
		t.Fatal("provider version")
	}
	for _, s := range []string{"00000000-0000-0000-0000-000000000000", "018f1234-5678-7abc-8abc-1234567890ab", "019535D9-3DF7-49FB-B466-FA907FA17F9B", "app_00jsckx0jw4bb31md670kvqht64"} {
		if ParseKey[Binding](s).Valid() || ParseKey[Provider](s).Valid() || ParseKey[Member](s).Valid() {
			t.Fatal("accepted noncanonical ID", s)
		}
	}
	if err := provider.ScanUUID(ParseRuntimeUUID("018f1234-5678-7abc-8abc-1234567890ab")); err != ErrInvalid || provider.Valid() {
		t.Fatal("invalid provider retained")
	}
}

func checkAllocatedKey[T resource](t *testing.T) {
	t.Helper()
	id, err := newResourceKey[T]()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := id.UUIDValue()
	if err != nil || !ResourceUUID(raw.Bytes).isUUIDv4() {
		t.Fatal("expected a UUIDv4 key", err)
	}
	var stored resourceKey[T]
	if err := stored.ScanUUID(raw); err != nil || stored != id || ParseKey[T](stored.String()) != id {
		t.Fatal("key round trip failed", err)
	}
}

func TestTypedAllocation(t *testing.T) {
	checkAllocatedKey[Organization](t)
	checkAllocatedKey[Member](t)
	checkAllocatedKey[Factor](t)
	checkAllocatedKey[Binding](t)
	checkAllocatedKey[Provider](t)
	checkAllocatedKey[OIDCApplication](t)
	checkAllocatedKey[SAMLServiceProvider](t)
	checkAllocatedKey[ApplicationIdentity](t)
	checkAllocatedKey[APIResource](t)
	checkAllocatedKey[APIDelegation](t)
}

func TestParseRuntimeUUID(t *testing.T) {
	const id = "00000000-0000-4000-8000-00000000000a"
	if key := ParseRuntimeUUID(id); !key.Valid || key.String() != id {
		t.Fatal("canonical handle did not round-trip")
	}
	for _, alias := range []string{"", "invalid", "00000000-0000-4000-8000-00000000000A", "0000000000004000800000000000000a", "00000000_0000_4000_8000_00000000000a"} {
		if ParseRuntimeUUID(alias).Valid {
			t.Errorf("accepted noncanonical handle %q", alias)
		}
	}
}
