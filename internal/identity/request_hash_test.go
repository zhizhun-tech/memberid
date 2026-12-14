package identity

import (
	"crypto/sha256"
	"testing"
)

func TestStableIdentityInputs(t *testing.T) {
	const first = "018f1234-5678-7abc-8abc-1234567890ab"
	const second = "018f1234-5678-7abc-8abc-1234567890ac"
	provider, other := parseResource[Provider](first, source52), parseResource[Provider](second, source52)
	org := OrganizationID{value: provider.value}
	member := MemberID{value: other.value}
	blocked := false
	digest, err := memberUpdateHash(2, org, member, MemberChange{ManualBlocked: &blocked}, nil, nil)
	want := sha256.Sum256([]byte(`["MemberID member update v2","018f1234-5678-7abc-8abc-1234567890ab","018f1234-5678-7abc-8abc-1234567890ac",null,false]`))
	if err != nil || digest != want {
		t.Fatal("member update encoding changed", err)
	}
	cipher, err := providerCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	aad, err := credentialAAD("dingtalk", org, other, "a", "b", 3)
	if err != nil || string(aad) != `["MemberID provider credential v2","dingtalk","018f1234-5678-7abc-8abc-1234567890ab","018f1234-5678-7abc-8abc-1234567890ac","a","b",3]` {
		t.Fatal("credential encoding changed", err)
	}
	sealed := cipher.Seal(nil, nil, []byte("synthetic"), aad)
	for _, change := range []struct {
		kind           string
		org            OrganizationID
		source         ProviderID
		tenant, client string
		revision       int64
	}{
		{"feishu", org, other, "a", "b", 3},
		{"dingtalk", OrganizationID{value: other.value}, other, "a", "b", 3},
		{"dingtalk", org, provider, "a", "b", 3},
		{"dingtalk", org, other, "different", "b", 3},
		{"dingtalk", org, other, "a", "different", 3},
		{"dingtalk", org, other, "a", "b", 4},
	} {
		changed, err := credentialAAD(change.kind, change.org, change.source, change.tenant, change.client, change.revision)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cipher.Open(nil, nil, sealed, changed); err == nil {
			t.Fatal("accepted a different credential context")
		}
	}
	if _, err := credentialAAD("feishu", OrganizationID{}, other, "a", "b", 3); err == nil {
		t.Fatal("invalid organization accepted")
	}
}
