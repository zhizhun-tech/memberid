package operatorcli

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestOfflineResourceIDConversion(t *testing.T) {
	t.Setenv("MEMBERID_DATABASE_URL", "")
	const uuid = "019535d9-3df7-79fb-b466-fa907fa17f9b"
	const suffix = "_00jsckx0jw4bb31md670kvqht64"
	for name, prefix := range map[string]string{
		"organization": "org", "member": "mbr", "authenticationFactor": "af",
		"application": "app", "applicationIdentity": "aid", "apiResource": "api",
	} {
		id := prefix + suffix
		for _, args := range [][]string{{"id", "decode", id}, {"id", "encode", "--kind", name, uuid}} {
			var output bytes.Buffer
			if err := run(t.Context(), args, &output, io.Discard); err != nil {
				t.Fatal(args, err)
			}
			var fields map[string]string
			if json.Unmarshal(output.Bytes(), &fields) != nil || len(fields) != 3 || fields["kind"] != name || fields["id"] != id || fields["uuid"] != uuid {
				t.Fatal(args, output.String())
			}
		}
	}
	for _, args := range [][]string{
		{}, {"decode", uuid}, {"decode", "bad" + suffix}, {"decode", "mbr" + strings.ToUpper(suffix)},
		{"decode", "org" + suffix + " "}, {"decode", "app_" + strings.Repeat("z", 27)},
		{"encode", uuid}, {"encode", "--kind", "unknown", uuid}, {"encode", "--kind", "member", uuid, "extra"},
		{"encode", "--kind", "member", strings.ToUpper(uuid)},
		{"encode", "--kind", "member", strings.ReplaceAll(uuid, "-", "")},
		{"encode", "--kind", "member", "019535d9-3df7-49fb-b466-fa907fa17f9b"},
		{"encode", "--kind", "member", "019535d9-3df7-79fb-c466-fa907fa17f9b"},
	} {
		var output bytes.Buffer
		if err := run(t.Context(), append([]string{"id"}, args...), &output, io.Discard); err == nil || output.Len() != 0 {
			t.Fatal("unexpected conversion", args)
		}
	}
}
