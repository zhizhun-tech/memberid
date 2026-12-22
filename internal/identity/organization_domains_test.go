package identity

import (
	"strings"
	"testing"
)

func TestDomainName(t *testing.T) {
	for _, name := range []string{"example.test", "Example.TEST.", "xn--bcher-kva.example.test"} {
		if got, err := domainName(name); err != nil || got != strings.ToLower(strings.TrimSuffix(name, ".")) {
			t.Error(name, got, err)
		}
	}
	for _, name := range []string{"", "test", ".", ".example.test", "example..test", "example.test..", " example.test",
		"*.example.test", "example.test:443", "https://example.test", "example.test/path", "_a.test", "127.0.0.1",
		"-a.test", "a-.test", strings.Repeat("x", 64) + ".test", strings.Repeat("123456789.", 25) + "test"} {
		if _, err := domainName(name); err == nil {
			t.Errorf("accepted %q", name)
		}
	}
}
