//go:build integration

package identity

import "time"

// SetFixtureClock makes SMS delivery and verification follow the test issuer.
func (verifier *PhoneVerifier) SetFixtureClock(now func() time.Time) {
	verifier.now = now
}
