package oidc

import "time"

// SetClock lets tests move the verifier's clock.
func (v *LogoutVerifier) SetClock(now func() time.Time) { v.now = now }
