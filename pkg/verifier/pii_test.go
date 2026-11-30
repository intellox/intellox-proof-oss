// SPDX-License-Identifier: Apache-2.0

package verifier

import "testing"

func TestDirectPIIScanning(t *testing.T) {
	for _, payload := range []string{
		`{"subject":"person@example.test"}`,
		`{"ssn":"123-45-6789"}`,
		`{"pan":"ABCDE1234F"}`,
		`{"phone":"+1 212 555 0100"}`,
	} {
		if !containsDirectPII([]string{payload}) {
			t.Errorf("PII not detected in %s", payload)
		}
	}
	for _, payload := range []string{
		`{"document_sha256":"1234567890123456789012345678901234567890123456789012345678901234"}`,
		`{"event_id":"ZABCDE1234F0"}`,
		`{"digest":"0123456789abcdef"}`,
	} {
		if containsDirectPII([]string{payload}) {
			t.Errorf("bounded hash/identifier caused a false positive: %s", payload)
		}
	}
}
