// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"bytes"
	json "encoding/json/v2"
	"strings"
	"testing"

	"github.com/intellox-ai/intellox-proof-oss/pkg/schema"
	"github.com/intellox-ai/intellox-proof-oss/pkg/verifier"
)

func stringPointer(value string) *string { return &value }

func TestTerminalTextBoundsDynamicValues(t *testing.T) {
	for _, test := range []struct {
		name  string
		input string
		want  string
	}{
		{"plain", "evidence.ixproof", "evidence.ixproof"},
		{"newline cut", "first line\nsecond line", "first line"},
		{"control characters", "bad\x1b[31mred\x07 text", "bad [31mred text"},
		{"collapse spaces", "a  b\tc", "a b c"},
		{"empty", "\x00\x01", "No additional detail"},
		{"long", strings.Repeat("a", 200), strings.Repeat("a", 160) + "..."},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := TerminalText(test.input, 160); got != test.want {
				t.Fatalf("TerminalText(%q)=%q want %q", test.input, got, test.want)
			}
		})
	}
}

func TestFormatResultVerified(t *testing.T) {
	result := schema.VerificationResult{
		Status:       verifier.StatusVerified,
		EventCount:   3,
		CheckpointID: stringPointer("2d3db53e-7cdd-4d39-99ef-8aa31b47ce2e"),
		Details: map[string]any{
			"checkpoint_verified":           true,
			"merkle_inclusion_verified":     true,
			"deletion_certificate_verified": false,
			"transparency_tiles_verified":   false,
			"hybrid_seal_verified":          true,
		},
	}
	want := strings.Join([]string{
		"Evidence verified offline",
		"- Events checked: 3",
		"- Checkpoint: Verified (ID: 2d3db53e-7cdd-4d39-99ef-8aa31b47ce2e)",
		"- Evidence integrity: Verified for the supplied bundle",
		"- Deletion certificate: Not demonstrated",
		"- Transparency records: Not demonstrated",
		"- Hybrid signature (events and manifest): Verified",
		"- Mode: Offline; no live anchor or freshness check",
		"- Trusted key pin: No independent pin supplied",
	}, "\n")
	if got := FormatResult(result, false); got != want {
		t.Fatalf("unexpected plain summary:\n%s\nwant:\n%s", got, want)
	}
	pinned := FormatResult(result, true)
	if !strings.Contains(pinned, "- Trusted key pin: Matched the supplied pin") {
		t.Fatalf("pinned summary lacks pin row:\n%s", pinned)
	}
}

func TestFormatResultFailures(t *testing.T) {
	tampered := schema.VerificationResult{
		Status:  verifier.StatusTampered,
		Errors:  []string{"event digest mismatch"},
		Details: map[string]any{},
	}
	got := FormatResult(tampered, true)
	for _, expected := range []string{
		"Evidence verification failed",
		"- Reason: event digest mismatch",
		"- Events checked: Not confirmed",
		"- Checkpoint: Not confirmed",
		"- Evidence integrity: Not verified",
		"- Deletion certificate: Not demonstrated",
		"- Transparency records: Not demonstrated",
		"- Hybrid signature (events and manifest): Not demonstrated",
		"- Trusted key pin: Supplied; match not confirmed",
	} {
		if !strings.Contains(got, expected) {
			t.Fatalf("tampered summary missing %q:\n%s", expected, got)
		}
	}
	schemaError := FormatResult(schema.VerificationResult{
		Status: verifier.StatusSchemaError,
		Errors: []string{"invalid manifest"},
	}, false)
	if !strings.HasPrefix(schemaError, "Could not read verification input\n") {
		t.Fatalf("schema summary heading wrong:\n%s", schemaError)
	}
	empty := FormatResult(schema.VerificationResult{Status: verifier.StatusTampered}, false)
	if !strings.Contains(empty, "- Reason: Verification did not complete") {
		t.Fatalf("failure without errors lacks fallback reason:\n%s", empty)
	}
}

func TestRunPlainAndJSONParity(t *testing.T) {
	missing := "/nonexistent/evidence.ixproof"
	var plain bytes.Buffer
	if code := Run([]string{missing}, &plain, true); code != verifier.ExitSchemaError {
		t.Fatalf("plain missing bundle exit=%d", code)
	}
	if !strings.HasPrefix(plain.String(), "Could not read verification input\n") {
		t.Fatalf("terminal default was not the plain summary:\n%s", plain.String())
	}

	var piped bytes.Buffer
	if code := Run([]string{missing}, &piped, false); code != verifier.ExitSchemaError {
		t.Fatalf("piped missing bundle exit=%d", code)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(piped.String()), &decoded); err != nil {
		t.Fatalf("piped output is not JSON: %v\n%s", err, piped.String())
	}
	if decoded["status"] != verifier.StatusSchemaError {
		t.Fatalf("piped status=%v", decoded["status"])
	}

	var forced bytes.Buffer
	if code := Run([]string{"--json", missing}, &forced, true); code != verifier.ExitSchemaError {
		t.Fatalf("--json exit=%d", code)
	}
	if !strings.HasPrefix(forced.String(), "{") {
		t.Fatalf("--json on terminal did not emit JSON:\n%s", forced.String())
	}

	var unknown bytes.Buffer
	if code := Run([]string{"--json=yes", missing}, &unknown, true); code != verifier.ExitSchemaError ||
		!strings.HasPrefix(unknown.String(), "Could not read verification input\n") {
		t.Fatalf("--json=<value> must stay a schema error (exit=%d):\n%s", code, unknown.String())
	}

	var help bytes.Buffer
	if code := Run([]string{"--help"}, &help, true); code != verifier.ExitVerified {
		t.Fatalf("--help exit=%d", code)
	}
	if !strings.Contains(help.String(), "usage: intellox-verify") {
		t.Fatalf("help text missing usage: %s", help.String())
	}
}
