// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testScorecard() *Scorecard {
	card := newScorecard([]string{"decision:jsonl"})
	card.RunTimestampUTC = "2026-11-30T12:00:00Z"
	card.add("decision.test", "decision", "PASS", "coverage=100.00%", "Retain complete telemetry.")
	card.finalize()
	return card
}

func TestStrictScorecardSchemaAndExitCodes(t *testing.T) {
	card := testScorecard()
	if code := card.exitCode(); code != ExitOK {
		t.Fatalf("clean exit %d, want 0", code)
	}
	card.add("decision.critical", "decision", "CRITICAL", "coverage=0.00%", "Populate required fields.")
	card.finalize()
	if code := card.exitCode(); code != ExitCritical {
		t.Fatalf("critical exit %d, want 2", code)
	}

	directory := t.TempDir()
	if err := writeScorecard(card, directory, "json"); err != nil {
		t.Fatal(err)
	}
	input := filepath.Join(directory, "scorecard.json")
	encoded, err := os.ReadFile(input)
	if err != nil {
		t.Fatal(err)
	}
	trimmed := bytes.TrimSpace(encoded)
	unknown := append([]byte{}, trimmed[:len(trimmed)-1]...)
	unknown = append(unknown, []byte(`,"unexpected":true}`)...)
	if err := os.WriteFile(input, unknown, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadScorecard(input); err == nil || !strings.Contains(err.Error(), "unknown") {
		t.Fatalf("unknown member was not rejected: %v", err)
	}
	missingCount := bytes.Replace(encoded, []byte(`"medium":0,`), nil, 1)
	if err := os.WriteFile(input, missingCount, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadScorecard(input); err == nil || !strings.Contains(err.Error(), "missing medium") {
		t.Fatalf("missing summary count was not rejected: %v", err)
	}
}

func TestUPLTamperRejected(t *testing.T) {
	card := testScorecard()
	card.Disclaimer = "tampered"
	if _, err := renderScorecardHTML(*card); err == nil {
		t.Fatal("renderer accepted a tampered UPL disclaimer")
	}

	card = testScorecard()
	directory := t.TempDir()
	if err := writeScorecard(card, directory, "json"); err != nil {
		t.Fatal(err)
	}
	input := filepath.Join(directory, "scorecard.json")
	encoded, err := os.ReadFile(input)
	if err != nil {
		t.Fatal(err)
	}
	encoded = bytes.Replace(encoded, []byte(Disclaimer), []byte("tampered"), 1)
	if err := os.WriteFile(input, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadScorecard(input); err == nil || !strings.Contains(err.Error(), "UPL integrity") {
		t.Fatalf("tampered input was not rejected: %v", err)
	}
	var stdout bytes.Buffer
	output := filepath.Join(t.TempDir(), "report")
	if code := Run([]string{"report", "--input", input, "--out-dir", output}, &stdout); code != ExitError {
		t.Fatalf("tampered report exit %d, want 1", code)
	}
	if _, err := os.Stat(filepath.Join(output, "scorecard.html")); !os.IsNotExist(err) {
		t.Fatal("tampered report produced HTML")
	}
}

func TestReportRerenderDeterminismAndOfflineHTML(t *testing.T) {
	card := testScorecard()
	first, err := renderScorecardHTML(*card)
	if err != nil {
		t.Fatal(err)
	}
	second, err := renderScorecardHTML(*card)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("identical JSON produced different HTML bytes")
	}
	for _, required := range []string{"#09090B", "#111114", "#E4E4E7", "#EF4444", "#F59E0B", "#10B981", Disclaimer} {
		if !bytes.Contains(first, []byte(required)) {
			t.Errorf("HTML lacks %q", required)
		}
	}
	for _, forbidden := range []string{"<script", "https://", "http://", "@import", "font-face"} {
		if bytes.Contains(bytes.ToLower(first), []byte(forbidden)) {
			t.Errorf("HTML contains external/active content marker %q", forbidden)
		}
	}

	inputDirectory := t.TempDir()
	if err := writeScorecard(card, inputDirectory, "json"); err != nil {
		t.Fatal(err)
	}
	input := filepath.Join(inputDirectory, "scorecard.json")
	render := func() []byte {
		output := t.TempDir()
		var stdout bytes.Buffer
		if code := Run([]string{"report", "--input", input, "--out-dir", output}, &stdout); code != ExitOK {
			t.Fatalf("report exit %d: %s", code, stdout.String())
		}
		contents, err := os.ReadFile(filepath.Join(output, "scorecard.html"))
		if err != nil {
			t.Fatal(err)
		}
		return contents
	}
	if !bytes.Equal(render(), render()) {
		t.Fatal("report subcommand re-render was not byte-identical")
	}
}

func TestNonAnnexCitationRejected(t *testing.T) {
	card := testScorecard()
	card.Findings[0].StatuteRefs = []string{"Directive (EU) 2099/999"}
	if err := validateScorecard(*card); err == nil {
		t.Fatal("citation outside the binding annex was accepted")
	}
}
