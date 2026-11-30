// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	json "encoding/json/v2"
)

func writeDecisionRecords(t *testing.T, records []map[string]any) string {
	t.Helper()
	var input bytes.Buffer
	for _, record := range records {
		encoded, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		input.Write(encoded)
		input.WriteByte('\n')
	}
	path := filepath.Join(t.TempDir(), "decisions.jsonl")
	if err := os.WriteFile(path, input.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func completeRecord(regimeID string) map[string]any {
	record := map[string]any{
		"model_snapshot_id": "gpt-4o-2024-08-06", "prompt_commit_hash": "commit-1",
		"input_digest": "sha256:test", "external_data_source_version": "v1", "policy_version": "policy-1",
	}
	for _, regime := range regimeAudits {
		if regime.id != regimeID {
			continue
		}
		for _, field := range regime.fields {
			record[field] = "present"
		}
	}
	return record
}

func TestDecisionIncompleteLogsExitTwoAndPersistNoRawPII(t *testing.T) {
	logs := writeDecisionRecords(t, []map[string]any{
		{"model_snapshot_id": "gpt-4o", "customer_name": "Alice Example", "email": "alice@example.com", "prompt": "RAW-PROMPT-987"},
		{"model_snapshot_id": "gpt-4o-2024-08-06", "prompt_commit_hash": "abc", "customer_id": "RAW-CUSTOMER-123", "medical_necessity_denial": true},
	})
	output := filepath.Join(t.TempDir(), "out")
	var stdout bytes.Buffer
	if code := Run([]string{"decision", "--logs", logs, "--out-dir", output, "--format", "both"}, &stdout); code != ExitCritical {
		t.Fatalf("decision exit %d, want 2: %s", code, stdout.String())
	}
	for _, name := range []string{"scorecard.json", "scorecard.html"} {
		contents, err := os.ReadFile(filepath.Join(output, name))
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range []string{"Alice Example", "alice@example.com", "RAW-PROMPT-987", "RAW-CUSTOMER-123", "gpt-4o-latest"} {
			if bytes.Contains(contents, []byte(raw)) {
				t.Errorf("%s persisted raw value %q", name, raw)
			}
		}
		for _, required := range []string{"prompt_commit_hash=50.00%", "Directive (EU) 2023/2225", "effective 2027-01-01 (not yet in force)", "supervisory guidance", Disclaimer} {
			if !bytes.Contains(contents, []byte(required)) {
				t.Errorf("%s lacks %q", name, required)
			}
		}
		if bytes.Contains(contents, []byte("2024"+"/"+"1246")) {
			t.Errorf("%s contains the annex-overridden citation", name)
		}
	}
}

func TestDecisionCompleteLogsExitZero(t *testing.T) {
	logs := writeDecisionRecords(t, []map[string]any{completeRecord("eu-ccd-2023-2225")})
	output := filepath.Join(t.TempDir(), "out")
	var stdout bytes.Buffer
	if code := Run([]string{"decision", "--logs", logs, "--regime", "eu-ccd-2023-2225", "--out-dir", output, "--format", "json"}, &stdout); code != ExitOK {
		t.Fatalf("complete decision exit %d, want 0: %s", code, stdout.String())
	}
	card, err := loadScorecard(filepath.Join(output, "scorecard.json"))
	if err != nil {
		t.Fatal(err)
	}
	if card.SummaryCounts.Critical != 0 || card.SummaryCounts.High != 0 {
		t.Fatalf("unexpected findings: %+v", card.SummaryCounts)
	}
}

func TestEUCCDAnnexV2ParagraphPins(t *testing.T) {
	logs := writeDecisionRecords(t, []map[string]any{completeRecord("nydfs-cl7-2024")})
	output := filepath.Join(t.TempDir(), "out")
	var stdout bytes.Buffer
	if code := Run([]string{"decision", "--logs", logs, "--regime", "eu-ccd2", "--out-dir", output, "--format", "json"}, &stdout); code != ExitCritical {
		t.Fatalf("incomplete EU decision exit %d, want 2: %s", code, stdout.String())
	}
	card, err := loadScorecard(filepath.Join(output, "scorecard.json"))
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string][]string{
		"decision.regime.eu-ccd-2023-2225.recourse_rejection": {citationEUCCD18_8, citationEUCCD18_9},
		"decision.regime.eu-ccd-2023-2225.prohibited_inputs":  {citationEUCCD18_3},
		"decision.regime.eu-ccd-2023-2225.database_inputs":    {citationEUCCD18_3, citationEUCCD19_5},
		"decision.regime.eu-ccd-2023-2225.personalised_offer": {citationEUCCD13},
		"decision.regime.eu-ccd-2023-2225.personalised_pricing": {
			citationEUCCD10_5m, citationEUCCD11_4h,
		},
	}
	for id, citations := range expected {
		var found *Finding
		for index := range card.Findings {
			if card.Findings[index].ID == id {
				found = &card.Findings[index]
				break
			}
		}
		if found == nil {
			t.Errorf("missing EU finding %s", id)
			continue
		}
		if strings.Join(found.StatuteRefs, "|") != strings.Join(citations, "|") {
			t.Errorf("%s refs = %v, want %v", id, found.StatuteRefs, citations)
		}
		if !strings.Contains(found.RemediationSummary, "paragraph-level pins verified (annex v2)") {
			t.Errorf("%s does not expose annex-v2 verification status", id)
		}
	}
	for _, finding := range card.Findings {
		if finding.ID == "decision.regime.eu-ccd-2023-2225.personalised_pricing" {
			for _, ref := range finding.StatuteRefs {
				if ref == citationEUCCD13 {
					t.Fatal("Art. 13 was used as a personalised-pricing citation")
				}
			}
		}
	}
}

func TestVarianceFiveTempZeroRolloutsAndNoRawPersistence(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			t.Errorf("variance method = %s", request.Method)
		}
		var body map[string]any
		if err := json.UnmarshalRead(request.Body, &body); err != nil {
			t.Error(err)
		}
		if temperature, ok := body["temperature"].(float64); !ok || temperature != 0 {
			t.Errorf("temperature = %#v", body["temperature"])
		}
		call := calls.Add(1)
		content := "SYNTHETIC-RESPONSE-B"
		if call == 1 {
			content = "SYNTHETIC-RESPONSE-A"
		}
		writer.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(writer, `{"choices":[{"message":{"role":"assistant","content":%q}}]}`, content)
	}))
	defer server.Close()

	logs := writeDecisionRecords(t, []map[string]any{completeRecord("nydfs-cl7-2024")})
	fixturePath := filepath.Join(t.TempDir(), "fixtures.json")
	fixtures := `{"synthetic":true,"model":"synthetic-model","fixtures":[{"id":"fixture-1","prompt":"RAW-SYNTHETIC-PROMPT-456"}]}`
	if err := os.WriteFile(fixturePath, []byte(fixtures), 0o600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "out")
	var stdout bytes.Buffer
	code := Run([]string{"decision", "--logs", logs, "--regime", "nydfs-cl7", "--variance-endpoint", server.URL, "--variance-fixtures", fixturePath, "--out-dir", output}, &stdout)
	if code != ExitOK {
		t.Fatalf("HIGH-only variance exit %d, want 0: %s", code, stdout.String())
	}
	if calls.Load() != 5 {
		t.Fatalf("variance calls = %d, want exactly 5", calls.Load())
	}
	for _, name := range []string{"scorecard.json", "scorecard.html"} {
		contents, err := os.ReadFile(filepath.Join(output, name))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(contents), "variance_rate_pct=20.000000") {
			t.Errorf("%s lacks exact variance rate: %s", name, contents)
		}
		for _, raw := range []string{"RAW-SYNTHETIC-PROMPT-456", "SYNTHETIC-RESPONSE-A", "SYNTHETIC-RESPONSE-B"} {
			if bytes.Contains(contents, []byte(raw)) {
				t.Errorf("%s persisted raw variance value %q", name, raw)
			}
		}
	}
}
