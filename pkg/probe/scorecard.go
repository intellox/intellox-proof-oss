// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	json "encoding/json/v2"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/intellox-ai/intellox-proof-oss/pkg/schema"
)

const (
	// ProbeVersion is the stable scorecard contract and implementation version.
	ProbeVersion = "1.0.0"
	// Disclaimer is the owner-locked UPL guardrail. It must be identical in JSON
	// and the HTML footer; report refuses to render a tampered scorecard.
	Disclaimer = "This scorecard reflects deterministic technical configuration checks and does not constitute legal advice or regulatory certification."
)

type SummaryCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Pass     int `json:"pass"`
}

type Finding struct {
	ID                 string   `json:"id"`
	Module             string   `json:"module"`
	Severity           string   `json:"severity"`
	StatuteRefs        []string `json:"statute_refs"`
	EvidenceMetric     string   `json:"evidence_metric"`
	RemediationSummary string   `json:"remediation_summary"`
}

type Scorecard struct {
	ProbeVersion    string        `json:"probe_version"`
	RunTimestampUTC string        `json:"run_timestamp_utc"`
	TargetsScanned  []string      `json:"targets_scanned"`
	SummaryCounts   SummaryCounts `json:"summary_counts"`
	Findings        []Finding     `json:"findings"`
	Disclaimer      string        `json:"disclaimer"`
}

func newScorecard(targets []string) *Scorecard {
	return &Scorecard{
		ProbeVersion: ProbeVersion, RunTimestampUTC: time.Now().UTC().Format(time.RFC3339),
		TargetsScanned: nonNilStrings(targets), Findings: make([]Finding, 0), Disclaimer: Disclaimer,
	}
}

func (s *Scorecard) add(id, module, severity, evidence, remediation string, refs ...string) {
	s.Findings = append(s.Findings, Finding{
		ID: id, Module: module, Severity: severity, StatuteRefs: nonNilStrings(refs),
		EvidenceMetric: evidence, RemediationSummary: remediation,
	})
}

func (s *Scorecard) finalize() {
	sort.SliceStable(s.Findings, func(i, j int) bool { return s.Findings[i].ID < s.Findings[j].ID })
	s.SummaryCounts = SummaryCounts{}
	for _, finding := range s.Findings {
		switch finding.Severity {
		case "CRITICAL":
			s.SummaryCounts.Critical++
		case "HIGH":
			s.SummaryCounts.High++
		case "MEDIUM":
			s.SummaryCounts.Medium++
		case "PASS":
			s.SummaryCounts.Pass++
		}
	}
}

func (s *Scorecard) exitCode() int {
	if s.SummaryCounts.Critical > 0 {
		return ExitCritical
	}
	return ExitOK
}

func nonNilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func targetName(module, raw string, redact bool) string {
	name := module + ":" + raw
	if !redact {
		return name
	}
	digest := sha256.Sum256([]byte(name))
	return module + ":sha256:" + hex.EncodeToString(digest[:])
}

func readStrictFile(path string, limit int64, destination any) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open input: %w", err)
	}
	defer file.Close()
	if err := json.UnmarshalRead(io.LimitReader(file, limit+1), destination, json.RejectUnknownMembers(true)); err != nil {
		return fmt.Errorf("strict JSON decode: %w", err)
	}
	return nil
}

func loadScorecard(path string) (Scorecard, error) {
	var card Scorecard
	file, err := os.Open(path)
	if err != nil {
		return card, fmt.Errorf("open input: %w", err)
	}
	defer file.Close()
	encoded, err := io.ReadAll(io.LimitReader(file, 16<<20+1))
	if err != nil {
		return card, fmt.Errorf("read input: %w", err)
	}
	var members map[string]any
	if err := json.Unmarshal(encoded, &members); err != nil {
		return card, fmt.Errorf("strict JSON decode: %w", err)
	}
	if err := validateScorecardMembers(members); err != nil {
		return card, err
	}
	if err := json.Unmarshal(encoded, &card, json.RejectUnknownMembers(true)); err != nil {
		return card, fmt.Errorf("strict JSON decode: %w", err)
	}
	if err := validateScorecard(card); err != nil {
		return card, err
	}
	return card, nil
}

func validateScorecardMembers(members map[string]any) error {
	for _, required := range []string{"probe_version", "run_timestamp_utc", "targets_scanned", "summary_counts", "findings", "disclaimer"} {
		if _, ok := members[required]; !ok {
			return fmt.Errorf("scorecard is missing required member %s", required)
		}
	}
	summary, ok := members["summary_counts"].(map[string]any)
	if !ok {
		return fmt.Errorf("scorecard summary_counts is not an object")
	}
	for _, required := range []string{"critical", "high", "medium", "pass"} {
		if _, ok := summary[required]; !ok {
			return fmt.Errorf("scorecard summary_counts is missing %s", required)
		}
	}
	findings, ok := members["findings"].([]any)
	if !ok {
		return fmt.Errorf("scorecard findings is not an array")
	}
	for _, item := range findings {
		finding, ok := item.(map[string]any)
		if !ok {
			return fmt.Errorf("scorecard finding is not an object")
		}
		for _, required := range []string{"id", "module", "severity", "statute_refs", "evidence_metric", "remediation_summary"} {
			if _, ok := finding[required]; !ok {
				return fmt.Errorf("scorecard finding is missing required member %s", required)
			}
		}
	}
	return nil
}

func validateScorecard(card Scorecard) error {
	if card.ProbeVersion == "" || card.RunTimestampUTC == "" || card.TargetsScanned == nil || card.Findings == nil {
		return fmt.Errorf("scorecard is missing required members")
	}
	if _, err := time.Parse(time.RFC3339, card.RunTimestampUTC); err != nil {
		return fmt.Errorf("scorecard run_timestamp_utc is invalid")
	}
	if card.Disclaimer != Disclaimer {
		return fmt.Errorf("scorecard disclaimer failed the UPL integrity check")
	}
	var expected SummaryCounts
	for _, finding := range card.Findings {
		if finding.ID == "" || finding.Module == "" || finding.EvidenceMetric == "" || finding.RemediationSummary == "" || finding.StatuteRefs == nil {
			return fmt.Errorf("scorecard contains an incomplete finding")
		}
		for _, ref := range finding.StatuteRefs {
			if !annexCitationAllowed(ref) {
				return fmt.Errorf("finding %s contains a citation outside the binding annex", finding.ID)
			}
		}
		switch finding.Severity {
		case "CRITICAL":
			expected.Critical++
		case "HIGH":
			expected.High++
		case "MEDIUM":
			expected.Medium++
		case "PASS":
			expected.Pass++
		default:
			return fmt.Errorf("finding %s has an invalid severity", finding.ID)
		}
	}
	if expected != card.SummaryCounts {
		return fmt.Errorf("scorecard summary_counts do not match findings")
	}
	return nil
}

func writeScorecard(card *Scorecard, outDir, format string) error {
	card.finalize()
	if err := validateScorecard(*card); err != nil {
		return err
	}
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	if format == "both" || format == "json" {
		encoded, err := schema.Marshal(card)
		if err != nil {
			return fmt.Errorf("encode scorecard: %w", err)
		}
		encoded = append(encoded, '\n')
		if err := writePrivateFile(filepath.Join(outDir, "scorecard.json"), encoded); err != nil {
			return err
		}
	}
	if format == "both" || format == "html" {
		rendered, err := renderScorecardHTML(*card)
		if err != nil {
			return err
		}
		if err := writePrivateFile(filepath.Join(outDir, "scorecard.html"), rendered); err != nil {
			return err
		}
	}
	return nil
}

func writePrivateFile(path string, contents []byte) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), ".probe-*")
	if err != nil {
		return fmt.Errorf("create output: %w", err)
	}
	temporaryName := temporary.Name()
	defer os.Remove(temporaryName)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return fmt.Errorf("protect output: %w", err)
	}
	if _, err := temporary.Write(contents); err != nil {
		temporary.Close()
		return fmt.Errorf("write output: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close output: %w", err)
	}
	if err := os.Rename(temporaryName, path); err != nil {
		return fmt.Errorf("commit output: %w", err)
	}
	return nil
}

const scorecardTemplateText = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Intellox staging diagnostic scorecard</title>
<style>
:root{color-scheme:dark}*{box-sizing:border-box}body{margin:0;background:#09090B;color:#E4E4E7;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;line-height:1.55}main{max-width:1100px;margin:auto;padding:48px 24px}header{border-bottom:1px solid #3F3F46;margin-bottom:24px;padding-bottom:24px}h1{font-size:28px;letter-spacing:.04em}h2{font-size:15px;text-transform:uppercase;letter-spacing:.12em}.eyebrow{color:#A1A1AA;font-size:12px;text-transform:uppercase;letter-spacing:.16em}.meta{color:#A1A1AA;overflow-wrap:anywhere}.summary{display:flex;gap:12px;flex-wrap:wrap;margin:20px 0}.count,.card{background:#111114;border:1px solid #27272A;border-radius:8px}.count{padding:12px 18px;min-width:120px}.count strong{display:block;font-size:24px}.findings{display:grid;gap:14px}.card{padding:20px;break-inside:avoid}.card h3{margin:0 0 12px;font-size:16px;overflow-wrap:anywhere}.badge{display:inline-block;border-radius:4px;padding:2px 8px;font-size:11px;font-weight:700;letter-spacing:.08em}.critical{background:#EF4444;color:#09090B}.high{background:#F59E0B;color:#09090B}.pass{background:#10B981;color:#09090B}.medium{border:1px solid #F59E0B;color:#F59E0B}.metric{white-space:pre-wrap;overflow-wrap:anywhere;color:#D4D4D8}.refs{padding-left:20px}.footer{margin-top:28px;border-top:1px solid #3F3F46;padding-top:20px;color:#A1A1AA;font-size:12px}@media print{body{-webkit-print-color-adjust:exact;print-color-adjust:exact}main{padding:16px}.card{box-shadow:none}a{color:inherit;text-decoration:none}}
</style>
</head>
<body><main>
<header><div class="eyebrow">Intellox / read-only staging diagnostic</div><h1>Configuration exposure scorecard</h1><div class="meta">probe {{.ProbeVersion}} · {{.RunTimestampUTC}}</div></header>
<section><h2>Targets scanned</h2>{{if .TargetsScanned}}<ul class="meta">{{range .TargetsScanned}}<li>{{.}}</li>{{end}}</ul>{{else}}<p class="meta">None</p>{{end}}</section>
<section class="summary" aria-label="Finding totals"><div class="count"><span class="badge critical">CRITICAL</span><strong>{{.SummaryCounts.Critical}}</strong></div><div class="count"><span class="badge high">HIGH</span><strong>{{.SummaryCounts.High}}</strong></div><div class="count"><span class="badge medium">MEDIUM</span><strong>{{.SummaryCounts.Medium}}</strong></div><div class="count"><span class="badge pass">PASS</span><strong>{{.SummaryCounts.Pass}}</strong></div></section>
<section><h2>Findings</h2><div class="findings">{{range .Findings}}<article class="card"><h3><span class="badge {{severityClass .Severity}}">{{.Severity}}</span> {{.ID}}</h3><div class="eyebrow">{{.Module}}</div><p class="metric">{{.EvidenceMetric}}</p><p>{{.RemediationSummary}}</p>{{if .StatuteRefs}}<ul class="refs">{{range .StatuteRefs}}<li>{{.}}</li>{{end}}</ul>{{end}}</article>{{else}}<p>No findings.</p>{{end}}</div></section>
<footer class="footer">{{.Disclaimer}}</footer>
</main></body></html>
`

var scorecardTemplate = template.Must(template.New("scorecard").Funcs(template.FuncMap{"severityClass": severityClass}).Parse(scorecardTemplateText))

func severityClass(severity string) string { return strings.ToLower(severity) }

func renderScorecardHTML(card Scorecard) ([]byte, error) {
	if err := validateScorecard(card); err != nil {
		return nil, err
	}
	var output bytes.Buffer
	if err := scorecardTemplate.Execute(&output, card); err != nil {
		return nil, fmt.Errorf("render report: %w", err)
	}
	return output.Bytes(), nil
}
