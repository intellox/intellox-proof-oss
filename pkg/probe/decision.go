// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	json "encoding/json/v2"
)

type decisionAudit struct {
	records        int
	medicalRecords int
	core           map[string]int
	regimes        map[string]map[string]int
	floatingModels int
}

func executeDecision(options decisionOptions) (int, error) {
	regimes, err := selectRegimes(options.regime)
	if err != nil {
		return ExitError, err
	}
	var endpoint *varianceConfig
	if options.varianceEndpoint != "" {
		endpoint, err = prepareVariance(options)
		if err != nil {
			return ExitError, err
		}
	}
	targets := []string{"decision:jsonl"}
	if endpoint != nil {
		targets = append(targets, endpoint.target)
	}
	card := newScorecard(targets)
	audit, err := auditDecisionLogs(options.logs, regimes)
	if err != nil {
		return ExitError, err
	}
	coreMetric := coverageMetric(audit.core, coreLineageFields, audit.records)
	coreSeverity := "PASS"
	if !completeCoverage(audit.core, coreLineageFields, audit.records) {
		coreSeverity = "CRITICAL"
	}
	card.add("decision.core_lineage", "decision.lineage", coreSeverity, fmt.Sprintf("records=%d; %s", audit.records, coreMetric),
		"Populate every core lineage field on every decision record. Bind model calls to immutable snapshots and retain prompt, input, external-data, and policy versions for replay.")
	if audit.floatingModels > 0 {
		card.add("decision.floating_model_alias", "decision.lineage", "HIGH",
			fmt.Sprintf("records=%d; floating_model_alias_records=%d; raw_model_values_persisted=0", audit.records, audit.floatingModels),
			"Replace floating model aliases with immutable, dated model snapshot or deployment identifiers and record that identifier on each decision.")
	}
	for _, regime := range regimes {
		denominator := audit.records
		if regime.medicalOnly {
			denominator = audit.medicalRecords
		}
		groups := regime.groups
		if len(groups) == 0 {
			groups = []regimeFieldGroup{{fields: regime.fields, citations: regime.citations}}
		}
		for _, group := range groups {
			metric := coverageMetric(audit.regimes[regime.id], group.fields, denominator)
			severity := "PASS"
			if denominator == 0 && regime.medicalOnly {
				metric = "applicable_records=0; coverage=not_applicable; " + metric
			} else if !completeCoverage(audit.regimes[regime.id], group.fields, denominator) {
				severity = regime.missingRisk
			}
			remediation := group.remediation
			if remediation == "" {
				remediation = "Populate the required field-presence telemetry on every applicable record."
			}
			remediation += " Regime status: " + regime.status + "."
			if regime.id == "nydfs-cl7-2024" {
				remediation += " This is a supervisory-guidance expectation, not a statutory duty."
			}
			if regime.id == "co-hb26-1139" {
				remediation += " Prepare clinician-gate telemetry before the future effective date; this check does not assert a current statutory violation."
			}
			findingID := "decision.regime." + regime.id
			if group.id != "" {
				findingID += "." + group.id
				metric = "field_group=" + group.id + "; " + metric
			}
			card.add(findingID, "decision.regime", severity,
				fmt.Sprintf("regime_id=%s; applicable_records=%d; %s", regime.id, denominator, metric), remediation, group.citations...)
		}
	}
	if endpoint != nil {
		rolloutBudget := time.Duration(5*len(endpoint.fixtures)+1) * options.common.timeout()
		ctx, cancel := context.WithTimeout(context.Background(), rolloutBudget)
		defer cancel()
		if err := probeVariance(ctx, endpoint, card); err != nil {
			return ExitError, fmt.Errorf("decision variance probe: %w", err)
		}
	}
	if err := writeScorecard(card, options.common.outDir, options.common.format); err != nil {
		return ExitError, err
	}
	return card.exitCode(), nil
}

func auditDecisionLogs(path string, regimes []regimeAudit) (decisionAudit, error) {
	file, err := os.Open(path)
	if err != nil {
		return decisionAudit{}, fmt.Errorf("open decision logs: %w", err)
	}
	defer file.Close()
	audit := decisionAudit{core: make(map[string]int), regimes: make(map[string]map[string]int)}
	for _, regime := range regimes {
		audit.regimes[regime.id] = make(map[string]int)
	}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 16<<20)
	line := 0
	for scanner.Scan() {
		line++
		if len(strings.TrimSpace(scanner.Text())) == 0 {
			continue
		}
		var record map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &record); err != nil {
			return decisionAudit{}, fmt.Errorf("decision log line %d is not strict JSON: %w", line, err)
		}
		audit.records++
		for _, field := range coreLineageFields {
			if fieldPresent(record, field) {
				audit.core[field]++
			}
		}
		if model, ok := record["model_snapshot_id"].(string); ok && floatingModelAlias(model) {
			audit.floatingModels++
		}
		medical := medicalNecessityDenial(record)
		if medical {
			audit.medicalRecords++
		}
		for _, regime := range regimes {
			if regime.medicalOnly && !medical {
				continue
			}
			for _, field := range regime.fields {
				if fieldPresent(record, field) {
					audit.regimes[regime.id][field]++
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return decisionAudit{}, fmt.Errorf("stream decision logs: %w", err)
	}
	return audit, nil
}

func fieldPresent(record map[string]any, field string) bool {
	value, ok := record[field]
	if !ok || value == nil {
		return false
	}
	if text, ok := value.(string); ok {
		return strings.TrimSpace(text) != ""
	}
	return true
}

func medicalNecessityDenial(record map[string]any) bool {
	if denial, ok := record["medical_necessity_denial"].(bool); ok && denial {
		return true
	}
	decisionType, ok := record["decision_type"].(string)
	return ok && decisionType == "medical_necessity_denial"
}

func floatingModelAlias(model string) bool {
	normalized := strings.ToLower(strings.TrimSpace(model))
	if strings.Contains(normalized, "latest") {
		return true
	}
	switch normalized {
	case "gpt-4o", "gpt-4o-mini", "gpt-4.1", "gpt-4.1-mini", "claude-sonnet", "claude-opus", "gemini-pro":
		return true
	default:
		return false
	}
}

func coverageMetric(counts map[string]int, fields []string, denominator int) string {
	parts := make([]string, 0, len(fields))
	for _, field := range fields {
		percentage := 0.0
		if denominator > 0 {
			percentage = float64(counts[field]) * 100 / float64(denominator)
		}
		parts = append(parts, field+"="+strconv.FormatFloat(percentage, 'f', 2, 64)+"%")
	}
	return strings.Join(parts, "; ")
}

func completeCoverage(counts map[string]int, fields []string, denominator int) bool {
	if denominator <= 0 {
		return false
	}
	for _, field := range fields {
		if counts[field] != denominator {
			return false
		}
	}
	return true
}
