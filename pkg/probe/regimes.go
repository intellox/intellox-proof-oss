// SPDX-License-Identifier: Apache-2.0

package probe

// These are the only citations admitted into a scorecard. The binding annex
// overrides the original spec, including its incorrect EU citation and its
// treatment of pricing and NYDFS guidance.
const (
	citationEUCCD18_8  = "Directive (EU) 2023/2225, Art. 18(8)"
	citationEUCCD18_9  = "Directive (EU) 2023/2225, Art. 18(9)"
	citationEUCCD18_3  = "Directive (EU) 2023/2225, Art. 18(3)"
	citationEUCCD19_5  = "Directive (EU) 2023/2225, Art. 19(5)"
	citationEUCCD13    = "Directive (EU) 2023/2225, Art. 13"
	citationEUCCD10_5m = "Directive (EU) 2023/2225, Art. 10(5)(m)"
	citationEUCCD11_4h = "Directive (EU) 2023/2225, Art. 11(4)(h)"
	citationCOHB       = "Colorado HB 26-1139 (2026), Chapter 325 — effective 2027-01-01 (not yet in force)"
	citationCASB       = "California SB 1120 (2024), Chapter 879 — Ins. Code § 10123.135 and H&SC § 1367.01; in force"
	citationNYDFS      = "NYDFS Insurance Circular Letter No. 7 (2024), 2024-07-11 — supervisory guidance, not statute/regulation; in effect since issuance"
)

func annexCitationAllowed(reference string) bool {
	switch reference {
	case citationEUCCD18_8, citationEUCCD18_9, citationEUCCD18_3, citationEUCCD19_5,
		citationEUCCD13, citationEUCCD10_5m, citationEUCCD11_4h,
		citationCOHB, citationCASB, citationNYDFS:
		return true
	default:
		return false
	}
}

type regimeFieldGroup struct {
	id          string
	fields      []string
	citations   []string
	remediation string
}

type regimeAudit struct {
	id          string
	fields      []string
	groups      []regimeFieldGroup
	citations   []string
	status      string
	missingRisk string
	medicalOnly bool
}

var coreLineageFields = []string{
	"model_snapshot_id", "prompt_commit_hash", "input_digest",
	"external_data_source_version", "policy_version",
}

var regimeAudits = []regimeAudit{
	{
		id: "eu-ccd-2023-2225",
		fields: []string{
			"consumer_explanation", "human_intervention_escalation_ref",
			"point_of_view_explanation", "review_path", "rejection_notice_automated_basis",
			"human_assessment_right", "contest_procedure", "special_category_input_guardrail",
			"social_network_input_guardrail", "database_sourced_data_guardrail",
			"personalised_offer_notice", "personalised_pricing_disclosure",
		},
		groups: []regimeFieldGroup{
			{
				id: "recourse_rejection",
				fields: []string{
					"consumer_explanation", "human_intervention_escalation_ref", "point_of_view_explanation",
					"review_path", "rejection_notice_automated_basis", "human_assessment_right", "contest_procedure",
				},
				citations:   []string{citationEUCCD18_8, citationEUCCD18_9},
				remediation: "Provide Art. 18(8) recourse telemetry and Art. 18(9) automated-basis rejection, human-assessment, and contest rights on every creditworthiness decision.",
			},
			{
				id: "prohibited_inputs", fields: []string{"special_category_input_guardrail", "social_network_input_guardrail"},
				citations:   []string{citationEUCCD18_3},
				remediation: "Block GDPR Art. 9(1) special-category assessment inputs and prevent social networks from being considered an external source under the verified Art. 18(3) pin.",
			},
			{
				id: "database_inputs", fields: []string{"database_sourced_data_guardrail"},
				citations:   []string{citationEUCCD18_3, citationEUCCD19_5},
				remediation: "Retain Art. 18(3) with the Art. 19(5) companion guardrail for database-sourced creditworthiness data; Art. 19(5) is not applied to social-network inputs.",
			},
			{
				id: "personalised_offer", fields: []string{"personalised_offer_notice"},
				citations:   []string{citationEUCCD13},
				remediation: "Record the Art. 13 notice that a personalised offer is based on automated processing. This offer-notice field is not the personalised-pricing flag.",
			},
			{
				id: "personalised_pricing", fields: []string{"personalised_pricing_disclosure"},
				citations:   []string{citationEUCCD10_5m, citationEUCCD11_4h},
				remediation: "Record personalised-pricing disclosure in the applicable pre-contractual form: Art. 10(5)(m) SECCI and/or Art. 11(4)(h) ECCI for covered agreements. Art. 13 alone is never used as the pricing citation.",
			},
		},
		citations: []string{}, status: "in force now via transposition; national measures apply from 2026-11-20; paragraph-level pins verified (annex v2)", missingRisk: "CRITICAL",
	},
	{
		id: "ca-cppa-admt",
		fields: []string{
			"pre_use_risk_assessment_id", "opt_out_path", "appeal_path",
			"reviewer_id", "dwell_time_ms", "override_reason",
		},
		citations: []string{}, status: "configuration audit; no citation asserted beyond the binding annex", missingRisk: "CRITICAL",
	},
	{
		id: "co-sb26-189",
		fields: []string{
			"consumer_disclosure", "impact_assessment_id", "consumer_appeal_path",
			"human_review_reference", "algorithmic_discrimination_guardrail",
		},
		citations: []string{}, status: "configuration audit; no citation asserted beyond the binding annex", missingRisk: "CRITICAL",
	},
	{
		id: "dpdp",
		fields: []string{
			"consent_notice_id", "data_principal_notice", "purpose_limitation_version",
			"grievance_redress_path", "erasure_request_path",
		},
		citations: []string{}, status: "configuration audit; no citation asserted beyond the binding annex", missingRisk: "CRITICAL",
	},
	{
		id:        "nydfs-cl7-2024",
		fields:    []string{"ecdis_lineage", "counterfactual_factors"},
		citations: []string{citationNYDFS}, status: "in-force-now supervisory guidance; not statute or regulation", missingRisk: "HIGH",
	},
	{
		id:        "ca-sb1120",
		fields:    []string{"reviewer_license_id", "specialty_match", "independent_record_opened"},
		citations: []string{citationCASB}, status: "in-force-now", missingRisk: "CRITICAL", medicalOnly: true,
	},
	{
		id:        "co-hb26-1139",
		fields:    []string{"reviewer_license_id", "specialty_match", "independent_record_opened"},
		citations: []string{citationCOHB}, status: "effective 2027-01-01 (not yet in force)", missingRisk: "HIGH", medicalOnly: true,
	},
}

func selectRegimes(selection string) ([]regimeAudit, error) {
	if selection == "" || selection == "all" {
		return append([]regimeAudit(nil), regimeAudits...), nil
	}
	aliases := map[string]string{
		"ca-cppa": "ca-cppa-admt", "eu-ccd2": "eu-ccd-2023-2225", "nydfs-cl7": "nydfs-cl7-2024",
	}
	if selection == "health-hitl" {
		selected := make([]regimeAudit, 0, 2)
		for _, regime := range regimeAudits {
			if regime.id == "ca-sb1120" || regime.id == "co-hb26-1139" {
				selected = append(selected, regime)
			}
		}
		return selected, nil
	}
	if alias, ok := aliases[selection]; ok {
		selection = alias
	}
	for _, regime := range regimeAudits {
		if regime.id == selection {
			return []regimeAudit{regime}, nil
		}
	}
	return nil, errConfig("unknown --regime; use all, a binding regime id, ca-cppa, eu-ccd2, health-hitl, or nydfs-cl7")
}
