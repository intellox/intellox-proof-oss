// SPDX-License-Identifier: Apache-2.0

package verifier

import (
	"fmt"
	"reflect"

	"github.com/intellox-ai/intellox-proof-oss/pkg/schema"
)

func embeddedEvent(report map[string]any, name string) (schema.LedgerEntry, error) {
	raw, ok := report[name]
	if !ok {
		return schema.LedgerEntry{}, fmt.Errorf("deletion report is missing %s", name)
	}
	encoded, err := schema.Marshal(raw)
	if err != nil {
		return schema.LedgerEntry{}, err
	}
	event, err := schema.Decode[schema.LedgerEntry](encoded)
	if err != nil {
		return schema.LedgerEntry{}, fmt.Errorf("invalid %s: %w", name, err)
	}
	if err := event.Validate(); err != nil {
		return schema.LedgerEntry{}, fmt.Errorf("invalid %s: %w", name, err)
	}
	return event, nil
}

func objectField(object map[string]any, name string) map[string]any {
	nested, _ := object[name].(map[string]any)
	return nested
}

func verifyDeletionCertificate(parsed *parsedBundle, seals sealVerifier) error {
	initiated, err := embeddedEvent(parsed.report, "initiation_event")
	if err != nil {
		return err
	}
	verified, err := embeddedEvent(parsed.report, "verification_event")
	if err != nil {
		return err
	}
	related := []struct {
		event schema.LedgerEntry
		kind  string
	}{
		{initiated, "ERASURE_INITIATED"},
		{verified, "ERASURE_VERIFIED"},
	}
	for _, item := range related {
		event := item.event
		if event.TenantID != parsed.manifest.TenantID || event.KeyID != parsed.certificate.KeyID {
			return fmt.Errorf("deletion evidence tenant or key ID differs from the certificate")
		}
		if err := verifyChain([]schema.LedgerEntry{event}, seals); err != nil {
			return fmt.Errorf("%s signature or payload hash is invalid", item.kind)
		}
		payload, err := schema.Decode[map[string]any]([]byte(event.PayloadCanonical))
		if err != nil {
			return fmt.Errorf("%s payload is invalid", item.kind)
		}
		if payload["kind"] != item.kind {
			return fmt.Errorf("related deletion event is not %s", item.kind)
		}
		for _, field := range []string{"erasure_id", "subject_hashes", "document_sha256"} {
			if !reflect.DeepEqual(payload[field], parsed.report[field]) {
				return fmt.Errorf("deletion event %s differs from the report", field)
			}
		}
		backupPolicy := objectField(parsed.report, "backup_policy")
		if !reflect.DeepEqual(payload["backup_policy_reference"], backupPolicy["reference"]) {
			return fmt.Errorf("deletion event backup policy differs from the report")
		}
	}
	if initiated.EventID != parsed.report["initiated_event_id"] {
		return fmt.Errorf("initiation event ID differs from the report")
	}
	if verified.EventID != parsed.report["verified_event_id"] {
		return fmt.Errorf("verification event ID differs from the report")
	}
	if verified.EntryHash != parsed.report["verified_entry_hash"] {
		return fmt.Errorf("verification entry hash differs from the report")
	}
	found := false
	for _, event := range parsed.events {
		if event.EventID == verified.EventID && event.EntryHash == verified.EntryHash {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("checkpoint slice does not contain the certified ERASURE_VERIFIED event")
	}
	initiatedTime, _, _ := schema.ParseTimestamp(initiated.CreatedAt)
	verifiedTime, _, _ := schema.ParseTimestamp(verified.CreatedAt)
	if initiatedTime.After(verifiedTime) {
		return fmt.Errorf("erasure initiation follows verification")
	}
	verifiedPayload, err := schema.Decode[map[string]any]([]byte(verified.PayloadCanonical))
	if err != nil {
		return fmt.Errorf("verification event payload is invalid")
	}
	probes := objectField(parsed.report, "probes")
	for _, value := range []any{
		verifiedPayload["exact_metadata_matches"],
		verifiedPayload["scoped_nearest_neighbour_matches"],
		probes["exact_metadata_matches"],
		probes["scoped_nearest_neighbour_matches"],
	} {
		number, ok := value.(float64)
		if !ok || number != 0 {
			return fmt.Errorf("deletion certificate does not prove zero scoped probe matches")
		}
	}
	if asserted, ok := probes["global_zero_nn_asserted"].(bool); !ok || asserted {
		return fmt.Errorf("deletion certificate does not prove zero scoped probe matches")
	}
	return nil
}
