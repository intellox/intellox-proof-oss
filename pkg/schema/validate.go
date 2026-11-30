// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"encoding/hex"
	"fmt"
	"strings"
)

func requireString(name, value string) error {
	if value == "" {
		return fmt.Errorf("%s is required", name)
	}
	return nil
}

func validateSHA256(name, value string) error {
	if len(value) != 64 || strings.ToLower(value) != value {
		return fmt.Errorf("%s must be 64 lowercase hexadecimal characters", name)
	}
	if _, err := hex.DecodeString(value); err != nil {
		return fmt.Errorf("%s must be hexadecimal: %w", name, err)
	}
	return nil
}

// Validate checks the strict format-v1 manifest constraints.
func (m Manifest) Validate() error {
	if m.Format != FormatV1 {
		return fmt.Errorf("format must be %q", FormatV1)
	}
	for name, value := range map[string]string{
		"tenant_id": m.TenantID, "checkpoint_id": m.CheckpointID, "key_id": m.KeyID,
		"signature": m.Signature,
	} {
		if err := requireString(name, value); err != nil {
			return err
		}
	}
	if m.FirstSeq < 1 || m.LastSeq < 1 || m.EventCount < 1 {
		return fmt.Errorf("manifest sequence bounds and event_count must be positive")
	}
	for name, value := range map[string]string{
		"events_sha256": m.EventsSHA256, "policy_sha256": m.PolicySHA256,
		"report_sha256": m.ReportSHA256,
	} {
		if err := validateSHA256(name, value); err != nil {
			return err
		}
	}
	if m.TilesSHA256 != nil {
		if err := validateSHA256("tiles_sha256", *m.TilesSHA256); err != nil {
			return err
		}
	}
	return nil
}

// Validate checks required receipt fields and its timestamp.
func (e LedgerEntry) Validate() error {
	for name, value := range map[string]string{
		"tenant_id": e.TenantID, "event_id": e.EventID,
		"payload_sha256": e.PayloadSHA256, "prev_entry_hash": e.PrevEntryHash,
		"entry_hash": e.EntryHash, "signature": e.Signature, "key_id": e.KeyID,
		"created_at": e.CreatedAt,
	} {
		if err := requireString(name, value); err != nil {
			return err
		}
	}
	if e.SeqID < 1 {
		return fmt.Errorf("seq_id must be positive")
	}
	_, _, err := ParseTimestamp(e.CreatedAt)
	return err
}

// Validate checks required checkpoint fields and its timestamp.
func (c Checkpoint) Validate() error {
	for name, value := range map[string]string{
		"checkpoint_id": c.CheckpointID, "tenant_id": c.TenantID,
		"merkle_root": c.MerkleRoot, "tip_hash": c.TipHash, "signature": c.Signature,
		"key_id": c.KeyID, "anchor_uri": c.AnchorURI, "created_at": c.CreatedAt,
	} {
		if err := requireString(name, value); err != nil {
			return err
		}
	}
	if c.FirstSeq < 1 || c.LastSeq < 1 || c.EventCount < 1 {
		return fmt.Errorf("checkpoint sequence bounds and event_count must be positive")
	}
	switch c.SealKind {
	case "", Ed25519SealKind, HybridSealKind:
	default:
		return fmt.Errorf("unsupported checkpoint seal_kind %q", c.SealKind)
	}
	_, _, err := ParseTimestamp(c.CreatedAt)
	return err
}

// Validate checks strict transparency-tile bounds and hash encodings.
func (t TransparencyTile) Validate() error {
	if err := requireString("tile_id", t.TileID); err != nil {
		return err
	}
	if t.SeqID < 1 || t.LeafIndex < 0 || t.LeafCount < 1 {
		return fmt.Errorf("invalid transparency tile sequence or leaf bounds")
	}
	if len(t.SiblingHashes) > 64 {
		return fmt.Errorf("transparency tile has more than 64 siblings")
	}
	if err := validateSHA256("entry_hash", t.EntryHash); err != nil {
		return err
	}
	for index, sibling := range t.SiblingHashes {
		if sibling.Position != "LEFT" && sibling.Position != "RIGHT" {
			return fmt.Errorf("sibling_hashes[%d].position must be LEFT or RIGHT", index)
		}
		if err := validateSHA256(fmt.Sprintf("sibling_hashes[%d].hash", index), sibling.Hash); err != nil {
			return err
		}
	}
	return nil
}

// Validate checks certificate algorithms and hybrid field consistency.
func (c PublicKeyCertificate) Validate() error {
	for name, value := range map[string]string{
		"issuer": c.Issuer, "key_id": c.KeyID, "public_key_pem": c.PublicKeyPEM,
		"signature": c.Signature,
	} {
		if err := requireString(name, value); err != nil {
			return err
		}
	}
	switch c.Algorithm {
	case Ed25519Algorithm:
		if c.MLDSA65PublicKey != "" || c.MLDSA65Signature != "" {
			return fmt.Errorf("Ed25519 certificate must not contain hybrid fields")
		}
	case HybridAlgorithm:
		if c.MLDSA65PublicKey == "" || c.MLDSA65Signature == "" {
			return fmt.Errorf("hybrid certificate requires ML-DSA-65 public key and signature")
		}
	default:
		return fmt.Errorf("unsupported certificate algorithm %q", c.Algorithm)
	}
	return nil
}
