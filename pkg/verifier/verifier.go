// SPDX-License-Identifier: Apache-2.0

// Package verifier performs bounded, fully offline Intellox evidence verification.
package verifier

import (
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"fmt"
	"os"
	"unicode/utf8"

	"github.com/intellox-ai/intellox-proof-oss/pkg/schema"
)

const (
	StatusVerified    = "verified"
	StatusTampered    = "tampered"
	StatusSchemaError = "schema_error"

	ExitVerified    = 0
	ExitTampered    = 1
	ExitSchemaError = 2
)

// Options supplies a local trust pin. No option enables network access.
type Options struct {
	TrustedPublicKeyPEM []byte
}

// ExitCode maps the stable result status to the I11 process contract.
func ExitCode(status string) int {
	switch status {
	case StatusVerified:
		return ExitVerified
	case StatusTampered:
		return ExitTampered
	default:
		return ExitSchemaError
	}
}

type parsedBundle struct {
	members     map[string][]byte
	manifest    schema.Manifest
	certificate schema.PublicKeyCertificate
	events      []schema.LedgerEntry
	checkpoint  schema.Checkpoint
	tiles       []schema.TransparencyTile
	report      map[string]any
}

func result(status string) schema.VerificationResult {
	return schema.VerificationResult{
		Status:     status,
		Errors:     make([]string, 0),
		Details:    make(map[string]any),
		Disclaimer: schema.UPLDisclaimer,
	}
}

func schemaFailure(err error) schema.VerificationResult {
	failed := result(StatusSchemaError)
	failed.Errors = append(failed.Errors, err.Error())
	return failed
}

func tamperFailure(parsed *parsedBundle, err error) schema.VerificationResult {
	failed := result(StatusTampered)
	failed.EventCount = len(parsed.events)
	if parsed.checkpoint.CheckpointID != "" {
		checkpointID := parsed.checkpoint.CheckpointID
		failed.CheckpointID = &checkpointID
	}
	failed.Errors = append(failed.Errors, err.Error())
	return failed
}

// Verify validates a tar.zst evidence bundle. The returned result is always
// serializable; operational and schema failures use StatusSchemaError.
func Verify(path string, options Options) schema.VerificationResult {
	members, err := ReadBundle(path)
	if err != nil {
		return schemaFailure(err)
	}
	parsed, err := parseBundle(members)
	if err != nil {
		return schemaFailure(err)
	}
	var pinned ed25519.PublicKey
	if len(options.TrustedPublicKeyPEM) != 0 {
		pinned, err = parseEd25519PEM(options.TrustedPublicKeyPEM)
		if err != nil {
			return schemaFailure(fmt.Errorf("invalid trusted public key: %w", err))
		}
	}
	if err := verifyAuthenticity(parsed, pinned); err != nil {
		return tamperFailure(parsed, err)
	}
	verified := result(StatusVerified)
	verified.EventCount = len(parsed.events)
	checkpointID := parsed.checkpoint.CheckpointID
	verified.CheckpointID = &checkpointID
	verified.Details = map[string]any{
		"checkpoint_verified":           true,
		"merkle_inclusion_verified":     true,
		"policy_sha256":                 parsed.manifest.PolicySHA256,
		"offline":                       true,
		"deletion_certificate_verified": parsed.report["certificate_type"] == "DELETION_CERTIFICATE",
		"transparency_tiles_verified":   parsed.tiles != nil,
		"hybrid_seal_verified":          parsed.certificate.Algorithm == schema.HybridAlgorithm,
	}
	return verified
}

// VerifyWithPublicKeyFile is a convenience wrapper for local PEM trust pins.
func VerifyWithPublicKeyFile(path, publicKeyPath string) schema.VerificationResult {
	var options Options
	if publicKeyPath != "" {
		pemBytes, err := os.ReadFile(publicKeyPath)
		if err != nil {
			return schemaFailure(fmt.Errorf("read trusted public key: %w", err))
		}
		options.TrustedPublicKeyPEM = pemBytes
	}
	return Verify(path, options)
}

func parseBundle(members map[string][]byte) (*parsedBundle, error) {
	parsed := &parsedBundle{members: members}
	var err error
	if parsed.manifest, err = schema.Decode[schema.Manifest](members["manifest.json"]); err != nil {
		return nil, fmt.Errorf("invalid manifest.json: %w", err)
	}
	if err = parsed.manifest.Validate(); err != nil {
		return nil, fmt.Errorf("invalid manifest.json: %w", err)
	}
	if parsed.certificate, err = schema.Decode[schema.PublicKeyCertificate](members["pubkey.json"]); err != nil {
		return nil, fmt.Errorf("invalid pubkey.json: %w", err)
	}
	if err = parsed.certificate.Validate(); err != nil {
		return nil, fmt.Errorf("invalid pubkey.json: %w", err)
	}
	if parsed.events, err = schema.Decode[[]schema.LedgerEntry](members["events.json"]); err != nil {
		return nil, fmt.Errorf("invalid events.json: %w", err)
	}
	if parsed.events == nil {
		return nil, fmt.Errorf("events.json must be an array")
	}
	for index, event := range parsed.events {
		if err := event.Validate(); err != nil {
			return nil, fmt.Errorf("invalid events.json entry %d: %w", index, err)
		}
	}
	if parsed.checkpoint, err = schema.Decode[schema.Checkpoint](members["checkpoint.json"]); err != nil {
		return nil, fmt.Errorf("invalid checkpoint.json: %w", err)
	}
	if err = parsed.checkpoint.Validate(); err != nil {
		return nil, fmt.Errorf("invalid checkpoint.json: %w", err)
	}
	if parsed.tiles, err = schema.Decode[[]schema.TransparencyTile](members["tiles.json"]); err != nil {
		return nil, fmt.Errorf("invalid tiles.json: %w", err)
	}
	if parsed.tiles == nil {
		return nil, fmt.Errorf("tiles.json must be an array")
	}
	for index, tile := range parsed.tiles {
		if err := tile.Validate(); err != nil {
			return nil, fmt.Errorf("invalid tiles.json entry %d: %w", index, err)
		}
	}
	if parsed.report, err = schema.Decode[map[string]any](members["report.json"]); err != nil {
		return nil, fmt.Errorf("invalid report.json: %w", err)
	}
	if parsed.report == nil {
		return nil, fmt.Errorf("report.json must be an object")
	}
	if !utf8.Valid(members["policy.txt"]) {
		return nil, fmt.Errorf("policy.txt must be valid UTF-8")
	}
	hybrid := parsed.certificate.Algorithm == schema.HybridAlgorithm
	checkpointHybrid := parsed.checkpoint.SealKind == schema.HybridSealKind
	if checkpointHybrid != hybrid || (!hybrid && parsed.checkpoint.SealKind == schema.HybridSealKind) {
		return nil, fmt.Errorf("checkpoint seal_kind disagrees with the certificate algorithm")
	}
	if (parsed.manifest.MLDSA65Signature != "") != hybrid || (parsed.checkpoint.MLDSA65Signature != "") != hybrid {
		return nil, fmt.Errorf("hybrid seal fields disagree with the certificate algorithm")
	}
	for index, event := range parsed.events {
		if (event.MLDSA65Signature != "") != hybrid {
			return nil, fmt.Errorf("event %d hybrid seal disagrees with the certificate algorithm", index)
		}
	}
	return parsed, nil
}

type certificateSigningBody struct {
	Algorithm        string `json:"algorithm"`
	Issuer           string `json:"issuer"`
	KeyID            string `json:"key_id"`
	PublicKeyPEM     string `json:"public_key_pem"`
	MLDSA65PublicKey string `json:"mldsa65_public_key,omitempty"`
}

type manifestSigningBody struct {
	Format       string  `json:"format"`
	TenantID     string  `json:"tenant_id"`
	FirstSeq     int64   `json:"first_seq"`
	LastSeq      int64   `json:"last_seq"`
	EventCount   int     `json:"event_count"`
	CheckpointID string  `json:"checkpoint_id"`
	EventsSHA256 string  `json:"events_sha256"`
	PolicySHA256 string  `json:"policy_sha256"`
	ReportSHA256 string  `json:"report_sha256"`
	TilesSHA256  *string `json:"tiles_sha256,omitempty"`
	KeyID        string  `json:"key_id"`
}

func certificateBytes(certificate schema.PublicKeyCertificate) ([]byte, error) {
	return schema.CanonicalizeValue(certificateSigningBody{
		Algorithm: certificate.Algorithm, Issuer: certificate.Issuer, KeyID: certificate.KeyID,
		PublicKeyPEM: certificate.PublicKeyPEM, MLDSA65PublicKey: certificate.MLDSA65PublicKey,
	})
}

func manifestBytes(manifest schema.Manifest) ([]byte, error) {
	return schema.CanonicalizeValue(manifestSigningBody{
		Format: manifest.Format, TenantID: manifest.TenantID, FirstSeq: manifest.FirstSeq,
		LastSeq: manifest.LastSeq, EventCount: manifest.EventCount,
		CheckpointID: manifest.CheckpointID, EventsSHA256: manifest.EventsSHA256,
		PolicySHA256: manifest.PolicySHA256, ReportSHA256: manifest.ReportSHA256,
		TilesSHA256: manifest.TilesSHA256, KeyID: manifest.KeyID,
	})
}

func verifyAuthenticity(parsed *parsedBundle, pinned ed25519.PublicKey) error {
	manifest := parsed.manifest
	events := parsed.events
	if len(events) == 0 || len(events) != manifest.EventCount {
		return fmt.Errorf("manifest event count does not match the event slice")
	}
	if events[0].SeqID != manifest.FirstSeq || events[len(events)-1].SeqID != manifest.LastSeq {
		return fmt.Errorf("manifest sequence range does not match events")
	}
	if manifest.CheckpointID != parsed.checkpoint.CheckpointID {
		return fmt.Errorf("manifest names a different checkpoint")
	}
	for _, event := range events {
		if event.TenantID != manifest.TenantID {
			return fmt.Errorf("tenant differs between manifest and events")
		}
	}

	seals, err := newSealVerifier(parsed.certificate)
	if err != nil {
		return fmt.Errorf("invalid bundled public key: %w", err)
	}
	certMessage, err := certificateBytes(parsed.certificate)
	if err != nil {
		return fmt.Errorf("canonicalize public-key certificate: %w", err)
	}
	if !seals.verify(parsed.certificate.Signature, parsed.certificate.MLDSA65Signature, certMessage) {
		return fmt.Errorf("public-key certificate signature is invalid")
	}
	if pinned != nil && subtle.ConstantTimeCompare(pinned, seals.ed25519) != 1 {
		return fmt.Errorf("bundle public key does not match the trusted key pin")
	}
	if manifest.KeyID != parsed.certificate.KeyID {
		return fmt.Errorf("manifest and certificate key ids differ")
	}
	manifestMessage, err := manifestBytes(manifest)
	if err != nil {
		return fmt.Errorf("canonicalize manifest: %w", err)
	}
	if !seals.verify(manifest.Signature, manifest.MLDSA65Signature, manifestMessage) {
		return fmt.Errorf("signed manifest is invalid")
	}
	if (parsed.tiles == nil) != (manifest.TilesSHA256 == nil) {
		return fmt.Errorf("transparency tile digest and archive members disagree")
	}

	canonicalPayloads := make([]string, 0, len(events)+len(parsed.tiles))
	for _, event := range events {
		canonicalPayloads = append(canonicalPayloads, event.PayloadCanonical)
	}
	for _, tile := range parsed.tiles {
		canonicalPayloads = append(canonicalPayloads, tile.PayloadCanonical)
	}
	if containsDirectPII(canonicalPayloads) {
		return fmt.Errorf("zero-PII invariant failed in canonical transparency evidence")
	}
	for _, event := range events {
		if err := checkCanonicalPayload(event.PayloadCanonical); err != nil {
			return fmt.Errorf("event payload is not RFC 8785 canonical JSON: %w", err)
		}
	}
	for _, tile := range parsed.tiles {
		if err := checkCanonicalPayload(tile.PayloadCanonical); err != nil {
			return fmt.Errorf("transparency tile payload is not RFC 8785 canonical JSON: %w", err)
		}
	}
	if len(parsed.tiles) != len(events) {
		return fmt.Errorf("transparency tile count differs from the event slice")
	}
	for index, event := range events {
		tile := parsed.tiles[index]
		if tile.SeqID != event.SeqID || tile.EntryHash != event.EntryHash ||
			tile.PayloadCanonical != event.PayloadCanonical || tile.LeafIndex != int64(index) ||
			tile.LeafCount != int64(len(events)) {
			return fmt.Errorf("transparency tile does not match its signed event")
		}
		if !VerifyMerkleInclusion(tile, parsed.checkpoint.MerkleRoot) {
			return fmt.Errorf("transparency tile Merkle inclusion proof is invalid")
		}
	}
	for _, event := range events {
		if event.KeyID != parsed.certificate.KeyID {
			return fmt.Errorf("key id differs between certificate and evidence")
		}
	}
	if parsed.checkpoint.KeyID != parsed.certificate.KeyID {
		return fmt.Errorf("key id differs between certificate and evidence")
	}
	if err := verifyChain(events, seals); err != nil {
		return err
	}
	if err := verifyCheckpoint(parsed.checkpoint, events, seals); err != nil {
		return err
	}
	if err := checkMemberDigests(parsed); err != nil {
		return err
	}
	if parsed.report["certificate_type"] == "DELETION_CERTIFICATE" {
		if err := verifyDeletionCertificate(parsed, seals); err != nil {
			return err
		}
	}
	return nil
}

func checkCanonicalPayload(payload string) error {
	canonical, err := schema.Canonicalize([]byte(payload))
	if err != nil {
		return err
	}
	if !bytes.Equal(canonical, []byte(payload)) {
		return fmt.Errorf("non-canonical bytes")
	}
	return nil
}

func verifyChain(events []schema.LedgerEntry, seals sealVerifier) error {
	tenantID := ""
	previousHash := schema.GenesisHash
	var expectedSequence int64 = 1
	for index, event := range events {
		if index == 0 && event.SeqID > 1 {
			previousHash = event.PrevEntryHash
			expectedSequence = event.SeqID
		}
		if index == 0 {
			tenantID = event.TenantID
		}
		if event.TenantID != tenantID || event.SeqID != expectedSequence || event.SeqID < 1 {
			return fmt.Errorf("event chain sequence or tenant is not contiguous")
		}
		if event.PrevEntryHash != previousHash {
			return fmt.Errorf("event chain previous hash is invalid at sequence %d", event.SeqID)
		}
		if err := checkCanonicalPayload(event.PayloadCanonical); err != nil {
			return fmt.Errorf("event payload is not RFC 8785 canonical JSON")
		}
		if sha256Hex([]byte(event.PayloadCanonical)) != event.PayloadSHA256 {
			return fmt.Errorf("event payload hash is invalid at sequence %d", event.SeqID)
		}
		_, normalized, err := schema.ParseTimestamp(event.CreatedAt)
		if err != nil {
			return fmt.Errorf("event timestamp is invalid at sequence %d", event.SeqID)
		}
		expectedHash := EntryHash(event.PrevEntryHash, event.SeqID, event.EventID, event.PayloadSHA256, normalized)
		if event.EntryHash != expectedHash {
			return fmt.Errorf("event entry hash is invalid at sequence %d", event.SeqID)
		}
		if !seals.verify(event.Signature, event.MLDSA65Signature, []byte(expectedHash)) {
			return fmt.Errorf("event signature is invalid at sequence %d", event.SeqID)
		}
		previousHash = event.EntryHash
		expectedSequence++
	}
	return nil
}

func verifyCheckpoint(checkpoint schema.Checkpoint, events []schema.LedgerEntry, seals sealVerifier) error {
	if len(events) == 0 || checkpoint.EventCount != len(events) {
		return fmt.Errorf("checkpoint event count is invalid")
	}
	if checkpoint.FirstSeq != events[0].SeqID || checkpoint.LastSeq != events[len(events)-1].SeqID {
		return fmt.Errorf("checkpoint range differs from events")
	}
	if checkpoint.LastSeq < checkpoint.FirstSeq || int64(checkpoint.EventCount) != checkpoint.LastSeq-checkpoint.FirstSeq+1 {
		return fmt.Errorf("checkpoint is not a complete contiguous event slice")
	}
	hashes := make([]string, len(events))
	for index, event := range events {
		if event.TenantID != checkpoint.TenantID || event.SeqID != checkpoint.FirstSeq+int64(index) {
			return fmt.Errorf("checkpoint tenant or sequence is invalid")
		}
		hashes[index] = event.EntryHash
	}
	root, err := MerkleRoot(hashes)
	if err != nil || checkpoint.MerkleRoot != root {
		return fmt.Errorf("checkpoint Merkle root is invalid")
	}
	if checkpoint.TipHash != events[len(events)-1].EntryHash {
		return fmt.Errorf("checkpoint tip hash is invalid")
	}
	message, err := CheckpointSigningBytes(checkpoint)
	if err != nil {
		return fmt.Errorf("checkpoint timestamp is invalid")
	}
	if !seals.verify(checkpoint.Signature, checkpoint.MLDSA65Signature, message) {
		return fmt.Errorf("checkpoint signature is invalid")
	}
	return nil
}

func checkMemberDigests(parsed *parsedBundle) error {
	expected := map[string]string{
		"events.json": parsed.manifest.EventsSHA256,
		"policy.txt":  parsed.manifest.PolicySHA256,
		"report.json": parsed.manifest.ReportSHA256,
	}
	if parsed.manifest.TilesSHA256 != nil {
		expected["tiles.json"] = *parsed.manifest.TilesSHA256
	}
	for name, digest := range expected {
		member, ok := parsed.members[name]
		if !ok || sha256Hex(member) != digest {
			return fmt.Errorf("%s digest differs from manifest", name)
		}
	}
	return nil
}
