// SPDX-License-Identifier: Apache-2.0

// Package schema defines the canonical Intellox proof receipt and bundle formats.
package schema

const (
	// FormatV1 is the portable evidence envelope version emitted by the Python core.
	FormatV1 = "intellox-proof/1"
	// GenesisHash is the previous-entry hash of sequence number one.
	GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"
	// Ed25519Algorithm identifies the original evidence seal.
	Ed25519Algorithm = "Ed25519"
	// HybridAlgorithm identifies the backward-compatible two-signature seal extension.
	HybridAlgorithm = "ML-DSA-65+Ed25519"
	// Checkpoint seal kinds mirror migration 0005 in the private Python core.
	Ed25519SealKind = "ed25519"
	HybridSealKind  = "hybrid-mldsa65"
	// UPLDisclaimer is embedded in machine output and reserved for future HTML reports.
	UPLDisclaimer = "Intellox Proof provides technical evidence, not legal advice, and does not create an attorney-client relationship. Consult a qualified attorney licensed in your jurisdiction."
)

// LedgerEntry is the canonical proof_ledger receipt. Hybrid fields are omitted
// for current Ed25519-only Python bundles.
type LedgerEntry struct {
	TenantID         string `json:"tenant_id"`
	SeqID            int64  `json:"seq_id"`
	EventID          string `json:"event_id"`
	PayloadCanonical string `json:"payload_canonical"`
	PayloadSHA256    string `json:"payload_sha256"`
	PrevEntryHash    string `json:"prev_entry_hash"`
	EntryHash        string `json:"entry_hash"`
	Signature        string `json:"signature"`
	KeyID            string `json:"key_id"`
	CreatedAt        string `json:"created_at"`
	MLDSA65Signature string `json:"mldsa65_signature,omitempty"`
}

// Checkpoint binds a complete contiguous receipt range to a Merkle root.
type Checkpoint struct {
	CheckpointID     string `json:"checkpoint_id"`
	TenantID         string `json:"tenant_id"`
	FirstSeq         int64  `json:"first_seq"`
	LastSeq          int64  `json:"last_seq"`
	EventCount       int    `json:"event_count"`
	MerkleRoot       string `json:"merkle_root"`
	TipHash          string `json:"tip_hash"`
	Signature        string `json:"signature"`
	KeyID            string `json:"key_id"`
	AnchorURI        string `json:"anchor_uri"`
	CreatedAt        string `json:"created_at"`
	SealKind         string `json:"seal_kind,omitempty"`
	MLDSA65Signature string `json:"mldsa65_signature,omitempty"`
}

// Manifest authenticates the exact bytes of the evidence archive members.
type Manifest struct {
	Format           string  `json:"format"`
	TenantID         string  `json:"tenant_id"`
	FirstSeq         int64   `json:"first_seq"`
	LastSeq          int64   `json:"last_seq"`
	EventCount       int     `json:"event_count"`
	CheckpointID     string  `json:"checkpoint_id"`
	EventsSHA256     string  `json:"events_sha256"`
	PolicySHA256     string  `json:"policy_sha256"`
	ReportSHA256     string  `json:"report_sha256"`
	TilesSHA256      *string `json:"tiles_sha256,omitempty"`
	KeyID            string  `json:"key_id"`
	Signature        string  `json:"signature"`
	MLDSA65Signature string  `json:"mldsa65_signature,omitempty"`
}

// SiblingHash is one positioned node in a Merkle inclusion path.
type SiblingHash struct {
	Position string `json:"position"`
	Hash     string `json:"hash"`
}

// TransparencyTile binds an event to its checkpoint inclusion proof.
type TransparencyTile struct {
	TileID           string        `json:"tile_id"`
	SeqID            int64         `json:"seq_id"`
	EntryHash        string        `json:"entry_hash"`
	PayloadCanonical string        `json:"payload_canonical"`
	LeafIndex        int64         `json:"leaf_index"`
	LeafCount        int64         `json:"leaf_count"`
	SiblingHashes    []SiblingHash `json:"sibling_hashes"`
}

// PublicKeyCertificate is self-signed by the evidence key. In hybrid mode,
// MLDSA65PublicKey is base64-encoded FIPS 204 public-key bytes and both
// Signature and MLDSA65Signature cover the certificate body.
type PublicKeyCertificate struct {
	Algorithm        string `json:"algorithm"`
	Issuer           string `json:"issuer"`
	KeyID            string `json:"key_id"`
	PublicKeyPEM     string `json:"public_key_pem"`
	Signature        string `json:"signature"`
	MLDSA65PublicKey string `json:"mldsa65_public_key,omitempty"`
	MLDSA65Signature string `json:"mldsa65_signature,omitempty"`
}

// VerificationResult is the stable machine-readable verifier result.
type VerificationResult struct {
	Status       string         `json:"status"`
	EventCount   int            `json:"event_count"`
	CheckpointID *string        `json:"checkpoint_id"`
	Errors       []string       `json:"errors"`
	Details      map[string]any `json:"details"`
	Disclaimer   string         `json:"disclaimer"`
}

// CheckpointBody contains exactly the fields covered by checkpoint signatures.
type CheckpointBody struct {
	CheckpointID string `json:"checkpoint_id"`
	TenantID     string `json:"tenant_id"`
	FirstSeq     int64  `json:"first_seq"`
	LastSeq      int64  `json:"last_seq"`
	EventCount   int    `json:"event_count"`
	MerkleRoot   string `json:"merkle_root"`
	TipHash      string `json:"tip_hash"`
	KeyID        string `json:"key_id"`
	AnchorURI    string `json:"anchor_uri"`
	CreatedAt    string `json:"created_at"`
}

// Body returns the canonical checkpoint signing fields with normalized UTC time.
func (c Checkpoint) Body(createdAtUTC string) CheckpointBody {
	return CheckpointBody{
		CheckpointID: c.CheckpointID,
		TenantID:     c.TenantID,
		FirstSeq:     c.FirstSeq,
		LastSeq:      c.LastSeq,
		EventCount:   c.EventCount,
		MerkleRoot:   c.MerkleRoot,
		TipHash:      c.TipHash,
		KeyID:        c.KeyID,
		AnchorURI:    c.AnchorURI,
		CreatedAt:    createdAtUTC,
	}
}
