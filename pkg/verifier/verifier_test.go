// SPDX-License-Identifier: Apache-2.0

package verifier

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/intellox-ai/intellox-proof-oss/pkg/schema"
	"github.com/klauspost/compress/zstd"
)

type testBundle struct {
	members  map[string][]byte
	edPublic ed25519.PublicKey
	seals    sealVerifier
	message  []byte
	edSig    string
	mlSig    string
}

func TestHybridAndEd25519Bundles(t *testing.T) {
	for _, hybrid := range []bool{false, true} {
		name := schema.Ed25519Algorithm
		if hybrid {
			name = schema.HybridAlgorithm
		}
		t.Run(name, func(t *testing.T) {
			fixture := makeTestBundle(t, hybrid)
			path := filepath.Join(t.TempDir(), "fixture.ixproof")
			writeTestArchive(t, path, fixture.members)
			verification := Verify(path, Options{})
			if verification.Status != StatusVerified {
				t.Fatalf("verification failed: %#v", verification)
			}
			if verification.EventCount != 3 || verification.Details["hybrid_seal_verified"] != hybrid {
				t.Fatalf("unexpected verification details: %#v", verification)
			}
			if verification.Disclaimer != schema.UPLDisclaimer {
				t.Fatal("machine result lacks UPL disclaimer")
			}

			pinned := Verify(path, Options{TrustedPublicKeyPEM: fixture.members["trusted.pem"]})
			if pinned.Status != StatusVerified {
				t.Fatalf("trusted pin verification failed: %#v", pinned)
			}
			otherPublic, _, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			wrongPin := Verify(path, Options{TrustedPublicKeyPEM: marshalPublicKey(t, otherPublic)})
			if wrongPin.Status != StatusTampered {
				t.Fatalf("wrong trust pin returned %#v", wrongPin)
			}

			if !fixture.seals.verify(fixture.edSig, fixture.mlSig, fixture.message) {
				t.Fatal("generated seal did not verify")
			}
			if fixture.seals.verify(fixture.edSig, fixture.mlSig, append(fixture.message, 'x')) {
				t.Fatal("seal verified a mutated message")
			}
		})
	}
}

func makeTestBundle(t *testing.T, hybrid bool) testBundle {
	t.Helper()
	edPublic, edPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var mlPrivate *mldsa.PrivateKey
	if hybrid {
		mlPrivate, err = mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
	}
	sign := func(message []byte) (string, string) {
		edSignature := base64.StdEncoding.EncodeToString(ed25519.Sign(edPrivate, message))
		if !hybrid {
			return edSignature, ""
		}
		mlSignature, err := mlPrivate.Sign(nil, message, nil)
		if err != nil {
			t.Fatal(err)
		}
		return edSignature, base64.StdEncoding.EncodeToString(mlSignature)
	}

	certificate := schema.PublicKeyCertificate{
		Algorithm: schema.Ed25519Algorithm, Issuer: "interop-test", KeyID: "interop-test",
		PublicKeyPEM: string(marshalPublicKey(t, edPublic)),
	}
	if hybrid {
		certificate.Algorithm = schema.HybridAlgorithm
		certificate.MLDSA65PublicKey = base64.StdEncoding.EncodeToString(mlPrivate.PublicKey().Bytes())
	}
	certificateMessage, err := certificateBytes(certificate)
	if err != nil {
		t.Fatal(err)
	}
	certificate.Signature, certificate.MLDSA65Signature = sign(certificateMessage)
	certificateJSON, err := schema.Marshal(certificate)
	if err != nil {
		t.Fatal(err)
	}

	events := make([]schema.LedgerEntry, 3)
	previous := schema.GenesisHash
	for index := range events {
		payload, err := schema.CanonicalizeValue(map[string]any{
			"kind": "HYBRID_TEST", "sequence": index + 1, "nested": map[string]any{"a": true},
		})
		if err != nil {
			t.Fatal(err)
		}
		createdAt := time.Date(2026, 1, 2, 3, 4, 5+index, 123456000, time.UTC)
		event := schema.LedgerEntry{
			TenantID: "tenant-test", SeqID: int64(index + 1), EventID: "event-" + string(rune('1'+index)),
			PayloadCanonical: string(payload), PayloadSHA256: sha256Hex(payload), PrevEntryHash: previous,
			KeyID: certificate.KeyID, CreatedAt: schema.ISO8601UTC(createdAt),
		}
		event.EntryHash = EntryHash(previous, event.SeqID, event.EventID, event.PayloadSHA256, event.CreatedAt)
		event.Signature, event.MLDSA65Signature = sign([]byte(event.EntryHash))
		events[index] = event
		previous = event.EntryHash
	}
	eventsJSON, err := schema.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}

	hashes := make([]string, len(events))
	for index, event := range events {
		hashes[index] = event.EntryHash
	}
	root, err := MerkleRoot(hashes)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint := schema.Checkpoint{
		CheckpointID: "checkpoint-test", TenantID: "tenant-test", FirstSeq: 1, LastSeq: 3,
		EventCount: 3, MerkleRoot: root, TipHash: events[2].EntryHash, KeyID: certificate.KeyID,
		AnchorURI: "file:///not-read/checkpoint.json", CreatedAt: "2026-01-02T03:04:08.123456Z",
	}
	if hybrid {
		checkpoint.SealKind = schema.HybridSealKind
	} else {
		checkpoint.SealKind = schema.Ed25519SealKind
	}
	checkpointMessage, err := CheckpointSigningBytes(checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint.Signature, checkpoint.MLDSA65Signature = sign(checkpointMessage)
	checkpointJSON, err := schema.Marshal(checkpoint)
	if err != nil {
		t.Fatal(err)
	}

	tiles := make([]schema.TransparencyTile, len(events))
	for index, event := range events {
		tiles[index] = schema.TransparencyTile{
			TileID: "tile:" + event.EventID, SeqID: event.SeqID, EntryHash: event.EntryHash,
			PayloadCanonical: event.PayloadCanonical, LeafIndex: int64(index), LeafCount: int64(len(events)),
			SiblingHashes: testInclusionProof(t, hashes, index),
		}
	}
	tilesJSON, err := schema.Marshal(tiles)
	if err != nil {
		t.Fatal(err)
	}
	tilesDigest := sha256Hex(tilesJSON)
	policy := []byte("DENY > ESCALATE > ALLOW\n")
	report, err := schema.Marshal(map[string]any{"kind": "HYBRID_TEST", "event_count": 3})
	if err != nil {
		t.Fatal(err)
	}
	manifest := schema.Manifest{
		Format: schema.FormatV1, TenantID: "tenant-test", FirstSeq: 1, LastSeq: 3, EventCount: 3,
		CheckpointID: checkpoint.CheckpointID, EventsSHA256: sha256Hex(eventsJSON),
		PolicySHA256: sha256Hex(policy), ReportSHA256: sha256Hex(report), TilesSHA256: &tilesDigest,
		KeyID: certificate.KeyID,
	}
	manifestMessage, err := manifestBytes(manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifest.Signature, manifest.MLDSA65Signature = sign(manifestMessage)
	manifestJSON, err := schema.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}

	seals, err := newSealVerifier(certificate)
	if err != nil {
		t.Fatal(err)
	}
	return testBundle{
		members: map[string][]byte{
			"manifest.json": manifestJSON, "events.json": eventsJSON, "checkpoint.json": checkpointJSON,
			"pubkey.json": certificateJSON, "policy.txt": policy, "report.json": report,
			"tiles.json": tilesJSON, "trusted.pem": marshalPublicKey(t, edPublic),
		},
		edPublic: edPublic, seals: seals, message: []byte(events[0].EntryHash), edSig: events[0].Signature,
		mlSig: events[0].MLDSA65Signature,
	}
}

func marshalPublicKey(t *testing.T, public ed25519.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func testInclusionProof(t *testing.T, hashes []string, leafIndex int) []schema.SiblingHash {
	t.Helper()
	level := make([][]byte, len(hashes))
	for index, hash := range hashes {
		decoded, err := hex.DecodeString(hash)
		if err != nil {
			t.Fatal(err)
		}
		level[index] = decoded
	}
	index := leafIndex
	proof := make([]schema.SiblingHash, 0)
	for len(level) > 1 {
		if len(level)%2 == 1 {
			level = append(level, level[len(level)-1])
		}
		sibling := index + 1
		position := "RIGHT"
		if index%2 == 1 {
			sibling = index - 1
			position = "LEFT"
		}
		proof = append(proof, schema.SiblingHash{Position: position, Hash: hex.EncodeToString(level[sibling])})
		next := make([][]byte, 0, len(level)/2)
		for offset := 0; offset < len(level); offset += 2 {
			digest := sha256Sum(append(append([]byte{}, level[offset]...), level[offset+1]...))
			next = append(next, digest)
		}
		level = next
		index /= 2
	}
	return proof
}

func sha256Sum(data []byte) []byte {
	digest := sha256Hex(data)
	decoded, _ := hex.DecodeString(digest)
	return decoded
}

func writeTestArchive(t *testing.T, path string, members map[string][]byte) {
	t.Helper()
	var output bytes.Buffer
	compressed, err := zstd.NewWriter(&output)
	if err != nil {
		t.Fatal(err)
	}
	archive := tar.NewWriter(compressed)
	for _, name := range evidenceFiles {
		data := members[name]
		header := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg}
		if err := archive.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, output.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}
