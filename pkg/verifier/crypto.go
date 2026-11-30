// SPDX-License-Identifier: Apache-2.0

package verifier

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strconv"
	"strings"

	"github.com/intellox-ai/intellox-proof-oss/pkg/schema"
)

func sha256Hex(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

// EntryHash implements SHA256(prev|seq|event|payload_hash|created_at_utc).
func EntryHash(previous string, sequence int64, eventID, payloadSHA256, createdAtUTC string) string {
	preimage := strings.Join([]string{
		previous,
		strconv.FormatInt(sequence, 10),
		eventID,
		payloadSHA256,
		createdAtUTC,
	}, "|")
	return sha256Hex([]byte(preimage))
}

// CheckpointSigningBytes returns the exact JCS bytes covered by both seals.
func CheckpointSigningBytes(checkpoint schema.Checkpoint) ([]byte, error) {
	_, normalized, err := schema.ParseTimestamp(checkpoint.CreatedAt)
	if err != nil {
		return nil, err
	}
	return schema.CanonicalizeValue(checkpoint.Body(normalized))
}

func strictBase64(encoded string) ([]byte, error) {
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	if base64.StdEncoding.EncodeToString(decoded) != encoded {
		return nil, fmt.Errorf("base64 value is not canonical standard base64")
	}
	return decoded, nil
}

func parseEd25519PEM(data []byte) (ed25519.PublicKey, error) {
	block, rest := pem.Decode(data)
	if block == nil || len(rest) != 0 {
		return nil, fmt.Errorf("public key is not one PEM block")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok || len(key) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key is not Ed25519")
	}
	return key, nil
}

type sealVerifier struct {
	ed25519 ed25519.PublicKey
	mldsa65 *mldsa.PublicKey
	hybrid  bool
}

func (s sealVerifier) verify(edSignature, mlSignature string, message []byte) bool {
	edBytes, err := strictBase64(edSignature)
	if err != nil || len(edBytes) != ed25519.SignatureSize {
		return false
	}
	if !ed25519.Verify(s.ed25519, message, edBytes) {
		return false
	}
	if !s.hybrid {
		return mlSignature == ""
	}
	if s.mldsa65 == nil || mlSignature == "" {
		return false
	}
	mlBytes, err := strictBase64(mlSignature)
	if err != nil || len(mlBytes) != mldsa.MLDSA65().SignatureSize() {
		return false
	}
	return mldsa.Verify(s.mldsa65, message, mlBytes, nil) == nil
}

func newSealVerifier(certificate schema.PublicKeyCertificate) (sealVerifier, error) {
	edKey, err := parseEd25519PEM([]byte(certificate.PublicKeyPEM))
	if err != nil {
		return sealVerifier{}, err
	}
	verifier := sealVerifier{ed25519: edKey, hybrid: certificate.Algorithm == schema.HybridAlgorithm}
	if verifier.hybrid {
		raw, decodeErr := strictBase64(certificate.MLDSA65PublicKey)
		if decodeErr != nil {
			return sealVerifier{}, fmt.Errorf("invalid ML-DSA-65 public key encoding: %w", decodeErr)
		}
		mlKey, keyErr := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
		if keyErr != nil {
			return sealVerifier{}, fmt.Errorf("invalid ML-DSA-65 public key: %w", keyErr)
		}
		verifier.mldsa65 = mlKey
	}
	return verifier, nil
}
