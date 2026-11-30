// SPDX-License-Identifier: Apache-2.0

package verifier

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/intellox-ai/intellox-proof-oss/pkg/schema"
)

// MerkleRoot hashes raw SHA-256 leaves pairwise and duplicates an odd last node.
func MerkleRoot(entryHashes []string) (string, error) {
	if len(entryHashes) == 0 {
		empty := sha256.Sum256(nil)
		return hex.EncodeToString(empty[:]), nil
	}
	level := make([][]byte, len(entryHashes))
	for index, value := range entryHashes {
		decoded, err := hex.DecodeString(value)
		if err != nil || len(decoded) != sha256.Size {
			return "", fmt.Errorf("Merkle leaf %d is not a SHA-256 digest", index)
		}
		level[index] = decoded
	}
	for len(level) > 1 {
		if len(level)%2 == 1 {
			level = append(level, level[len(level)-1])
		}
		next := make([][]byte, 0, len(level)/2)
		for index := 0; index < len(level); index += 2 {
			joined := make([]byte, 0, 2*sha256.Size)
			joined = append(joined, level[index]...)
			joined = append(joined, level[index+1]...)
			digest := sha256.Sum256(joined)
			next = append(next, digest[:])
		}
		level = next
	}
	return hex.EncodeToString(level[0]), nil
}

// VerifyMerkleInclusion verifies a positioned path against a trusted root.
func VerifyMerkleInclusion(tile schema.TransparencyTile, expectedRoot string) bool {
	if tile.LeafCount < 1 || tile.LeafIndex < 0 || tile.LeafIndex >= tile.LeafCount || len(tile.SiblingHashes) > 64 {
		return false
	}
	current, err := hex.DecodeString(tile.EntryHash)
	if err != nil || len(current) != sha256.Size {
		return false
	}
	for _, sibling := range tile.SiblingHashes {
		other, decodeErr := hex.DecodeString(sibling.Hash)
		if decodeErr != nil || len(other) != sha256.Size {
			return false
		}
		var joined []byte
		switch sibling.Position {
		case "LEFT":
			joined = append(append(make([]byte, 0, 2*sha256.Size), other...), current...)
		case "RIGHT":
			joined = append(append(make([]byte, 0, 2*sha256.Size), current...), other...)
		default:
			return false
		}
		digest := sha256.Sum256(joined)
		current = digest[:]
	}
	return hex.EncodeToString(current) == expectedRoot
}
