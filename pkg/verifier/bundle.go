// SPDX-License-Identifier: Apache-2.0

package verifier

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/klauspost/compress/zstd"
)

const maxMemberBytes = 32 * 1024 * 1024

var evidenceFiles = []string{
	"manifest.json",
	"events.json",
	"checkpoint.json",
	"pubkey.json",
	"policy.txt",
	"report.json",
	"tiles.json",
}

// ReadBundle reads a bounded, flat seven-member tar.zst archive entirely in
// memory. It never extracts files, follows archive paths, or opens anchor URIs.
func ReadBundle(path string) (map[string][]byte, error) {
	stream, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open evidence bundle: %w", err)
	}
	defer stream.Close()

	compressed, err := zstd.NewReader(stream)
	if err != nil {
		return nil, fmt.Errorf("initialize zstd reader: %w", err)
	}
	defer compressed.Close()

	allowed := make(map[string]struct{}, len(evidenceFiles))
	for _, name := range evidenceFiles {
		allowed[name] = struct{}{}
	}
	members := make(map[string][]byte, len(evidenceFiles))
	archive := tar.NewReader(compressed)
	for {
		header, nextErr := archive.Next()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			return nil, fmt.Errorf("read tar.zst evidence bundle: %w", nextErr)
		}
		if _, ok := allowed[header.Name]; !ok {
			return nil, fmt.Errorf("unsafe or unexpected bundle member %q", header.Name)
		}
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA {
			return nil, fmt.Errorf("bundle member %q is not a regular file", header.Name)
		}
		if _, duplicate := members[header.Name]; duplicate {
			return nil, fmt.Errorf("duplicate bundle member %q", header.Name)
		}
		if header.Size < 0 || header.Size > maxMemberBytes {
			return nil, fmt.Errorf("bundle member %q exceeds the size limit", header.Name)
		}
		data, readErr := io.ReadAll(io.LimitReader(archive, maxMemberBytes+1))
		if readErr != nil {
			return nil, fmt.Errorf("read bundle member %q: %w", header.Name, readErr)
		}
		if len(data) > maxMemberBytes || int64(len(data)) != header.Size {
			return nil, fmt.Errorf("bundle member %q has an invalid size", header.Name)
		}
		members[header.Name] = data
	}
	if len(members) != len(evidenceFiles) {
		return nil, fmt.Errorf("evidence bundle must contain exactly seven signed members")
	}
	for _, name := range evidenceFiles {
		if _, ok := members[name]; !ok {
			return nil, fmt.Errorf("evidence bundle is missing %s", name)
		}
	}
	return members, nil
}
