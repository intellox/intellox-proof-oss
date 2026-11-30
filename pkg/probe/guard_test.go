// SPDX-License-Identifier: Apache-2.0

package probe_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/intellox-ai/intellox-proof-oss/pkg/probe"
)

func TestRFC1918AndLoopbackGuard(t *testing.T) {
	for _, allowed := range []string{
		"10.0.0.8", "172.16.4.2:5432", "192.168.1.10", "127.0.0.1",
		"localhost", "postgres://[::1]:5432/proof",
	} {
		if _, err := probe.ValidateTarget(allowed, false); err != nil {
			t.Errorf("ValidateTarget(%q) rejected allowed target: %v", allowed, err)
		}
	}
	for _, refused := range []string{
		"8.8.8.8", "1.1.1.1", "1.1.1.1:5432", "postgres://8.8.8.8/proof",
		"172.32.0.1", "::1%lo0", "0.0.0.0", "224.0.0.1",
	} {
		if _, err := probe.ValidateTarget(refused, false); err == nil {
			t.Errorf("ValidateTarget(%q) unexpectedly succeeded", refused)
		}
	}
	for _, public := range []string{"8.8.8.8", "1.1.1.1", "2001:4860:4860::8888"} {
		if _, err := probe.ValidateTarget(public, true); err != nil {
			t.Errorf("explicit override rejected %q: %v", public, err)
		}
	}
	if _, err := probe.ValidateTarget("example.com", true); err == nil {
		t.Fatal("hostname unexpectedly triggered a resolution path")
	}
}

func TestRejectedTargetDoesNotCreateOutputDirectory(t *testing.T) {
	output := filepath.Join(t.TempDir(), "must-not-exist")
	var stdout bytes.Buffer
	exitCode := probe.Run([]string{"rag", "--out-dir", output, "--qdrant-url", "http://8.8.8.8:6333"}, &stdout)
	if exitCode != probe.ExitError {
		t.Fatalf("got exit %d, want %d: %s", exitCode, probe.ExitError, stdout.String())
	}
	if !strings.Contains(stdout.String(), "outside RFC1918/loopback") {
		t.Fatalf("missing guard rejection: %s", stdout.String())
	}
	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatalf("rejected probe created output directory: %v", err)
	}
}

func TestConfigurationErrorsExitOne(t *testing.T) {
	for _, args := range [][]string{
		{}, {"unknown"}, {"rag"}, {"decision"}, {"report"},
		{"decision", "--logs", "records.parquet"},
		{"rag", "--qdrant-url", "http://127.0.0.1:6333", "--format", "xml"},
	} {
		var stdout bytes.Buffer
		if code := probe.Run(args, &stdout); code != probe.ExitError {
			t.Errorf("Run(%v) exit %d, want 1: %s", args, code, stdout.String())
		}
	}
}
