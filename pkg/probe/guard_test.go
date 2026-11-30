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
	exitCode := probe.Run([]string{"rag", "--out-dir", output, "8.8.8.8"}, &stdout)
	if exitCode != probe.ExitUsage {
		t.Fatalf("got exit %d, want %d: %s", exitCode, probe.ExitUsage, stdout.String())
	}
	if !strings.Contains(stdout.String(), `"code":"TARGET_REJECTED"`) {
		t.Fatalf("missing structured rejection: %s", stdout.String())
	}
	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatalf("rejected probe created output directory: %v", err)
	}
}

func TestSubcommandsReturnNotImplementedWithoutWriting(t *testing.T) {
	for _, command := range []string{"rag", "decision", "report"} {
		t.Run(command, func(t *testing.T) {
			output := filepath.Join(t.TempDir(), "must-not-exist")
			var stdout bytes.Buffer
			exitCode := probe.Run([]string{command, "--out-dir", output, "--format", "json", "--timeout-ms", "1", "127.0.0.1"}, &stdout)
			if exitCode != probe.ExitNotImplemented {
				t.Fatalf("got exit %d: %s", exitCode, stdout.String())
			}
			for _, expected := range []string{`"status":"not_implemented"`, `"outbound":false`, `"read_only":true`, `"disclaimer"`} {
				if !strings.Contains(stdout.String(), expected) {
					t.Errorf("output lacks %s: %s", expected, stdout.String())
				}
			}
			if _, err := os.Stat(output); !os.IsNotExist(err) {
				t.Fatalf("skeleton created output directory: %v", err)
			}
		})
	}
}
