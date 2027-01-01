// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/intellox-ai/intellox-proof-oss/pkg/verifier"
)

func TestVersionAndUsage(t *testing.T) {
	var output bytes.Buffer
	if code := run([]string{"version"}, &output, strings.NewReader(""), false); code != 0 {
		t.Fatalf("version exit=%d", code)
	}
	if !strings.HasPrefix(output.String(), "ix ") {
		t.Fatalf("version output=%q", output.String())
	}
	output.Reset()
	if code := run([]string{"help"}, &output, strings.NewReader(""), false); code != 0 {
		t.Fatalf("help exit=%d", code)
	}
	for _, expected := range []string{"ix verify", "ix probe", "ix version", "pass bundles by relative or absolute path"} {
		if !strings.Contains(output.String(), expected) {
			t.Fatalf("help missing %q", expected)
		}
	}
	output.Reset()
	if code := run(nil, &output, strings.NewReader(""), false); code != 2 {
		t.Fatalf("no arguments exit=%d", code)
	}
	output.Reset()
	if code := run([]string{"frobnicate"}, &output, strings.NewReader(""), false); code != 2 {
		t.Fatalf("unknown command exit=%d", code)
	}
	if !strings.Contains(output.String(), "unknown command: frobnicate") {
		t.Fatalf("unknown command output=%q", output.String())
	}
}

func TestVerifyDispatchRespectsTerminal(t *testing.T) {
	missing := "/nonexistent/evidence.ixproof"
	var plain bytes.Buffer
	if code := run([]string{"verify", missing}, &plain, strings.NewReader(""), true); code != verifier.ExitSchemaError {
		t.Fatalf("verify on terminal exit=%d", code)
	}
	if !strings.HasPrefix(plain.String(), "Could not read verification input\n") {
		t.Fatalf("terminal verify not plain:\n%s", plain.String())
	}
	var piped bytes.Buffer
	if code := run([]string{"verify", missing}, &piped, strings.NewReader(""), false); code != verifier.ExitSchemaError {
		t.Fatalf("verify piped exit=%d", code)
	}
	if !strings.HasPrefix(piped.String(), "{\"status\":\"schema_error\"") {
		t.Fatalf("piped verify not JSON:\n%s", piped.String())
	}
	var forced bytes.Buffer
	if code := run([]string{"verify", "--json", missing}, &forced, strings.NewReader(""), true); code != verifier.ExitSchemaError {
		t.Fatalf("verify --json exit=%d", code)
	}
	if !strings.HasPrefix(forced.String(), "{\"status\":\"schema_error\"") {
		t.Fatalf("verify --json on terminal not JSON:\n%s", forced.String())
	}
}

func TestProbeAndSealDispatch(t *testing.T) {
	var probeOutput bytes.Buffer
	if code := run([]string{"probe", "--help"}, &probeOutput, strings.NewReader(""), false); code != 0 {
		t.Fatalf("probe help exit=%d", code)
	}
	if !strings.Contains(probeOutput.String(), "intellox-probe") {
		t.Fatalf("probe help output=%q", probeOutput.String())
	}
	var sealOutput bytes.Buffer
	if code := run([]string{"seal"}, &sealOutput, strings.NewReader(""), false); code != 2 {
		t.Fatalf("seal without arguments exit=%d", code)
	}
	if !strings.Contains(sealOutput.String(), "usage: intellox-seal sign|verify") {
		t.Fatalf("seal usage output=%q", sealOutput.String())
	}
}
