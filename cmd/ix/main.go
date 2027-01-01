// SPDX-License-Identifier: Apache-2.0

// Command ix is the single Intellox Proof command line entry point. It
// dispatches to the verify, probe and seal tools from any working directory.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/intellox-ai/intellox-proof-oss/internal/buildinfo"
	"github.com/intellox-ai/intellox-proof-oss/internal/term"
	"github.com/intellox-ai/intellox-proof-oss/pkg/probe"
	"github.com/intellox-ai/intellox-proof-oss/pkg/seal"
	"github.com/intellox-ai/intellox-proof-oss/pkg/verify"
)

const usageText = `ix - Intellox Proof offline verification toolkit

usage:
  ix verify [--pubkey trusted-ed25519.pem] [--json] bundle.ixproof
  ix probe <rag|decision|report> [flags]
  ix version
  ix help

examples:
  ix verify ~/Downloads/intellox-receipt.ixproof
  ix verify --json evidence.ixproof | jq .status
  ix probe decision --logs ./synthetic-decisions.jsonl --regime all

The verify command prints a plain summary on a terminal and JSON for pipes,
redirects and --json. It never uses the network. Every command runs from any
directory; pass bundles by relative or absolute path.`

func usage(writer io.Writer) {
	fmt.Fprintln(writer, usageText)
}

func run(args []string, stdout io.Writer, stdin io.Reader, terminal bool) int {
	if len(args) == 0 {
		usage(stdout)
		return 2
	}
	switch args[0] {
	case "verify":
		return verify.Run(args[1:], stdout, terminal)
	case "probe":
		return probe.Run(args[1:], stdout)
	case "seal":
		return seal.Run(args[1:], stdin, stdout)
	case "version", "--version":
		fmt.Fprintf(stdout, "ix %s\n", buildinfo.Version)
		return 0
	case "help", "--help", "-h":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stdout, "unknown command: %s\n", args[0])
		usage(stdout)
		return 2
	}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stdin, term.IsTerminal(os.Stdout)))
}
