// SPDX-License-Identifier: Apache-2.0

// Command intellox-verify validates .ixproof evidence bundles offline.
package main

import (
	"os"

	"github.com/intellox-ai/intellox-proof-oss/internal/term"
	"github.com/intellox-ai/intellox-proof-oss/pkg/verify"
)

func main() {
	os.Exit(verify.Run(os.Args[1:], os.Stdout, term.IsTerminal(os.Stdout)))
}
