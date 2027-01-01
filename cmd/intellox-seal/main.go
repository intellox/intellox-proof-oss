// SPDX-License-Identifier: Apache-2.0

// Command intellox-seal provides bounded ML-DSA-65 signing and verification
// over JSON stdin/stdout for the private Python proof core.
package main

import (
	"os"

	"github.com/intellox-ai/intellox-proof-oss/pkg/seal"
)

func main() {
	os.Exit(seal.Run(os.Args[1:], os.Stdin, os.Stdout))
}
