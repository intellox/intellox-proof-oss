// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"

	"github.com/intellox-ai/intellox-proof-oss/pkg/probe"
)

func main() {
	os.Exit(probe.Run(os.Args[1:], os.Stdout))
}
