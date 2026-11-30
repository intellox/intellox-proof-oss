// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/intellox-ai/intellox-proof-oss/pkg/schema"
	"github.com/intellox-ai/intellox-proof-oss/pkg/verifier"
)

func usage(writer io.Writer) {
	fmt.Fprintln(writer, "usage: intellox-verify [--pubkey trusted-ed25519.pem] bundle.ixproof")
}

func run(args []string, stdout io.Writer) int {
	if len(args) > 0 && args[0] == "verify" {
		args = args[1:]
	}
	var publicKeyPath string
	var publicKeySet bool
	var bundlePath string
	for index := 0; index < len(args); index++ {
		argument := args[index]
		switch {
		case argument == "--help" || argument == "-h":
			usage(stdout)
			return verifier.ExitVerified
		case argument == "--pubkey":
			if index+1 >= len(args) || publicKeySet {
				return writeResult(stdout, verifier.ExitSchemaError, "--pubkey requires one path")
			}
			index++
			publicKeyPath = args[index]
			publicKeySet = true
			if publicKeyPath == "" {
				return writeResult(stdout, verifier.ExitSchemaError, "--pubkey requires a non-empty path")
			}
		case strings.HasPrefix(argument, "--pubkey="):
			if publicKeySet {
				return writeResult(stdout, verifier.ExitSchemaError, "--pubkey specified more than once")
			}
			publicKeyPath = strings.TrimPrefix(argument, "--pubkey=")
			publicKeySet = true
			if publicKeyPath == "" {
				return writeResult(stdout, verifier.ExitSchemaError, "--pubkey requires a non-empty path")
			}
		case strings.HasPrefix(argument, "-"):
			return writeResult(stdout, verifier.ExitSchemaError, "unknown flag: "+argument)
		case bundlePath == "":
			bundlePath = argument
		default:
			return writeResult(stdout, verifier.ExitSchemaError, "exactly one bundle path is required")
		}
	}
	if bundlePath == "" {
		return writeResult(stdout, verifier.ExitSchemaError, "exactly one bundle path is required")
	}
	verification := verifier.VerifyWithPublicKeyFile(bundlePath, publicKeyPath)
	encoded, err := schema.Marshal(verification)
	if err != nil {
		return writeResult(stdout, verifier.ExitSchemaError, err.Error())
	}
	fmt.Fprintln(stdout, string(encoded))
	return verifier.ExitCode(verification.Status)
}

func writeResult(writer io.Writer, exitCode int, message string) int {
	status := verifier.StatusSchemaError
	if exitCode == verifier.ExitTampered {
		status = verifier.StatusTampered
	}
	result := schema.VerificationResult{
		Status: status, Errors: []string{message}, Details: map[string]any{},
		Disclaimer: schema.UPLDisclaimer,
	}
	encoded, _ := schema.Marshal(result)
	fmt.Fprintln(writer, string(encoded))
	return exitCode
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}
