// SPDX-License-Identifier: Apache-2.0

// Package verify implements the intellox-verify command line and the plain
// terminal summary. Verification logic stays in pkg/verifier.
package verify

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/intellox-ai/intellox-proof-oss/pkg/schema"
	"github.com/intellox-ai/intellox-proof-oss/pkg/verifier"
)

const (
	notDemonstrated = "Not demonstrated"
	noPin           = "No independent pin supplied"
	offlineMode     = "Offline; no live anchor or freshness check"
)

func usage(writer io.Writer) {
	fmt.Fprintln(writer, "usage: intellox-verify [--pubkey trusted-ed25519.pem] [--json] bundle.ixproof")
}

// Run executes the verifier CLI. terminal selects the plain summary default;
// pipes, redirects and --json always emit the existing JSON document.
func Run(args []string, stdout io.Writer, terminal bool) int {
	if len(args) > 0 && args[0] == "verify" {
		args = args[1:]
	}
	var publicKeyPath string
	var publicKeySet bool
	var jsonOutput bool
	var bundlePath string
	for index := 0; index < len(args); index++ {
		argument := args[index]
		switch {
		case argument == "--help" || argument == "-h":
			usage(stdout)
			return verifier.ExitVerified
		case argument == "--json":
			jsonOutput = true
		case strings.HasPrefix(argument, "--json="):
			return writeResult(stdout, terminal, jsonOutput, publicKeySet, verifier.ExitSchemaError, "unknown flag: "+argument)
		case argument == "--pubkey":
			if index+1 >= len(args) || publicKeySet {
				return writeResult(stdout, terminal, jsonOutput, publicKeySet, verifier.ExitSchemaError, "--pubkey requires one path")
			}
			index++
			publicKeyPath = args[index]
			publicKeySet = true
			if publicKeyPath == "" {
				return writeResult(stdout, terminal, jsonOutput, publicKeySet, verifier.ExitSchemaError, "--pubkey requires a non-empty path")
			}
		case strings.HasPrefix(argument, "--pubkey="):
			if publicKeySet {
				return writeResult(stdout, terminal, jsonOutput, publicKeySet, verifier.ExitSchemaError, "--pubkey specified more than once")
			}
			publicKeyPath = strings.TrimPrefix(argument, "--pubkey=")
			publicKeySet = true
			if publicKeyPath == "" {
				return writeResult(stdout, terminal, jsonOutput, publicKeySet, verifier.ExitSchemaError, "--pubkey requires a non-empty path")
			}
		case strings.HasPrefix(argument, "-"):
			return writeResult(stdout, terminal, jsonOutput, publicKeySet, verifier.ExitSchemaError, "unknown flag: "+argument)
		case bundlePath == "":
			bundlePath = argument
		default:
			return writeResult(stdout, terminal, jsonOutput, publicKeySet, verifier.ExitSchemaError, "exactly one bundle path is required")
		}
	}
	if bundlePath == "" {
		return writeResult(stdout, terminal, jsonOutput, publicKeySet, verifier.ExitSchemaError, "exactly one bundle path is required")
	}
	verification := verifier.VerifyWithPublicKeyFile(bundlePath, publicKeyPath)
	if !jsonOutput && terminal {
		fmt.Fprintln(stdout, FormatResult(verification, publicKeySet))
		return verifier.ExitCode(verification.Status)
	}
	encoded, err := schema.Marshal(verification)
	if err != nil {
		return writeResult(stdout, terminal, jsonOutput, publicKeySet, verifier.ExitSchemaError, err.Error())
	}
	fmt.Fprintln(stdout, string(encoded))
	return verifier.ExitCode(verification.Status)
}

func writeResult(writer io.Writer, terminal, jsonOutput, pinSupplied bool, exitCode int, message string) int {
	if terminal && !jsonOutput {
		fmt.Fprintln(writer, FormatSchemaError(message, pinSupplied))
		return exitCode
	}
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

// TerminalText bounds dynamic text to one line of printable ASCII without
// terminal controls.
func TerminalText(value string, limit int) string {
	firstLine := value
	if cut := strings.IndexByte(value, '\n'); cut >= 0 {
		firstLine = value[:cut]
	}
	if len(firstLine) > limit+1 {
		firstLine = firstLine[:limit+1]
	}
	var builder strings.Builder
	for index := 0; index < len(firstLine) && index < limit; index++ {
		character := firstLine[index]
		if character < ' ' || character > '~' {
			character = ' '
		}
		builder.WriteByte(character)
	}
	safe := strings.Join(strings.Fields(builder.String()), " ")
	if safe == "" {
		return "No additional detail"
	}
	if len(firstLine) > limit {
		safe += "..."
	}
	return safe
}

func summary(heading string, rows [][2]string) string {
	lines := make([]string, 0, len(rows)+1)
	lines = append(lines, heading)
	for _, row := range rows {
		lines = append(lines, "- "+row[0]+": "+row[1])
	}
	return strings.Join(lines, "\n")
}

func failure(heading, reason string, pinSupplied bool) string {
	pin := noPin
	if pinSupplied {
		pin = "Supplied; match not confirmed"
	}
	return summary(heading, [][2]string{
		{"Reason", TerminalText(reason, 160)},
		{"Events checked", "Not confirmed"},
		{"Checkpoint", "Not confirmed"},
		{"Evidence integrity", "Not verified"},
		{"Deletion certificate", notDemonstrated},
		{"Transparency records", notDemonstrated},
		{"Hybrid signature (events and manifest)", notDemonstrated},
		{"Mode", offlineMode},
		{"Trusted key pin", pin},
	})
}

// FormatSchemaError renders the plain summary for an unreadable input.
func FormatSchemaError(reason string, pinSupplied bool) string {
	return failure("Could not read verification input", reason, pinSupplied)
}

// FormatResult renders the plain-language summary for a verification result.
func FormatResult(result schema.VerificationResult, pinSupplied bool) string {
	if result.Status != verifier.StatusVerified {
		heading := "Evidence verification failed"
		if result.Status == verifier.StatusSchemaError {
			heading = "Could not read verification input"
		}
		reason := "Verification did not complete"
		if len(result.Errors) > 0 {
			reason = result.Errors[0]
		}
		return failure(heading, reason, pinSupplied)
	}
	verdict := func(field string) string {
		if value, ok := result.Details[field].(bool); ok && value {
			return "Verified"
		}
		return notDemonstrated
	}
	checkpointID := ""
	if result.CheckpointID != nil {
		checkpointID = *result.CheckpointID
	}
	pin := noPin
	if pinSupplied {
		pin = "Matched the supplied pin"
	}
	return summary("Evidence verified offline", [][2]string{
		{"Events checked", strconv.Itoa(result.EventCount)},
		{"Checkpoint", "Verified (ID: " + TerminalText(checkpointID, 160) + ")"},
		{"Evidence integrity", "Verified for the supplied bundle"},
		{"Deletion certificate", verdict("deletion_certificate_verified")},
		{"Transparency records", verdict("transparency_tiles_verified")},
		{"Hybrid signature (events and manifest)", verdict("hybrid_seal_verified")},
		{"Mode", offlineMode},
		{"Trusted key pin", pin},
	})
}
