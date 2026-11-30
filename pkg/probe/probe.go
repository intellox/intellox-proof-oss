// SPDX-License-Identifier: Apache-2.0

// Package probe implements read-only staging diagnostics and deterministic
// scorecard rendering. Network destinations are admitted before any socket is
// opened, and raw decision-log values are never persisted.
package probe

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/intellox-ai/intellox-proof-oss/pkg/schema"
)

const (
	ExitOK       = 0
	ExitError    = 1
	ExitCritical = 2
)

type configError struct{ message string }

func (e configError) Error() string  { return e.message }
func errConfig(message string) error { return configError{message: message} }

type commonOptions struct {
	outDir      string
	format      string
	allowPublic bool
	redactHosts bool
	timeoutMS   int
}

func (o commonOptions) timeout() time.Duration { return time.Duration(o.timeoutMS) * time.Millisecond }

type ragOptions struct {
	common         commonOptions
	qdrantURL      string
	qdrantKeyEnv   string
	pgDSNEnv       string
	pgSchema       string
	milvusURL      string
	milvusTokenEnv string
	redisURLEnv    string
	aclManifest    string
}

type decisionOptions struct {
	common           commonOptions
	logs             string
	regime           string
	varianceEndpoint string
	varianceFixtures string
}

func addCommonFlags(flags *flag.FlagSet, options *commonOptions) {
	flags.StringVar(&options.outDir, "out-dir", "./probe-out", "output directory")
	flags.StringVar(&options.format, "format", "both", "output format: both, json, or html")
	flags.BoolVar(&options.allowPublic, "allow-non-rfc1918", false, "permit non-private target IP literals")
	flags.BoolVar(&options.redactHosts, "redact-hosts", false, "hash target labels in the scorecard")
	flags.IntVar(&options.timeoutMS, "timeout-ms", 5000, "per-probe timeout in milliseconds")
}

func validateCommon(options commonOptions) error {
	if options.outDir == "" {
		return errConfig("--out-dir is required")
	}
	if options.format != "both" && options.format != "json" && options.format != "html" {
		return errConfig("--format must be both, json, or html")
	}
	if options.timeoutMS <= 0 {
		return errConfig("--timeout-ms must be positive")
	}
	return nil
}

// Run executes a probe and returns 0 for no critical findings, 2 for one or
// more critical findings, and 1 for configuration, guard, or runtime errors.
func Run(args []string, stdout io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stdout, "usage: intellox-probe <rag|decision|report> [flags]")
		return ExitError
	}
	if args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(stdout, "usage: intellox-probe <rag|decision|report> [flags]")
		return ExitOK
	}
	var err error
	var exit int
	switch args[0] {
	case "rag":
		exit, err = runRAGCommand(args[1:])
	case "decision":
		exit, err = runDecisionCommand(args[1:])
	case "report":
		exit, err = runReportCommand(args[1:])
	default:
		err = errConfig("unknown subcommand; use rag, decision, or report")
	}
	if err != nil {
		var configuration configError
		if errors.As(err, &configuration) {
			return writeRunResult(stdout, "error", ExitError, configuration.Error())
		}
		return writeRunResult(stdout, "error", ExitError, err.Error())
	}
	return writeRunResult(stdout, "completed", exit, "")
}

func writeRunResult(writer io.Writer, status string, exit int, message string) int {
	result := struct {
		Status   string `json:"status"`
		ExitCode int    `json:"exit_code"`
		Message  string `json:"message,omitempty"`
	}{Status: status, ExitCode: exit, Message: message}
	encoded, marshalErr := schema.Marshal(result)
	if marshalErr != nil {
		fmt.Fprintln(writer, `{"status":"error","exit_code":1}`)
		return ExitError
	}
	fmt.Fprintln(writer, string(encoded))
	return exit
}

func newFlagSet(command string) *flag.FlagSet {
	flags := flag.NewFlagSet("intellox-probe "+command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	return flags
}

func rejectPositional(flags *flag.FlagSet) error {
	if flags.NArg() != 0 {
		return errConfig("unexpected positional arguments; targets must be supplied with subcommand flags")
	}
	return nil
}

func runRAGCommand(args []string) (int, error) {
	var options ragOptions
	flags := newFlagSet("rag")
	addCommonFlags(flags, &options.common)
	flags.StringVar(&options.qdrantURL, "qdrant-url", "", "Qdrant base URL")
	flags.StringVar(&options.qdrantKeyEnv, "qdrant-api-key-env", "", "environment variable containing the Qdrant API key")
	flags.StringVar(&options.pgDSNEnv, "pg-dsn-env", "", "environment variable containing the Postgres DSN")
	flags.StringVar(&options.pgSchema, "pg-schema", "public", "Postgres schema to inspect")
	flags.StringVar(&options.milvusURL, "milvus-url", "", "Milvus gRPC URL")
	flags.StringVar(&options.milvusTokenEnv, "milvus-token-env", "", "environment variable containing the Milvus token")
	flags.StringVar(&options.redisURLEnv, "redis-url-env", "", "environment variable containing the Redis URL")
	flags.StringVar(&options.aclManifest, "acl-manifest", "", "strict entitlement manifest JSON")
	if err := flags.Parse(args); err != nil {
		return ExitError, errConfig(err.Error())
	}
	if err := rejectPositional(flags); err != nil {
		return ExitError, err
	}
	if err := validateCommon(options.common); err != nil {
		return ExitError, err
	}
	if options.qdrantURL == "" && options.pgDSNEnv == "" && options.milvusURL == "" && options.redisURLEnv == "" {
		return ExitError, errConfig("rag requires at least one target flag")
	}
	if options.aclManifest != "" && options.redisURLEnv == "" {
		return ExitError, errConfig("--acl-manifest requires --redis-url-env")
	}
	if options.pgSchema == "" {
		return ExitError, errConfig("--pg-schema must not be empty")
	}
	return executeRAG(options)
}

func runDecisionCommand(args []string) (int, error) {
	var options decisionOptions
	flags := newFlagSet("decision")
	addCommonFlags(flags, &options.common)
	flags.StringVar(&options.logs, "logs", "", "synthetic/redacted decision log JSONL")
	flags.StringVar(&options.regime, "regime", "all", "regime id or compatibility alias")
	flags.StringVar(&options.varianceEndpoint, "variance-endpoint", "", "staging chat-completions endpoint")
	flags.StringVar(&options.varianceFixtures, "variance-fixtures", "", "strict synthetic fixture JSON")
	if err := flags.Parse(args); err != nil {
		return ExitError, errConfig(err.Error())
	}
	if err := rejectPositional(flags); err != nil {
		return ExitError, err
	}
	if err := validateCommon(options.common); err != nil {
		return ExitError, err
	}
	if options.logs == "" {
		return ExitError, errConfig("decision requires --logs")
	}
	if filepath.Ext(options.logs) != ".jsonl" {
		return ExitError, errConfig("--logs must be a .jsonl file; Parquet input is not supported")
	}
	if (options.varianceEndpoint == "") != (options.varianceFixtures == "") {
		return ExitError, errConfig("--variance-endpoint and --variance-fixtures must be supplied together")
	}
	return executeDecision(options)
}

func runReportCommand(args []string) (int, error) {
	var common commonOptions
	var input string
	flags := newFlagSet("report")
	addCommonFlags(flags, &common)
	flags.StringVar(&input, "input", "", "scorecard.json to render")
	if err := flags.Parse(args); err != nil {
		return ExitError, errConfig(err.Error())
	}
	if err := rejectPositional(flags); err != nil {
		return ExitError, err
	}
	if err := validateCommon(common); err != nil {
		return ExitError, err
	}
	if input == "" {
		return ExitError, errConfig("report requires --input")
	}
	card, err := loadScorecard(input)
	if err != nil {
		return ExitError, err
	}
	rendered, err := renderScorecardHTML(card)
	if err != nil {
		return ExitError, err
	}
	if err := os.MkdirAll(common.outDir, 0o750); err != nil {
		return ExitError, fmt.Errorf("create output directory: %w", err)
	}
	if err := writePrivateFile(filepath.Join(common.outDir, "scorecard.html"), rendered); err != nil {
		return ExitError, err
	}
	return card.exitCode(), nil
}

func requiredSecret(environmentName string) (string, error) {
	if environmentName == "" {
		return "", nil
	}
	value, ok := os.LookupEnv(environmentName)
	if !ok || value == "" {
		return "", errConfig("required credential environment variable is unset or empty")
	}
	return value, nil
}
