package probe

import (
	"flag"
	"fmt"
	"io"

	"github.com/intellox-ai/intellox-proof-oss/pkg/schema"
	"github.com/intellox-ai/intellox-proof-oss/pkg/verifier"
)

const (
	ExitOK             = 0
	ExitUsage          = 2
	ExitNotImplemented = 3
)

// Diagnostic is the structured skeleton response shared by all subcommands.
type Diagnostic struct {
	Status        string         `json:"status"`
	Code          string         `json:"code"`
	Command       string         `json:"command"`
	Message       string         `json:"message"`
	Target        string         `json:"target,omitempty"`
	OutDir        string         `json:"out_dir"`
	Format        string         `json:"format"`
	TimeoutMS     int            `json:"timeout_ms"`
	ReadOnly      bool           `json:"read_only"`
	Outbound      bool           `json:"outbound"`
	BundleFormat  string         `json:"bundle_format"`
	VerifierExits map[string]int `json:"verifier_exit_codes"`
	Disclaimer    string         `json:"disclaimer"`
}

func diagnostic(command string) Diagnostic {
	return Diagnostic{
		Status: "not_implemented", Code: "NOT_IMPLEMENTED", Command: command,
		Message:  "this read-only probe body is not implemented; no DNS, socket, mutation, or output-file operation was performed",
		ReadOnly: true, Outbound: false, BundleFormat: schema.FormatV1,
		VerifierExits: map[string]int{
			verifier.StatusVerified: verifier.ExitVerified, verifier.StatusTampered: verifier.ExitTampered,
			verifier.StatusSchemaError: verifier.ExitSchemaError,
		},
		Disclaimer: schema.UPLDisclaimer,
	}
}

// Run executes only parsing, destination admission, and structured diagnostics.
func Run(args []string, stdout io.Writer) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(stdout, "usage: intellox-probe <rag|decision|report> [--out-dir DIR] [--format json|html] [--allow-non-rfc1918] [--timeout-ms N] TARGET")
		if len(args) == 0 {
			return ExitUsage
		}
		return ExitOK
	}
	command := args[0]
	if command != "rag" && command != "decision" && command != "report" {
		return writeDiagnostic(stdout, diagnostic(command), ExitUsage, "unknown subcommand")
	}
	flags := flag.NewFlagSet("intellox-probe "+command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	result := diagnostic(command)
	flags.StringVar(&result.OutDir, "out-dir", "./intellox-probe-out", "reserved output directory")
	flags.StringVar(&result.Format, "format", "json", "reserved output format")
	var allowNonRFC1918 bool
	flags.BoolVar(&allowNonRFC1918, "allow-non-rfc1918", false, "allow public target IP literals")
	flags.IntVar(&result.TimeoutMS, "timeout-ms", 30000, "reserved operation timeout")
	if err := flags.Parse(args[1:]); err != nil {
		return writeDiagnostic(stdout, result, ExitUsage, err.Error())
	}
	if result.Format != "json" && result.Format != "html" {
		return writeDiagnostic(stdout, result, ExitUsage, "--format must be json or html")
	}
	if result.TimeoutMS < 1 {
		return writeDiagnostic(stdout, result, ExitUsage, "--timeout-ms must be positive")
	}
	if flags.NArg() != 1 {
		return writeDiagnostic(stdout, result, ExitUsage, "exactly one target IP literal is required")
	}
	result.Target = flags.Arg(0)
	if _, err := ValidateTarget(result.Target, allowNonRFC1918); err != nil {
		result.Code = "TARGET_REJECTED"
		result.Status = "rejected"
		return writeDiagnostic(stdout, result, ExitUsage, err.Error())
	}
	return writeDiagnostic(stdout, result, ExitNotImplemented, result.Message)
}

func writeDiagnostic(writer io.Writer, result Diagnostic, exitCode int, message string) int {
	result.Message = message
	encoded, err := schema.Marshal(result)
	if err != nil {
		fmt.Fprintf(writer, "{\"status\":\"schema_error\",\"code\":\"ENCODING_ERROR\"}\n")
		return ExitUsage
	}
	fmt.Fprintln(writer, string(encoded))
	return exitCode
}
