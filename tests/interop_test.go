package interop_test

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/intellox-ai/intellox-proof-oss/pkg/schema"
	"github.com/intellox-ai/intellox-proof-oss/pkg/verifier"
)

const pythonFixtureGenerator = `
import hashlib
import io
import json
import sys
import tarfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

from zstandard import ZstdCompressor

source = Path(sys.argv[1])
output = Path(sys.argv[2])
sys.path.insert(0, str(source))

from cli.intellox_verify.bundle import EVIDENCE_FILES, read_bundle, export_evidence_bundle
from cli.intellox_verify.verify import verify_bundle
from core.crypto import canonicalize_text
from core.crypto.signing import LocalPemSigner
from core.ledger import GENESIS_HASH, LocalAnchor
from core.ledger.checkpoint import make_checkpoint
from core.ledger.models import build_entry

output.mkdir(parents=True, exist_ok=True)
signer = LocalPemSigner.generate("go-python-interop")
anchor = LocalAnchor(output / "anchors")
started = datetime(2026, 1, 2, 3, 4, 5, 123456, tzinfo=UTC)
events = []
previous = GENESIS_HASH
for index in range(3):
    event = build_entry(
        signer,
        {
            "kind": "GO_PYTHON_INTEROP",
            "sequence": index + 1,
            "nested": {"z": [None, True, False], "a": "€ 😀"},
            "amount": 4.50,
        },
        "tenant-interop",
        index + 1,
        previous,
        event_id="event-" + str(index + 1),
        created_at=started + timedelta(seconds=index),
    )
    events.append(event)
    previous = event.entry_hash
checkpoint = make_checkpoint(events, signer, anchor, created_at=started + timedelta(seconds=3))
clean = output / "clean.ixproof"
export_evidence_bundle(
    clean,
    events,
    checkpoint,
    signer,
    "DENY > ESCALATE > ALLOW\n",
    {"kind": "GO_PYTHON_INTEROP", "event_count": len(events), "approved": True},
)
assert verify_bundle(clean).status == "verified"
(output / "trusted.pem").write_bytes(signer.public_key_pem())

def write_bundle(path, members):
    with path.open("wb") as stream:
        with ZstdCompressor(level=3).stream_writer(stream) as compressed:
            with tarfile.open(fileobj=compressed, mode="w|") as archive:
                for name in EVIDENCE_FILES:
                    data = members[name]
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    info.mtime = 0
                    info.mode = 0o644
                    archive.addfile(info, io.BytesIO(data))

# Change exactly one policy byte while preserving the archive and JSON schemas.
tampered_members = read_bundle(clean)
policy = bytearray(tampered_members["policy.txt"])
policy[0] ^= 1
tampered_members["policy.txt"] = bytes(policy)
write_bundle(output / "tampered.ixproof", tampered_members)

# Add an unknown member; strict schema processing must fail before signature work.
schema_members = read_bundle(clean)
manifest = json.loads(schema_members["manifest.json"])
manifest["unknown_field"] = "fail-closed"
schema_members["manifest.json"] = json.dumps(manifest, separators=(",", ":")).encode()
write_bundle(output / "bad-schema.ixproof", schema_members)

rfc_sample = r'''
{
  "numbers": [333333333.33333329, 1E30, 4.50,
              2e-3, 0.000000000000000000000000001],
  "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
  "literals": [null, true, false]
}
'''
vector_values = [
    ("rfc8785-section-3", rfc_sample),
    ("utf16-key-order", '{"€":"Euro Sign","\\r":"Carriage Return","דּ":"Dalet","1":"One","😀":"Emoji","ö":"Latin"}'),
    ("nested-and-thresholds", '{"z":[{"b":1,"a":2},3,2],"a":[],"n":[1e-7,1e-6,1e20,1e21,-0.0]}'),
    ("unicode-not-normalized", json.dumps({"text": "ée\u0301 € 😀 / \u2028"}, ensure_ascii=False)),
]
vectors = []
for name, raw in vector_values:
    vectors.append({"name": name, "input": raw, "expected": canonicalize_text(json.loads(raw))})
(output / "jcs-vectors.json").write_text(json.dumps(vectors, ensure_ascii=False), encoding="utf-8")
print(json.dumps({"clean": str(clean), "event_count": len(events), "jcs_vectors": len(vectors)}))
`

type jcsVector struct {
	Name     string `json:"name"`
	Input    string `json:"input"`
	Expected string `json:"expected"`
}

func TestPythonCoreInterop(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	source := os.Getenv("INTELLOX_PROOF_SOURCE")
	if source == "" {
		source = filepath.Join(root, "..", "intellox-proof")
	}
	if _, err := os.Stat(filepath.Join(source, "core", "ledger", "models.py")); err != nil {
		t.Skipf("Python proof core unavailable at %s: %v", source, err)
	}
	python := os.Getenv("INTELLOX_PROOF_PYTHON")
	if python == "" {
		python = filepath.Join(source, ".venv", "bin", "python")
	}
	if _, err := os.Stat(python); err != nil {
		t.Skipf("Python proof environment unavailable at %s: %v", python, err)
	}

	temporary := t.TempDir()
	binary := filepath.Join(temporary, "intellox-verify")
	build := exec.Command("go", "build", "-o", binary, "./cmd/intellox-verify")
	build.Dir = root
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build verifier: %v\n%s", err, output)
	}

	generate := exec.Command(python, "-c", pythonFixtureGenerator, source, temporary)
	generate.Dir = temporary
	generate.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	if output, err := generate.CombinedOutput(); err != nil {
		t.Fatalf("generate Python fixtures: %v\n%s", err, output)
	}

	assertExit := func(name, bundle string, extra ...string) string {
		t.Helper()
		arguments := []string{bundle}
		arguments = append(arguments, extra...)
		command := exec.Command(binary, arguments...)
		var stdout bytes.Buffer
		command.Stdout = &stdout
		command.Stderr = &stdout
		runErr := command.Run()
		actual := 0
		if runErr != nil {
			var exitError *exec.ExitError
			if !errors.As(runErr, &exitError) {
				t.Fatalf("%s: %v\n%s", name, runErr, stdout.String())
			}
			actual = exitError.ExitCode()
		}
		expected := map[string]int{"clean": 0, "pinned": 0, "tampered": 1, "bad-schema": 2}[name]
		if actual != expected {
			t.Fatalf("%s exit=%d want=%d output=%s", name, actual, expected, stdout.String())
		}
		var decoded schema.VerificationResult
		decoded, err := schema.Decode[schema.VerificationResult](bytes.TrimSpace(stdout.Bytes()))
		if err != nil {
			t.Fatalf("%s emitted invalid result JSON: %v\n%s", name, err, stdout.String())
		}
		if verifier.ExitCode(decoded.Status) != expected || decoded.Disclaimer != schema.UPLDisclaimer {
			t.Fatalf("%s result has wrong status/disclaimer: %#v", name, decoded)
		}
		return stdout.String()
	}
	cleanOutput := assertExit("clean", filepath.Join(temporary, "clean.ixproof"))
	assertExit("pinned", filepath.Join(temporary, "clean.ixproof"), "--pubkey", filepath.Join(temporary, "trusted.pem"))
	tamperedOutput := assertExit("tampered", filepath.Join(temporary, "tampered.ixproof"))
	schemaOutput := assertExit("bad-schema", filepath.Join(temporary, "bad-schema.ixproof"))

	vectorData, err := os.ReadFile(filepath.Join(temporary, "jcs-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	vectors, err := schema.Decode[[]jcsVector](vectorData)
	if err != nil {
		t.Fatal(err)
	}
	if len(vectors) < 4 {
		t.Fatalf("only %d shared JCS vectors", len(vectors))
	}
	for _, vector := range vectors {
		t.Run("JCS/"+vector.Name, func(t *testing.T) {
			actual, err := schema.Canonicalize([]byte(vector.Input))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(actual, []byte(vector.Expected)) {
				t.Fatalf("Go/Python JCS differ\n Go: %s\n Py: %s", actual, vector.Expected)
			}
		})
	}
	t.Logf("Python interop clean=0 pinned=0 mutated-byte=1 bad-schema=2; %d JCS vectors byte-exact", len(vectors))
	t.Logf("clean: %s", cleanOutput)
	t.Logf("tampered: %s", tamperedOutput)
	t.Logf("schema: %s", schemaOutput)
}
