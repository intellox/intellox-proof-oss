# Intellox Proof OSS

Offline, deterministic verification and read-only staging diagnostics for
Intellox Proof evidence bundles. Install one command, **`ix`**, and run it
from any directory:

```sh
curl -fsSL https://raw.githubusercontent.com/intellox/intellox-proof-oss/main/scripts/install.sh | sh
ix verify ~/Downloads/receipt.ixproof
```

The same Go module provides three static command-line tools, all reachable
through `ix` (`ix verify`, `ix probe`, `ix seal`):

- **`intellox-verify`** validates strict receipt schemas, RFC 8785/JCS hashes,
  ledger continuity, Ed25519 signatures, checkpoint Merkle roots, and
  transparency-tile inclusion proofs. It also verifies the versioned hybrid
  ML-DSA-65 + Ed25519 seal extension without network access.
- **`intellox-probe`** performs guarded, read-only `rag` and `decision`
  diagnostics and renders deterministic, self-contained JSON/HTML scorecards
  with `report`. It has no telemetry, analytics, or update checks.
- **`intellox-seal`** is the local ML-DSA-65 signing/verification helper used by
  the private Python core through a narrow strict-JSON stdin/stdout interface.
  It is not invoked by offline verification.

The canonical receipt and bundle types live in `pkg/schema`; the commands and
`pkg/verifier` use those same types.

## Install

Prebuilt binaries for macOS and Linux (darwin-amd64, darwin-arm64, linux-amd64,
linux-arm64):

```sh
curl -fsSL https://raw.githubusercontent.com/intellox/intellox-proof-oss/main/scripts/install.sh | sh
```

The installer downloads the release archive matching your OS and architecture,
verifies it against the release `SHA256SUMS`, installs `ix`, `intellox-verify`
and `intellox-probe` into `/usr/local/bin` (or `~/.local/bin` when that is not
writable), and adds the directory to your shell `PATH` when needed. Override
with `IX_VERSION=v0.1.0`, `IX_PREFIX=/some/bin`, or `IX_BASE_URL=...`; see
`scripts/install.sh`.

## Quickstart

Go **1.27.4** is pinned by the `toolchain` directive and all Make targets.

```sh
make build       # bin/{ix,intellox-verify,intellox-probe,intellox-seal}
make check       # formatting, JSON import guard, vet, and unit tests
```

Verify a bundle from any directory, optionally pinning a trusted Ed25519
SubjectPublicKeyInfo PEM:

```sh
ix verify evidence.ixproof
ix verify --pubkey trusted-ed25519.pem evidence.ixproof
ix verify --json evidence.ixproof | jq .status
```

On an interactive terminal `ix verify` prints a short plain-language summary
(see **[docs/ix-cli.md](docs/ix-cli.md)**). Pipes, redirects and `--json` always
emit the full JSON document, so existing scripts are unaffected.

Run synthetic decision diagnostics, then render the scorecard offline:

```sh
ix probe decision --logs ./synthetic-decisions.jsonl --regime all
ix probe report --input ./probe-out/scorecard.json --out-dir ./rendered
```

For RAG staging diagnostics, provide target endpoints and credentials through
the named environment variables:

```sh
export PG_STAGING_DSN='postgres://USER:PASSWORD@127.0.0.1:5432/staging?sslmode=require'
export REDIS_STAGING_URL='redis://127.0.0.1:6379/0'
bin/intellox-probe rag \
  --qdrant-url http://127.0.0.1:6333 \
  --pg-dsn-env PG_STAGING_DSN --pg-schema public \
  --milvus-url http://127.0.0.1:19530 \
  --redis-url-env REDIS_STAGING_URL \
  --out-dir ./probe-out
```

See **[docs/intellox-probe.md](docs/intellox-probe.md)** for target guards,
threshold mappings, annex-bound citations, variance fixtures, ACL manifests,
output schemas, and Docker-backed integration tests. Run that suite explicitly
with `make test-probe-integration`.

Use the sealing helper with exactly one base64 strict-JSON request on stdin:

```sh
printf '%s' '{"message":"PGJhc2U2NCBtZXNzYWdlPg==","seed":"<32-byte seed as base64>"}' | bin/intellox-seal sign
printf '%s' '{"message":"PGJhc2U2NCBtZXNzYWdlPg==","public_key":"<raw key as base64>","signature":"<base64>"}' | bin/intellox-seal verify
```

`sign` deterministically derives the ML-DSA-65 key and FIPS 204 signature from
the supplied development seed. `verify` returns `{"valid":true}` or
`{"valid":false}`; a well-formed false result is still a successful invocation.
The helper performs no network or filesystem reads.

## Exit codes

`ix` returns the exit code of the subcommand it runs (`ix version` and `ix help` return 0; an unknown command returns 2).

| Code | `ix verify` / `intellox-verify` | `intellox-probe` | `intellox-seal` |
| --- | --- | --- | --- |
| **0** | `verified` | Completed with zero CRITICAL findings (other severities may remain) | Request completed, including a well-formed `valid:false` result |
| **1** | `tampered`: parseable evidence failed integrity or authenticity checks | Configuration, guard, input-schema, target, or runtime error | Not used |
| **2** | `schema_error`: unsafe archive, malformed/duplicate/unknown JSON, or invalid schema | Completed with at least one CRITICAL finding | Invalid usage, malformed request, or processing/output error |

`intellox-probe report` preserves the input scorecard's exit status.

## Reproducible release artifacts

```sh
make release     # bin/dist/<platform>/ binaries for verify, probe and ix
make checksums   # release binaries plus sorted, SHA-256 SHA256SUMS
make sbom        # deterministic CycloneDX 1.5 sbom.json
```

Platforms are `darwin-arm64`, `darwin-amd64`, `linux-amd64`, `linux-arm64`, and
`windows-amd64`; Windows executables use `.exe`. Release builds use the pinned
Go toolchain, `-trimpath`, `GOFLAGS=-buildvcs=false`, and no VCS metadata.
`SHA256SUMS` contains sorted `sha256sum` records for every file under
`bin/dist/`.

The SBOM generator is the maintained `cyclonedx-gomod` command around the
`cyclonedx-go` library (the library root is not itself executable). It is pinned
to **v1.12.0** with Go's native `tool` directive in `go.mod`; `go run` resolves
that version without a floating `@latest`. A native tool directive is used
instead of a `tools.go` import, and no shipped package imports the generator,
so it cannot be linked into release binaries. Generation uses a temporary
source copy of the module without `.git`, plus short PackageURLs and no
serial number or timestamp. This keeps `sbom.json` stable across commit hashes
and build-host GOOS/GOARCH values while preserving the complete module graph.

## Four hard guarantees

1. **Strict JSON v2:** `encoding/json` v1 is banned module-wide. Typed JSON uses
   `encoding/json/v2` with `json.RejectUnknownMembers(true)`; duplicate names,
   unknown members, invalid UTF-8, and trailing values fail closed.
2. **Static, CGO-free builds:** all build, test, release, and SBOM targets set
   `CGO_ENABLED=0`; release executables are static pure-Go binaries.
3. **No FIPS mode:** `GOFIPS140` is explicitly unset by Make targets. The FIPS
   module disables `crypto/mldsa`; hybrid verification always uses Go's default
   cryptographic module.
4. **Annex-bound citations:** probe findings emit only annex-v2-approved
   citations, with paragraph-level pins where required. Regimes without an
   annex citation return empty `statute_refs` rather than invented authority.

## Security invariants

- **Read-only probe:** probes use read-only transactions, metadata requests,
  and read-only RPCs; integration tests assert zero write-counter deltas.
- **Zero telemetry:** verification and report rendering are fully offline;
  probe networking is restricted to explicitly admitted staging targets, with
  no DNS, analytics, or update calls.
- **Zero PII persistence:** canonical evidence is checked for direct
  identifiers, and these tools do not persist raw decision records or target
  credentials.
- **Bounded archives:** only the seven signed, flat tar.zst members are
  accepted, with per-member size limits and no disk extraction.
- **Default Go cryptography:** hybrid ML-DSA-65 + Ed25519 verification uses Go's
  standard cryptographic implementation.

Report vulnerabilities through **[SECURITY.md](SECURITY.md)**.

## Legal disclaimer (UPL)

This scorecard reflects deterministic technical configuration checks and does
not constitute legal advice or regulatory certification. Intellox Proof
provides technical evidence, not legal advice, and does not create an
attorney-client relationship. Consult a qualified attorney licensed in your
jurisdiction. No probe result or verification status is a substitute for legal
review or a regulator's determination.

## License and notices

Apache License 2.0. Copyright 2026 Intellox Private Limited. See
[LICENSE](LICENSE) and [NOTICE](NOTICE).
