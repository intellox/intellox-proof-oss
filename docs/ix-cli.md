# ix — Intellox Proof command line

`ix` is the single entry point for the Intellox Proof OSS command line tools.
It works from any directory; evidence bundles are passed by relative or
absolute path and every check runs fully offline.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/intellox/intellox-proof-oss/main/scripts/install.sh | sh
```

The installer selects the release archive for your operating system and
architecture, verifies it against the release `SHA256SUMS`, installs `ix`,
`intellox-verify` and `intellox-probe`, and adds the install directory to your
shell `PATH` if needed. Options:

| Variable | Default | Meaning |
| --- | --- | --- |
| `IX_VERSION` | latest release | Release tag to install, for example `v0.1.0` |
| `IX_PREFIX` | `/usr/local/bin` when writable, else `~/.local/bin` | Install directory |
| `IX_BASE_URL` | GitHub release download URL | Alternative base with the archives and `SHA256SUMS` |
| `IX_NO_PATH` | unset | Set to `1` to skip editing shell profile files |

Supported releases: `darwin-amd64`, `darwin-arm64`, `linux-amd64`,
`linux-arm64`.

## Commands

```text
ix verify [--pubkey trusted-ed25519.pem] [--json] bundle.ixproof
ix probe <rag|decision|report> [flags]
ix version
ix help
```

`intellox-verify`, `intellox-probe` and `intellox-seal` remain available as
standalone binaries with unchanged behavior.

## Plain summary on a terminal

On an interactive terminal `ix verify` prints a plain-language summary:

```text
Evidence verified offline
- Events checked: 3
- Checkpoint: Verified (ID: 2d3db53e-7cdd-4d39-99ef-8aa31b47ce2e)
- Evidence integrity: Verified for the supplied bundle
- Deletion certificate: Not demonstrated
- Transparency records: Not demonstrated
- Hybrid signature (events and manifest): Verified
- Mode: Offline; no live anchor or freshness check
- Trusted key pin: No independent pin supplied
```

- `Verified` means the check ran and passed. `Not demonstrated` means the bundle
  did not include optional evidence for that row; it is not a failure.
- A failed or unreadable bundle prints a heading, a one-line `Reason`, and the
  checks that could not be confirmed.
- Dynamic text (paths, checkpoint IDs, reasons) is bounded to one line of
  printable ASCII (160 characters plus `...`), so terminal control sequences
  cannot reach the screen.
- The trust pin row reports whether a `--pubkey` pin was supplied and matched
  (`Matched the supplied pin`), was supplied but not confirmed, or was not
  supplied. `ix` never claims a pin match on its own.

## JSON output and exit codes

Pipes, redirected output and `--json` always print the full verification JSON
document with the disclaimer, error list and machine-readable details. The
`--json` flag prints JSON even when stdout is a terminal. Exit codes are
unchanged: `0` verified, `1` tampered, `2` schema or input error.

```sh
ix verify evidence.ixproof                       # plain summary on a terminal
ix verify evidence.ixproof | jq .status          # JSON through a pipe
ix verify --json evidence.ixproof > result.json  # JSON on a terminal too
```

## Scope

The OSS verifier checks the Ed25519 and hybrid ML-DSA-65 + Ed25519 forms of
`.ixproof` bundles it can read offline. It does not compute selected-event
coverage and has no `--require-selected-event` flag; the plain summary leaves
decision and review inclusion rows out rather than guessing. Verification
logic, schema, disclaimer, exit codes and supported inputs are otherwise
identical to the JSON-only tool.
