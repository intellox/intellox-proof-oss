# Security Policy

## Report a vulnerability

Email **security@intellox.ai**. Do not open a public issue for an undisclosed
vulnerability.

Include the affected command and revision, reproduction steps, expected and
observed behavior, potential impact, and a minimal synthetic proof or diagnostic
input when possible. Remove credentials, customer data, and personal data from
all attachments. We will use the report only to investigate and remediate the
issue and will coordinate disclosure with the reporter.

## Supported versions

| Version | Security fixes |
| --- | --- |
| Current `main` | Supported |
| Latest tagged release, when releases are available | Supported |
| Older commits and releases | Not supported |

Until tagged releases begin, apply security fixes by updating to the current
`main` revision. After releases begin, use the latest tagged release.

## Scope

`intellox-probe` and `intellox-verify` are read-only diagnostics: verification
never mutates evidence bundles, and probe target access is limited to the
documented metadata and read-only operations. Probe writes only its selected
scorecard outputs. `intellox-seal` is a local ML-DSA-65 JSON stdin/stdout helper.

In-scope issues include bypasses of archive/schema validation, signature or
Merkle verification, target-network guards, read-only transaction guarantees,
PII non-persistence, output integrity, and unsafe release or dependency
behavior. Issues in third-party services or dependencies should also be
reported to their respective upstream projects.

The tools provide technical evidence, not legal advice or regulatory
certification. Security findings do not change that boundary.
