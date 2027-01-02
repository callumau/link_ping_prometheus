# Security Policy

## Supported Versions

Only the latest minor release on the `main` branch receives security fixes.

| Version | Supported |
| --- | --- |
| Latest `0.x` release | Yes |
| Older `0.x` releases | No (upgrade to latest) |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through **GitHub Security Advisories**:

1. Navigate to the repository's **Security** tab on GitHub.
2. Click **Report a vulnerability** to open a private advisory draft.
3. Include:
   - Affected version, OS, and deployment mode (`server`, `client`, `both`, or `probe`).
   - Clear reproduction steps or proof-of-concept input.
   - Impact assessment (which trust boundary or asset in [THREAT-MODEL.md](THREAT-MODEL.md) is affected).
   - Any suggested minimal remediation.

We aim to acknowledge reports within 72 hours and publish coordinated fixes with regression tests once verified.

## Security Architecture & Verification

- **Threat model:** [THREAT-MODEL.md](THREAT-MODEL.md) defines principals, assets, trust boundaries, and enforced invariants.
- **Security guide:** [docs/security.md](docs/security.md) documents operational controls (fail-closed allowlists, HMAC-SHA256 full-frame authentication, ±30 s replay window, `/probe` guardrails, file provenance checks, and secret rotation).
- **Release verification:** Every release publishes Cosign Sigstore bundles (`checksums.txt.sigstore.json`) and GitHub SLSA build-provenance attestations (`gh attestation verify`). See [docs/release-signing.md](docs/release-signing.md) and [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md).
- **Automated scanning:** CI runs `govulncheck ./...`, race-detector unit/integration tests across Linux, Windows, and macOS, deployment hardening invariant tests, and static checks on every pull request.
