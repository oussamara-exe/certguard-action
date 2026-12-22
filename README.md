# CertGuard Action

Automated TLS certificate and local certificate inventory checks for GitHub Actions. Catch expiring certificates during CI or on a schedule using [CertGuard](https://github.com/oussamara-exe/certguard).

[![CI](https://github.com/oussamara-exe/certguard-action/actions/workflows/ci.yml/badge.svg)](https://github.com/oussamara-exe/certguard-action/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/oussamara-exe/certguard-action)](https://github.com/oussamara-exe/certguard-action/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

## Quick start

Add a scheduled workflow to a repository for a TLS endpoint you own or are authorized to monitor. Replace the example hostname with your actual hostname.

```yaml
name: Certificate expiry
on:
  workflow_dispatch:
  schedule:
    - cron: '17 6 * * *'
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: oussamara-exe/certguard-action@v0.1.0
        with:
          host: your-service.example
          warning-days: '30'
          critical-days: '7'
          fail-on: critical
```

For certificates or a TOML configuration in your repository, check out the caller repository first. Then replace the host input with `certificate-file: ./certs/public.pem` or `config-path: ./monitor.toml`. Choose exactly one target input. See [CertGuard configuration documentation](https://github.com/oussamara-exe/certguard) for TOML examples.

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| host | — | Authorized TLS hostname or IP |
| certificate-file | — | Local certificate inventory |
| config-path | — | CertGuard TOML file for batch checks |
| port | 443 | TLS endpoint port |
| ca-file | — | Trusted custom CA for host checks |
| inventory-format | auto | auto, pem, der, pkcs12, jks |
| warning-days | 30 | Expiry warning threshold |
| critical-days | 7 | Expiry critical threshold |
| timeout | 5 | Single-check timeout in seconds (max 30) |
| fail-on | critical | critical or warning; errors always fail |

TOML files define their own thresholds, timeout and target options. Use trusted configurations only. For encrypted inventories and mTLS client credentials, use the TOML options described by CertGuard. Never store passwords, tokens or private keys in source control.

## Policy and outputs

| CertGuard status | Code | Default policy | `fail-on: warning` |
| --- | --- | --- | --- |
| ok | 0 | Pass | Pass |
| warning | 1 | Pass with annotation | Fail |
| critical | 2 | Fail | Fail |
| error | 3 | Fail | Fail |

When a check completes, the action reports its status, exit-code, target-count and minimum-days (blank when expiry metadata is unavailable). The GitHub job summary contains aggregate information only, not certificate names, paths or raw diagnostic messages. Installation errors may fail before outputs are available. No issue or notification is automatically created; use GitHub's workflow notification settings as appropriate.

## Requirements and security

- Tested target: Ubuntu GitHub-hosted runners. A self-hosted Linux runner must provide outbound package access and reachability to authorized targets. JKS files require Java keytool.
- The composite action installs CertGuard v0.3.0 in an isolated temporary environment, checks its published wheel SHA-256, and does not change certificate trust settings. Package dependencies are resolved from PyPI.
- TLS verification remains enabled; an invalid certificate chain or unreachable host fails closed.
- The complete check has a 180-second deadline.
- Do not pass untrusted pull-request data as targets or configurations, especially in privileged workflows or on self-hosted runners. Avoid using this action on untrusted forks with secrets or internal network access.
- For stricter supply-chain controls, pin this action to the full commit SHA of a reviewed release. See [GitHub secure use guidelines](https://docs.github.com/en/actions/reference/security/secure-use).
- This is an early-stage integration, not a substitute for continuous production monitoring.

## Development

Run `python -m pip install certguard-watch==0.3.0` and `python -m unittest discover -s tests -v`. The CI workflow exercises the actual composite action with synthetic certificates. Contributions and feedback are welcome.

MIT · Part of the independent CertGuard ecosystem.
