# Changelog

All notable changes to `envshield-audit` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-06

### Added
- **Multi-Engine Secret Scanner** (`scanner/SecretDetector`, `scanner/RepoScanner`):
  - 22 curated high-precision secret rules covering OpenAI, Anthropic, GitHub (Classic, Fine-Grained, OAuth, App), AWS (Access Key ID & Secret Access Key), Google Cloud API keys, Stripe (Live & Test), Slack (Tokens & Webhooks), Discord Bot, Telegram Bot, JWT, PEM Private Keys, Database/Broker connection URIs with passwords, SendGrid, npm, PyPI, and Hugging Face tokens.
  - Shannon entropy analyzer (`EntropyAnalyzer`) for generic high-entropy credential assignments (`SECRET`, `TOKEN`, `API_KEY`, `PASSWORD`, etc.) with smart placeholder allowlist suppression (`YOUR_API_KEY`, `example`, `changeme`, `xxxx`, `${VAR}`, `<PLACEHOLDER>`) and inline suppression comments (`envshield:ignore`, `pragma: allowlist secret`).
  - Recursive repository scanner automatically skipping `.git`, `node_modules`, `target`, `build`, binary files, and encrypted `.env.vault` envelopes, with full `.envshieldignore` support (globs, directories, negation).
- **`.env` Parser & Schema Validator** (`env/EnvParser`, `env/SchemaValidator`, `env/EnvDiff`):
  - Full `.env` parsing supporting comments, `export KEY=VAL`, single/double-quoted values, escape sequences, duplicate key detection, and inline `# @type:... @required @optional @secret` schema annotations.
  - Typed schema validation for `port`, `int`, `bool`, `url`, `email`, `uuid`, and `enum(a,b,c)`, plus `--strict` mode for CI gating.
  - Masked key/value comparison across two `.env` files via `diff`.
- **Authenticated `.env.vault` Cryptography** (`vault/EnvVault`):
  - AES-256-GCM (128-bit authentication tag) encryption with PBKDF2WithHmacSHA256 key derivation (200,000 iterations), 16-byte `SecureRandom` salt, 12-byte `SecureRandom` IV, and AAD-bound envelope metadata stored in clean `ENVSHIELD_VAULT_V1` Base64 format with full tamper detection.
- **Reporting & CI Integrations** (`report/ReportFormatter`):
  - ANSI-styled terminal tables (respecting `NO_COLOR` and `--no-color`), structured JSON output, and GitHub Code Scanning–ready SARIF 2.1.0 reports.
- **Zero-Dependency Build & Test Suite**:
  - Pure Java 21 LTS standard library implementation compiled with `--release 21 -Xlint:all -Werror`.
  - 28 automated unit and end-to-end CLI tests in `EnvShieldTestSuite`.
  - Offline-ready `build.ps1`, `Makefile`, and cross-platform GitHub Actions CI (`ubuntu-latest`, `windows-latest`).
