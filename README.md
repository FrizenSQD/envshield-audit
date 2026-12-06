# envshield-audit

[![Java 21 LTS](https://img.shields.io/badge/Java-21%20LTS-007396?logo=openjdk&logoColor=white)](https://adoptium.net/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)](#architecture)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-blueviolet)](#github-code-scanning-sarif-210)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Zero-dependency secret leak scanner with Shannon entropy analysis, typed `.env` schema validator, and AES-256-GCM `.env.vault` encryptor/decryptor — built purely on the Java 21 LTS standard library.**

---

## Why `envshield-audit` Matters in 2026

Modern engineering repositories routinely juggle dozens of LLM API keys (OpenAI, Anthropic, Hugging Face), cloud tokens, database URIs, and microservice `.env` files across AI-assisted workflows and ephemeral CI runners. Three recurring failure modes dominate security incidents:

1. **Silent secret leaks** — API keys, JWTs, or database passwords slip into commits, agent scratchpads, or config templates before CI catches them.
2. **Configuration drift** — `.env` diverges silently from `.env.example` (missing required keys, wrong port ranges, invalid URLs, or undocumented variables breaking production deploys).
3. **Unsafe secret sharing** — plaintext `.env` files get pasted into chat channels instead of being stored in authenticated, version-controllable encrypted vaults.

`envshield-audit` solves all three in a **single, tiny, zero-dependency runnable JAR** (< 50 KB) that runs anywhere Java 21 is installed — completely offline, with zero transitive supply-chain dependencies.

---

## Features

- **22 Curated Secret Detectors + Shannon Entropy Engine**
  - Detects OpenAI, Anthropic, GitHub (Classic PAT, Fine-Grained PAT, OAuth, App), AWS (Access Key ID & Secret Access Key), Google Cloud API, Stripe (Live & Test), Slack (Tokens & Webhooks), Discord Bot, Telegram Bot, JWT, PEM Private Keys, Database/Broker URIs with embedded passwords, SendGrid, npm, PyPI, and Hugging Face tokens.
  - Generic high-entropy detector for sensitive assignments (`SECRET`, `TOKEN`, `API_KEY`, `PASSWORD`, etc.) with placeholder allowlist suppression (`YOUR_API_KEY`, `example`, `changeme`, `xxxx`, `${VAR}`, `<PLACEHOLDER>`) and inline ignores (`# envshield:ignore`, `# pragma: allowlist secret`).
  - Automatic secret masking in all terminal, JSON, and SARIF reports so raw credentials never leak into CI logs.
- **Smart Recursive Repository Scanner**
  - Automatically skips `.git`, `node_modules`, `target`, `build`, `out`, `dist`, binary files (extension + null-byte sniffing), oversized files, and encrypted `ENVSHIELD_VAULT_V1` files.
  - Supports gitignore-style `.envshieldignore` rules (globs, directories, and `!negation`).
- **Typed `.env` Schema Validator & Masked Diff**
  - Parses comments, `export KEY=VAL`, single/double-quoted values, escape sequences, duplicate keys, and inline schema annotations (`# @type:port @required`).
  - Validates `port`, `int`, `bool`, `url`, `email`, `uuid`, and `enum(a,b,c)` types against `.env.example`, with `--strict` mode for CI pipelines.
  - `diff` compares two `.env` files while masking all values by default.
- **Authenticated AES-256-GCM `.env.vault`**
  - Encrypts `.env` files using `PBKDF2WithHmacSHA256` (200,000 iterations), 16-byte `SecureRandom` salt, 12-byte `SecureRandom` IV, and `AES/GCM/NoPadding` (256-bit key, 128-bit auth tag).
  - Binds format version, iteration count, salt, and IV as GCM Additional Authenticated Data (AAD) inside a clean `ENVSHIELD_VAULT_V1` Base64 envelope for complete tamper detection.
- **Multiple Output Formats**
  - ANSI-colored terminal tables (honoring `NO_COLOR` and `--no-color`), structured JSON, and GitHub Code Scanning–ready **SARIF 2.1.0**.

---

## Installation & Build

Requires **JDK 21 LTS** (`javac`, `java`, `jar`). Zero external build tools or network downloads required.

### Linux / macOS

```bash
git clone https://github.com/FrizenSQD/envshield-audit.git
cd envshield-audit
make all
```

### Windows (PowerShell)

```powershell
git clone https://github.com/FrizenSQD/envshield-audit.git
cd envshield-audit
.\build.ps1 -Task all
```

The runnable JAR is created at `release-artifacts/envshield-audit-v1.0.0.jar`.

---

## Usage Examples

### 1. Scan a Repository for Leaked Secrets

```bash
# Colored terminal table audit
java -jar release-artifacts/envshield-audit-v1.0.0.jar scan .

# Fail CI build on HIGH or CRITICAL secrets
java -jar release-artifacts/envshield-audit-v1.0.0.jar scan . --min-severity high --fail-on-findings

# Export SARIF 2.1.0 for GitHub Code Scanning
java -jar release-artifacts/envshield-audit-v1.0.0.jar scan . --format sarif --output envshield.sarif

# Export JSON report
java -jar release-artifacts/envshield-audit-v1.0.0.jar scan . --format json
```

### 2. Validate `.env` Against a Typed `.env.example` Schema

Annotate `.env.example` with inline schema directives:

```dotenv
# Application settings
PORT=8080 # @type:port @required
WORKERS=4 # @type:int @required
DEBUG=false # @type:bool
DATABASE_URL= # @type:url @required
ADMIN_EMAIL=ops@example.com # @type:email @required
SERVICE_ID= # @type:uuid @optional
APP_ENV=production # @type:enum(development,staging,production) @required
```

Run validation:

```bash
# Standard validation (fails on errors, warns on undocumented keys)
java -jar release-artifacts/envshield-audit-v1.0.0.jar validate --env .env --schema .env.example

# Strict CI mode (warnings and extra undocumented keys also fail with exit code 1)
java -jar release-artifacts/envshield-audit-v1.0.0.jar validate --env .env --schema .env.example --strict
```

### 3. Compare Two `.env` Files Safely

```bash
# Values are masked by default
java -jar release-artifacts/envshield-audit-v1.0.0.jar diff .env.staging .env.production

# Optionally display raw values or JSON output
java -jar release-artifacts/envshield-audit-v1.0.0.jar diff .env.staging .env.production --show-values
java -jar release-artifacts/envshield-audit-v1.0.0.jar diff .env.staging .env.production --format json
```

### 4. Encrypt & Decrypt `.env.vault` (AES-256-GCM)

```bash
# Seal using an explicit passphrase
java -jar release-artifacts/envshield-audit-v1.0.0.jar seal .env .env.vault --passphrase "your-strong-passphrase"

# Or supply passphrase via environment variable (recommended in CI)
export ENVSHIELD_PASSPHRASE="your-strong-passphrase"
java -jar release-artifacts/envshield-audit-v1.0.0.jar seal .env .env.vault
java -jar release-artifacts/envshield-audit-v1.0.0.jar unseal .env.vault .env.restored
```

### Exit Codes

| Code | Meaning |
| ---- | ------- |
| `0`  | Clean scan / valid schema / successful command |
| `1`  | Findings detected (`--fail-on-findings`), schema validation failure, or vault/I/O error |
| `2`  | CLI usage error (invalid flags or missing arguments) |

---

## GitHub Code Scanning (SARIF 2.1.0)

Add `envshield-audit` to a GitHub Actions workflow to surface secret findings directly in the Security tab:

```yaml
- name: Run envshield-audit secret scan
  run: |
    java -jar envshield-audit-v1.0.0.jar scan . \
      --format sarif \
      --output envshield.sarif \
      --fail-on-findings

- name: Upload SARIF to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: envshield.sarif
```

---

## Architecture

```text
src/main/java/dev/frizensqd/envshield/
├── Main.java                     # CLI parser, ANSI UX, exit code orchestration
├── Version.java                  # Release metadata
├── scanner/
│   ├── SecretRule.java           # Immutable signature rule record
│   ├── SecretDetector.java       # 22 curated detectors + Shannon entropy engine
│   ├── EntropyAnalyzer.java      # Shannon entropy, placeholder allowlist, masking
│   ├── IgnoreMatcher.java        # .envshieldignore glob/directory/negation matcher
│   ├── RepoScanner.java          # Recursive file walker & binary/vault filter
│   ├── Finding.java              # Structured comparable finding record
│   ├── ScanResult.java           # Aggregated scan summary & metrics
│   └── Severity.java             # LOW / MEDIUM / HIGH / CRITICAL + SARIF mapping
├── env/
│   ├── FieldSchema.java          # Inline @type / @required / @optional parser
│   ├── EnvEntry.java             # Parsed .env entry record
│   ├── EnvDocument.java          # Document model with duplicates & diagnostics
│   ├── EnvParser.java            # Quotes, escapes, exports, inline comments parser
│   ├── SchemaValidator.java      # Typed validation against .env.example
│   └── EnvDiff.java              # Key/value comparison with default masking
├── vault/
│   ├── EnvVault.java             # PBKDF2-SHA256 (200k) + AES-256-GCM AAD envelope
│   └── VaultException.java       # Authentication & format error type
└── report/
    ├── Ansi.java                 # ANSI styling respecting NO_COLOR
    ├── JsonWriter.java           # Zero-dependency JSON serializer
    └── ReportFormatter.java      # Table, JSON, and SARIF 2.1.0 formatters
```

---

## Running Tests

The project ships with a self-contained zero-dependency test suite (`src/test/java/dev/frizensqd/envshield/EnvShieldTestSuite.java`, 28 unit & end-to-end CLI tests):

```bash
# Linux / macOS
make test

# Windows (PowerShell)
.\build.ps1 -Task test
```

---

## License

MIT License — Copyright (c) 2026 Timur Tugarin. See [LICENSE](LICENSE) for details.
