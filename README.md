# Employee security audit

Cross-platform CLI to scan an endpoint for **policy keywords**, **sensitive hosts/IPs/CIDRs**, **credential patterns**, optional **[TruffleHog](https://github.com/trufflesecurity/trufflehog)** integration, **malware** heuristics / MalwareBazaar lookups, and **light DLP** heuristics. It writes **HTML** and **masked JSON** reports and can POST the JSON to an HTTP endpoint.

> **Privacy:** Configure scan roots and policies for your own environment. Review reports before sharing—they may reference file paths and partial secret previews.

## Features

- **Environment scan** — Keyword and policy host/IP/CIDR/AWS-ARN matches in process environment variables (values are not stored in the report; instructions reference `printenv` / `echo`).
- **Filesystem walk** — Configurable include roots, excludes, max file size, optional max file count.
- **Policy** — Literal IPs/hostnames, **CIDR** ranges for IPv4 in text, **AWS account IDs** inside ARNs, optional **named custom regex** patterns (`[patterns.custom]`).
- **Credentials** — Built-in regex detectors (AWS AKIA, GCP service-account JSON shape, GitHub PAT) when TruffleHog is disabled; **TruffleHog** `filesystem` mode when enabled (with optional verification and detector/path filters).
- **DLP-style heuristics** — JWT-shaped tokens, high-entropy base64-like runs (thresholds in `[scan.dlp]`).
- **Large export files** — Optional flagging of big `.csv` / `.xlsx` / `.sql` under paths like Downloads/Desktop (`[scan.exports]`).
- **SSH (Unix)** — Warn on private keys under `.ssh/` that are group- or world-readable (`[scan.ssh]`).
- **Malware** — Optional entropy/name heuristics and MalwareBazaar hash lookup (API key required).
- **Reporting** — Findings include `source`, `severity`, `confidence`, optional `trufflehog_verified`; optional **deduplication**; **summary** counts in JSON/HTML.
- **HTTP** — Optional POST of the report JSON with bearer token.

## Requirements

- **Rust** toolchain (see `rust-version` in `Cargo.toml`).
- Optional: **[TruffleHog](https://github.com/trufflesecurity/trufflehog)** on your `PATH` if `[trufflehog].enabled = true` — see [Installing TruffleHog](#installing-trufflehog) below.

## Installing TruffleHog

This tool runs TruffleHog as a subprocess (`trufflehog filesystem`). Install the CLI so `trufflehog` resolves on your `PATH`, or set `[trufflehog].binary` in config to an absolute path.

**macOS / Linux ([Homebrew](https://brew.sh/))**

```bash
brew install trufflehog
trufflehog --version
```

**Go toolchain**

```bash
go install github.com/trufflesecurity/trufflehog/v3@latest
# Ensure Go’s bin dir is on PATH, e.g.:
# export PATH="$PATH:$(go env GOPATH)/bin"
trufflehog --version
```

**Manual binary ([GitHub releases](https://github.com/trufflesecurity/trufflehog/releases))**

Download the archive for your OS/architecture, extract `trufflehog`, and place it in a directory on your `PATH`, or point `[trufflehog].binary` at the full path.

**Docker (optional)**

If you prefer not to install the binary on the host, you can still run TruffleHog via Docker for ad-hoc scans; this project expects a normal `trufflehog` executable unless you wrap it yourself. For container-only setups, set `[trufflehog].binary` to a small script that invokes `docker run … trufflesecurity/trufflehog`.

Upstream install options and updates: [TruffleHog README](https://github.com/trufflesecurity/trufflehog#installation).

## Quick start

```bash
cp config.toml.example config.toml
# Edit config.toml: set [paths].include, [keywords], [sensitive_hosts], etc.

cargo build --release
./target/release/employee-security-audit --config config.toml
```

Reports are written to paths in `[report]` (default: `./employee-security-audit-report.html` and `.json`).

### Using Make

```bash
make release
make run-release CONFIG=config.toml
```

Override config: `make run CONFIG=config.quicktest.toml`  
Skip disk scan (env/software only): `make run RUN_ARGS="--skip-files"`

### CLI

| Flag | Meaning |
|------|---------|
| `--config <path>` | Path to `config.toml` (default: `config.toml`). |
| `--no-include-secrets` | Full redaction in detail strings instead of partial previews. |
| `--skip-files` | No filesystem or TruffleHog scan; environment + software + HTTP only. |

## Example output

Synthetic sample reports (**HTML** + **masked JSON**) that match the real schema—but contain no real hostnames, paths, or secrets—are in [`example/`](example/).

## Configuration

Copy `config.toml.example` to `config.toml` and adjust:

- **`[keywords]`** — Terms searched in file text and env values; `exclude_env_vars` skips noisy variable names.
- **`[sensitive_hosts]`** — `ips`, `hosts`, `cidrs`, `aws_account_ids`.
- **`[paths]`** — `include`, `exclude`, optional `exclude_cwd` / `exclude_config_parent`.
- **`[patterns.custom]`** — Optional `[[patterns.custom]]` blocks with `name` and `regex`.
- **`[trufflehog]`** — Enable subprocess scan, timeout, `--exclude-detectors`, `skip_unverified`, path substring excludes.
- **`[scan]`** — Size limits; nested **`[scan.dlp]`**, **`[scan.exports]`**, **`[scan.ssh]`**.
- **`[report]`** — Output paths, secret preview character counts, `dedupe_findings`.
- **`[http]`** — Endpoint and optional bearer token (leave `endpoint` empty to skip POST).
- **`[malware]`** — MalwareBazaar API key and hash extensions.

## Security notes

- Run with appropriate permissions for the paths you include (e.g. user home vs full disk).
- Treat generated JSON/HTML as **sensitive**; they may contain partial secret previews and paths.
- Prefer posting reports only to **HTTPS** endpoints you control.

## License

Licensed under **MIT OR Apache-2.0** (see `Cargo.toml`). The MIT license text is in [`LICENSE-MIT`](LICENSE-MIT). For Apache-2.0, see the [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0) text.
