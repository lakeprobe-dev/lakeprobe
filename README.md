# LakeProbe (`lakeprobe.dev`)

**100% offline multi-file Parquet, Apache Iceberg, Delta Lake, and DuckLake forensic X-ray CLI & local Web UI.**

[![Website](https://img.shields.io/badge/website-lakeprobe.dev-0284c7)](https://lakeprobe.dev)
[![Browser X-Ray](https://img.shields.io/badge/try-browser%20x--ray-10b981)](https://lakeprobe.dev/inspect/?sample=s3-eth)
[![Version](https://img.shields.io/badge/version-0.1.8-38bdf8)](https://github.com/lakeprobe-dev/lakeprobe/releases)
[![License](https://img.shields.io/badge/license-Source--Available-64748b)](LICENSE)

LakeProbe pinpoints silent lakehouse performance & storage waste **in seconds without uploading data or calling external APIs**:

- **Zero Cloud Uploads:** Reads Parquet footers, Iceberg manifests, Delta `_delta_log`, and DuckLake catalogs locally (or via read-only `s3://`, `r2://`, `gs://` HTTP range requests).
- **Cross-Partition Schema-Drift Matrix:** Identifies the exact partition files that widened `int32 -> int64`, dropped/renamed columns, or flipped nullability.
- **Orphan & Delete-Amplification Forensics:** Diffs disk/bucket objects against active Iceberg, Delta, and DuckLake manifests, measures delete-file read amplification, and emits copyable DuckDB / Spark / `delta-rs` / DuckLake SQL remediation commands.
- **Offline Ed25519 Licensing:** Free Lite scans up to 25 local files forever; one-time Pro keys (`LP1...`, starting at `$59` with a 30-day unconditional money-back guarantee) run completely air-gapped with zero telemetry or subscriptions.

---

## Try Immediately (No Install Required)

- **Client-Side Browser X-Ray:** Open [`https://lakeprobe.dev/inspect/?sample=s3-eth`](https://lakeprobe.dev/inspect/?sample=s3-eth) to inspect local files (`File.slice()`) or public S3/R2/GCS prefixes (`Range` requests) directly in your browser.
- **Sample Reports:** See real scans of NYC Taxi Parquet, `delta-rs` fixtures, AWS Public Blockchain S3, Iceberg, and DuckLake v1.1 at [`https://lakeprobe.dev/reports/`](https://lakeprobe.dev/reports/).

---

## Install

```bash
# One-line isolated install (uv / pipx / venv)
curl -fsSL https://lakeprobe.dev/install.sh | sh

# Or via pipx
pipx install https://lakeprobe.dev/dist/lakeprobe-0.1.8-py3-none-any.whl

# Or via PEP 503 index into an existing Python >=3.10 virtualenv
pip install --extra-index-url https://lakeprobe.dev/simple lakeprobe

# Or from source
git clone https://github.com/lakeprobe-dev/lakeprobe.git
cd lakeprobe && pip install -e .
```

> Release checksums (`SHA256SUMS.txt`) are published at [`https://lakeprobe.dev/dist/SHA256SUMS.txt`](https://lakeprobe.dev/dist/SHA256SUMS.txt) and attached to each GitHub Release.

---

## Quickstart

```bash
# Generate 4 broken synthetic tables (Parquet drift, Iceberg, Delta, DuckLake)
lakeprobe demo

# Launch the 100% local FastAPI + browser X-ray UI (127.0.0.1 only)
lakeprobe ui

# Scan a local table or warehouse directory
lakeprobe scan /path/to/table
lakeprobe sweep /path/to/warehouse

# Scan read-only S3 / R2 / GCS prefixes (Pro)
lakeprobe scan s3://my-bucket/warehouse/events/
lakeprobe scan s3://aws-public-blockchain/v1.0/eth/blocks/date=2024-01-01/ --anonymous

# CI schema-drift & health regression gate (Pro)
lakeprobe diff baseline.json current.json --md --fail-on-regression
```

---

## Documentation

- [CLI Reference, CI Gates & Read-Only Cloud IAM](docs/cli-and-ci.md) (also interactive at [`https://lakeprobe.dev/docs/`](https://lakeprobe.dev/docs/))
- [Architecture & Supported Table Formats](docs/architecture-and-formats.md)
- [Security & Air-Gapped Design](SECURITY.md)

---

## Running Tests

```bash
pip install pytest httpx
pytest -q
```

---

## Pricing & Licensing

LakeProbe is distributed under the [LakeProbe Source-Available License](LICENSE):

- **Free Lite ($0 forever):** Local scans up to 25 files, `lakeprobe demo`, local `lakeprobe ui`, and full source auditability.
- **Solo ($59 one-time, 1 seat)** / **Team ($149 one-time, 5 seats + CI)** / **Org ($499 one-time, 25 seats + unlimited VPC CI):** Unlimited file scans, `s3://`/`r2://`/`gs://` read-only cloud inspection, multi-table sweeps, `--fail-below` / `diff --fail-on-regression` CI gates, and zero-CDN HTML executive reports. Backed by a **30-day unconditional money-back guarantee**.

Get an offline `LP1` license key at [`https://lakeprobe.dev/#pricing`](https://lakeprobe.dev/#pricing) or review [Terms](https://lakeprobe.dev/terms/).  
Questions or InfoSec questionnaires: **hello@lakeprobe.dev**
