# Security & Air-Gapped Architecture

LakeProbe is designed from the ground up for regulated data teams, private VPC CI runners, and air-gapped developer workstations.

## 1. Zero-Telemetry & Data-Plane Guarantees

| Mode | Data Read | Outbound Network Calls | Row Data / PII Accessed? |
| :--- | :--- | :--- | :--- |
| **CLI Local Scan** (`lakeprobe scan ./path`) | Parquet footers, Iceberg manifests, Delta `_delta_log`, DuckLake catalog metadata | **Zero (0)** — no telemetry, no license server, no update checks | **No** (column schemas, row-group counts, codecs & sizes only) |
| **CLI Cloud Read-Only** (`s3://`, `r2://`, `gs://`) | Object listing + trailing footer / manifest byte-ranges only | **Strictly your own storage endpoint** via PyArrow C++ FS | **No** (zero full-file downloads, zero writes or deletes) |
| **Browser X-Ray** (`https://lakeprobe.dev/inspect/`) | Local `File.slice()` or browser-direct CORS HTTP `Range` | **Zero bytes sent to LakeProbe** (static HTML/JS site) | **No** (100% client-side inside your browser tab) |

## 2. Read-Only Cloud Access
LakeProbe never executes `PutObject`, `DeleteObject`, or catalog mutations. Its scanners only require `s3:ListBucket` and `s3:GetObject` (or equivalent R2/GCS read roles). Remediation commands (`VACUUM`, `expire_snapshots`, DuckDB compaction) are emitted strictly as advisory text/SQL for engineers to review.

## 3. Cryptographic Offline Licensing (Ed25519)
Paid `LP1.<payload>.<signature>` keys verify 100% offline against the embedded Ed25519 public key in `lakeprobe/license.py`:
```text
LP1 Ed25519 Public Key (base64url):
C2OXpOB7es8CHoqDBOvlxS8dK4chn2oN4CRNnScQcTA
```
No license server, heartbeat, or phone-home call exists anywhere in the package.

## 4. Reporting a Security Issue
Please report security issues privately to **hello@lakeprobe.dev**. Do not open public GitHub issues for undisclosed vulnerabilities.
