# CLI Reference, CI Regression Gates & Read-Only Cloud IAM

Interactive generator & full web docs: **https://lakeprobe.dev/docs/**

## CLI Commands

| Command | Description |
| :--- | :--- |
| `lakeprobe scan <target>` | Auto-detect Parquet, Apache Iceberg, Delta Lake, or DuckLake and print health summary. |
| `lakeprobe scan <target> --json` | Emit machine-readable JSON report (drift matrix, orphans, penalties, remediation SQL). |
| `lakeprobe scan <target> --html out.html` | Export a single-file, zero-CDN HTML Executive Report (Pro). |
| `lakeprobe scan <target> --md` | Emit GitHub-Flavored Markdown summary (for `>> $GITHUB_STEP_SUMMARY`). |
| `lakeprobe scan <target> --fail-below 75` | Exit code `2` if Health Score `< 75` (Pro CI gate). |
| `lakeprobe scan s3://... --anonymous` | Read public `s3://` or `gs://` prefixes without credentials (auto-resolves S3 region). |
| `lakeprobe sweep <dir_or_s3_prefix>` | Discover & audit all tables across a local or cloud warehouse prefix, ranked worst-first. |
| `lakeprobe diff <base> <curr> [--md] [--fail-on-regression]` | Compare two JSON snapshots or live tables; exit `2` on score drop or new drift/orphans (Pro). |
| `lakeprobe ui [--port 8420]` | Launch local FastAPI + browser X-ray UI (`127.0.0.1` only). |
| `lakeprobe demo [--dir /tmp/demos]` | Generate 4 broken synthetic lakehouse tables for local testing. |
| `lakeprobe license --activate LP1...` | Verify an Ed25519 key offline and save to `~/.config/lakeprobe/license.lic`. |

## GitHub Actions CI Gate Example

```yaml
name: Lakehouse Health Gate
on: [pull_request]

jobs:
  lakeprobe:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install --extra-index-url https://lakeprobe.dev/simple lakeprobe
      - name: Run LakeProbe CI Regression Gate
        env:
          LAKEPROBE_LICENSE: ${{ secrets.LAKEPROBE_LICENSE }}
        run: |
          lakeprobe scan s3://my-warehouse/events/ --json > current.json
          lakeprobe scan s3://my-warehouse/events/ --md >> "$GITHUB_STEP_SUMMARY"
          lakeprobe scan s3://my-warehouse/events/ --fail-below 75
```

## Read-Only AWS S3 IAM Policy

LakeProbe never writes or deletes objects:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "LakeProbeReadOnlyFooterAndManifests",
      "Effect": "Allow",
      "Action": ["s3:ListBucket", "s3:GetBucketLocation", "s3:GetObject"],
      "Resource": [
        "arn:aws:s3:::YOUR-BUCKET",
        "arn:aws:s3:::YOUR-BUCKET/*"
      ]
    }
  ]
}
```
