# Architecture & Supported Table Formats

LakeProbe inspects table metadata and storage layouts without executing full-table data scans:

1. **Multi-File Parquet (`lakeprobe/engine.py`)**
   - Reads Parquet footers (`RowGroupMetaData`, column chunks, physical/logical types, compression codecs, dictionary/page sizes) via PyArrow C++ FS.
   - Computes file size distribution (`<1 MB` / `<10 MB` small-file penalty), row-group health, ZSTD vs uncompressed/GZIP codec savings, and a **Cross-Partition Schema-Drift Matrix** identifying exact files with type widening, missing/extra columns, or nullability mismatches.

2. **Apache Iceberg (`metadata/*.metadata.json`, Avro manifests)**
   - Parses current and historical snapshots via `pyiceberg` + manifest traversal.
   - Identifies **unreferenced orphan files** on disk/bucket vs active & historical manifests, **delete-file read amplification** (positional/equality delete overhead), and **snapshot bloat**, outputting copyable `expire_snapshots` / `remove_orphan_files` SQL.

3. **Delta Lake (`_delta_log/*.json`)**
   - Inspects active `add` actions, `remove` tombstones, protocol reader/writer versions, and unreferenced Parquet files outside `_delta_log`.
   - Computes reclaimable bytes and outputs copyable `VACUUM` / `OPTIMIZE` / `delta-rs` remediation commands.

4. **DuckLake (`*.ducklake` / SQLite / DuckDB catalog metadata)**
   - Inspects DuckLake v1.1 metadata catalogs (`ducklake_snapshot`, `ducklake_data_file`, `ducklake_delete_file`, `ducklake_column`), comparing active catalog file entries against physical storage objects to catch orphan files and expired snapshots.

5. **Cloud Storage (`lakeprobe/cloud.py`)**
   - Supports `s3://`, `r2://` (Cloudflare R2 via `AWS_ENDPOINT_URL`), and `gs://` via PyArrow's native C++ filesystem with HTTP byte-range footer reads and optional `--anonymous` mode.
