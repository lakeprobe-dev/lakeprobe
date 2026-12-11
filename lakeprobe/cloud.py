# Copyright (c) 2026 LakeProbe (https://lakeprobe.dev)
# Licensed under the LakeProbe Source-Available License v1.0 (see LICENSE).

"""Read-only cloud object storage support (s3://, r2://, gs://) for LakeProbe.

Uses PyArrow's native C++ filesystems (range-request Parquet footers ONLY — never
downloads full data files) and local user environment credentials:
  - s3:// : AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN, AWS_REGION, AWS_ENDPOINT_URL
  - r2:// : R2_ENDPOINT_URL (or AWS_ENDPOINT_URL), R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY
  - gs:// : GOOGLE_APPLICATION_CREDENTIALS (or ADC)
"""

from __future__ import annotations

import gzip
import json
import os
import re
import statistics
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urlparse

import pyarrow.fs as pafs
import pyarrow.parquet as pq

from .brand import FREE_FILE_LIMIT

CLOUD_SCHEMES = ("s3://", "r2://", "gs://")
BYTES_PER_MB = 1024 * 1024
BYTES_PER_GB = 1024 * 1024 * 1024


def _fmt_bytes(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < BYTES_PER_MB:
        return f"{num_bytes / 1024:.1f} KB"
    if num_bytes < BYTES_PER_GB:
        return f"{num_bytes / BYTES_PER_MB:.2f} MB"
    return f"{num_bytes / BYTES_PER_GB:.2f} GB"


def is_cloud_uri(target: str | os.PathLike[str]) -> bool:
    s = str(target).strip().lower()
    return s.startswith(CLOUD_SCHEMES)


def parse_cloud_uri(uri: str) -> tuple[str, str, str]:
    """Return (scheme, bucket, key_prefix_without_leading_or_trailing_slash)."""
    parsed = urlparse(uri.strip())
    scheme = parsed.scheme.lower()
    if scheme not in {"s3", "r2", "gs"}:
        raise ValueError(f"Unsupported cloud URI scheme: {uri}")
    bucket = parsed.netloc
    if not bucket:
        raise ValueError(f"Missing bucket name in cloud URI: {uri}")
    prefix = parsed.path.lstrip("/").rstrip("/")
    return scheme, bucket, prefix


def _env_truthy(val: str | None) -> bool:
    return (val or "").strip().lower() in {"1", "true", "yes", "on"}


def open_cloud_fs(uri: str, anonymous: bool = False) -> tuple[pafs.FileSystem, str, dict[str, str]]:
    """Create a read-only PyArrow FileSystem and normalized bucket/prefix path."""
    scheme, bucket, prefix = parse_cloud_uri(uri)
    fs_root = f"{bucket}/{prefix}" if prefix else bucket
    io_props: dict[str, str] = {}

    if scheme == "r2":
        endpoint = os.environ.get("R2_ENDPOINT_URL") or os.environ.get("AWS_ENDPOINT_URL")
        if not endpoint:
            raise ValueError(
                "R2_ENDPOINT_URL (or AWS_ENDPOINT_URL) is required for r2:// URIs "
                "(e.g. https://<account_id>.r2.cloudflarestorage.com)."
            )
        ak = os.environ.get("R2_ACCESS_KEY_ID") or os.environ.get("AWS_ACCESS_KEY_ID")
        sk = os.environ.get("R2_SECRET_ACCESS_KEY") or os.environ.get("AWS_SECRET_ACCESS_KEY")
        kwargs: dict[str, Any] = {
            "endpoint_override": endpoint,
            "region": os.environ.get("R2_REGION", "auto"),
        }
        if ak and sk:
            kwargs["access_key"] = ak
            kwargs["secret_key"] = sk
            io_props["s3.access-key-id"] = ak
            io_props["s3.secret-access-key"] = sk
        io_props["s3.endpoint"] = endpoint
        io_props["s3.region"] = kwargs["region"]
        fs = pafs.S3FileSystem(**kwargs)
        return fs, fs_root, io_props

    if scheme == "s3":
        kwargs = {}
        if os.environ.get("AWS_ENDPOINT_URL"):
            kwargs["endpoint_override"] = os.environ["AWS_ENDPOINT_URL"]
            io_props["s3.endpoint"] = os.environ["AWS_ENDPOINT_URL"]
        region = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION")
        if not region and not os.environ.get("AWS_ENDPOINT_URL"):
            try:
                region = pafs.resolve_s3_region(bucket)
            except Exception:
                region = None
        if region:
            kwargs["region"] = region
            io_props["s3.region"] = region
        if (
            anonymous
            or _env_truthy(os.environ.get("LAKEPROBE_AWS_ANONYMOUS"))
            or _env_truthy(os.environ.get("AWS_NO_SIGN_REQUEST"))
        ):
            kwargs["anonymous"] = True
        fs = pafs.S3FileSystem(**kwargs)
        return fs, fs_root, io_props

    # gs://
    gs_kwargs: dict[str, Any] = {}
    if anonymous or _env_truthy(os.environ.get("LAKEPROBE_GCS_ANONYMOUS")):
        gs_kwargs["anonymous"] = True
    fs = pafs.GcsFileSystem(**gs_kwargs)
    return fs, fs_root, io_props


def _rel_to_root(path: str, root: str) -> str:
    norm_r = root.rstrip("/")
    if path == norm_r:
        return path.rsplit("/", 1)[-1]
    prefix = norm_r + "/"
    if path.startswith(prefix):
        return path[len(prefix):]
    return path


def _norm_cloud_ref(ref: str, scheme: str, bucket: str) -> str:
    """Normalize s3://bucket/key, r2://bucket/key, gs://bucket/key or file:///path to canonical key."""
    s = ref.strip()
    for pfx in ("s3://", "s3a://", "s3n://", "r2://", "gs://", "file://"):
        if s.startswith(pfx):
            s = s[len(pfx):]
            break
    return s.lstrip("/")


def _list_fs_files(fs: pafs.FileSystem, root: str) -> list[pafs.FileInfo]:
    info = fs.get_file_info(root)
    if info.type == pafs.FileType.NotFound:
        raise FileNotFoundError(f"Cloud target not found: {root}")
    if info.type == pafs.FileType.File:
        return [info]
    selector = pafs.FileSelector(root, recursive=True)
    return [fi for fi in fs.get_file_info(selector) if fi.type == pafs.FileType.File]


def _scan_parquet_files_fs(
    fs: pafs.FileSystem,
    file_infos: list[pafs.FileInfo],
    root: str,
    limit: Optional[int] = None,
) -> dict[str, Any]:
    """Read Parquet footers ONLY via PyArrow filesystem range requests."""
    sorted_infos = sorted(file_infos, key=lambda x: x.path)
    total_discovered = len(sorted_infos)
    truncated = False
    scan_list = sorted_infos
    if limit is not None and total_discovered > limit:
        scan_list = sorted_infos[:limit]
        truncated = True

    file_records: list[dict[str, Any]] = []
    schema_signatures: Counter[str] = Counter()
    schemas_by_sig: dict[str, list[dict[str, Any]]] = {}
    codec_counts: Counter[str] = Counter()
    size_buckets = {"<1 MB": 0, "1\u201316 MB": 0, "16\u2013128 MB": 0, ">128 MB": 0}
    rg_row_counts: list[int] = []

    total_bytes = 0
    total_uncompressed = 0
    total_rows = 0
    total_row_groups = 0
    unreadable_files: list[dict[str, str]] = []

    def _read_footer(fi: pafs.FileInfo) -> tuple[pafs.FileInfo, str, int, Any, Any, Optional[str]]:
        rel_path = _rel_to_root(fi.path, root)
        try:
            st_sz = int(fi.size or 0)
            with fs.open_input_file(fi.path) as fh:
                pf = pq.ParquetFile(fh)
                return fi, rel_path, st_sz, pf.metadata, pf.schema_arrow, None
        except Exception as exc:
            return fi, rel_path, 0, None, None, str(exc)

    if len(scan_list) > 1 and not isinstance(fs, pafs.LocalFileSystem):
        with ThreadPoolExecutor(max_workers=min(10, len(scan_list))) as pool:
            footer_results = list(pool.map(_read_footer, scan_list))
    else:
        footer_results = [_read_footer(fi) for fi in scan_list]

    for fi, rel, st_size, meta, arrow_schema, err in footer_results:
        if err is not None:
            unreadable_files.append({"file": rel, "error": err})
            continue

        total_bytes += st_size
        if st_size < 1 * BYTES_PER_MB:
            size_buckets["<1 MB"] += 1
        elif st_size < 16 * BYTES_PER_MB:
            size_buckets["1\u201316 MB"] += 1
        elif st_size <= 128 * BYTES_PER_MB:
            size_buckets["16\u2013128 MB"] += 1
        else:
            size_buckets[">128 MB"] += 1

        file_uncomp = 0
        file_codecs: set[str] = set()
        for rg_idx in range(meta.num_row_groups):
            rg = meta.row_group(rg_idx)
            rg_row_counts.append(rg.num_rows)
            file_uncomp += rg.total_byte_size
            for col_idx in range(rg.num_columns):
                codec = str(rg.column(col_idx).compression)
                file_codecs.add(codec)
                codec_counts[codec] += 1

        total_uncompressed += file_uncomp
        total_rows += meta.num_rows
        total_row_groups += meta.num_row_groups

        cols_list = [
            {
                "name": field.name,
                "type": str(field.type),
                "nullable": bool(field.nullable),
            }
            for field in arrow_schema
        ]
        sig = json.dumps(cols_list, sort_keys=True)
        schema_signatures[sig] += 1
        schemas_by_sig[sig] = cols_list

        file_records.append(
            {
                "file": rel,
                "abs_path": fi.path,
                "size_bytes": st_size,
                "size_human": _fmt_bytes(st_size),
                "uncompressed_bytes": file_uncomp,
                "num_rows": meta.num_rows,
                "num_row_groups": meta.num_row_groups,
                "codecs": sorted(file_codecs),
                "schema_sig": sig,
                "columns": cols_list,
            }
        )

    canonical_schema: list[dict[str, Any]] = []
    canonical_sig = ""
    drifting_files: list[dict[str, Any]] = []
    column_matrix: list[dict[str, Any]] = []

    if schema_signatures:
        canonical_sig, _ = schema_signatures.most_common(1)[0]
        canonical_schema = schemas_by_sig[canonical_sig]
        base_map = {c["name"]: c for c in canonical_schema}

        col_types_seen: dict[str, Counter[str]] = defaultdict(Counter)
        col_presence: Counter[str] = Counter()

        for rec in file_records:
            fmap = {c["name"]: c for c in rec["columns"]}
            for cname, cinfo in fmap.items():
                col_types_seen[cname][cinfo["type"]] += 1
                col_presence[cname] += 1

            if rec["schema_sig"] != canonical_sig:
                added = [c for c in fmap if c not in base_map]
                missing = [c for c in base_map if c not in fmap]
                type_mismatches = []
                null_changes = []
                for c in fmap:
                    if c in base_map:
                        if fmap[c]["type"] != base_map[c]["type"]:
                            type_mismatches.append(
                                {
                                    "column": c,
                                    "expected": base_map[c]["type"],
                                    "actual": fmap[c]["type"],
                                }
                            )
                        elif fmap[c]["nullable"] != base_map[c]["nullable"]:
                            null_changes.append(
                                {
                                    "column": c,
                                    "expected": base_map[c]["nullable"],
                                    "actual": fmap[c]["nullable"],
                                }
                            )
                drifting_files.append(
                    {
                        "file": rec["file"],
                        "added_columns": added,
                        "missing_columns": missing,
                        "type_mismatches": type_mismatches,
                        "nullability_changes": null_changes,
                    }
                )

        scanned_ok = len(file_records)
        ordered_names = [c["name"] for c in canonical_schema] + sorted(
            n for n in col_presence if n not in base_map
        )
        for cname in ordered_names:
            variants = [
                {"type": t, "count": cnt}
                for t, cnt in col_types_seen[cname].most_common()
            ]
            column_matrix.append(
                {
                    "column": cname,
                    "baseline_type": base_map[cname]["type"] if cname in base_map else "(added)",
                    "present_in_files": col_presence[cname],
                    "missing_in_files": scanned_ok - col_presence[cname],
                    "type_variants": variants,
                    "has_drift": len(variants) > 1 or col_presence[cname] < scanned_ok,
                }
            )

    small_files = size_buckets["<1 MB"] + size_buckets["1\u201316 MB"]
    scanned_count = len(file_records)
    small_file_pct = round((small_files / scanned_count * 100.0), 1) if scanned_count else 0.0
    rg_stats: dict[str, Any] = {
        "total_row_groups": total_row_groups,
        "tiny_row_groups_lt_50k": sum(1 for r in rg_row_counts if r < 50_000),
        "min_rows": min(rg_row_counts) if rg_row_counts else 0,
        "median_rows": int(statistics.median(rg_row_counts)) if rg_row_counts else 0,
        "p95_rows": int(sorted(rg_row_counts)[int(0.95 * (len(rg_row_counts) - 1))])
        if rg_row_counts
        else 0,
        "max_rows": max(rg_row_counts) if rg_row_counts else 0,
    }
    comp_ratio = round(total_uncompressed / total_bytes, 2) if total_bytes > 0 else 1.0

    return {
        "total_discovered_files": total_discovered,
        "scanned_files": scanned_count,
        "truncated_by_free_limit": truncated,
        "unreadable_files": unreadable_files,
        "total_bytes": total_bytes,
        "total_human": _fmt_bytes(total_bytes),
        "total_uncompressed_bytes": total_uncompressed,
        "compression_ratio": comp_ratio,
        "total_rows": total_rows,
        "size_buckets": size_buckets,
        "small_files_count": small_files,
        "small_file_pct": small_file_pct,
        "row_group_stats": rg_stats,
        "codecs": dict(codec_counts.most_common()),
        "schema_variants_count": len(schema_signatures),
        "canonical_schema": canonical_schema,
        "column_matrix": column_matrix,
        "drifting_files": drifting_files,
        "files": file_records,
    }


def _inspect_cloud_delta(
    fs: pafs.FileSystem,
    root: str,
    all_files: list[pafs.FileInfo],
    scheme: str,
    bucket: str,
) -> dict[str, Any]:
    """Inspect Delta Lake _delta_log JSON commits, checkpoints, CDC files & Parquet files on cloud storage."""
    delta_prefix = root.rstrip("/") + "/_delta_log/"
    json_commits = sorted(
        (fi for fi in all_files if fi.path.startswith(delta_prefix) and fi.path.endswith(".json")),
        key=lambda fi: fi.path,
    )
    checkpoints = sorted(
        (fi for fi in all_files if fi.path.startswith(delta_prefix) and fi.path.endswith(".checkpoint.parquet")),
        key=lambda fi: fi.path,
    )

    active_rel: set[str] = set()
    removed_rel: set[str] = set()
    added_ever_rel: set[str] = set()
    cdc_rel: set[str] = set()
    dv_count = 0
    commits_summary: list[dict[str, Any]] = []
    latest_version = 0

    for cfi in checkpoints:
        try:
            with fs.open_input_file(cfi.path) as fh:
                tbl = pq.read_table(fh)
            col_names = set(tbl.column_names)
            if "add" in col_names:
                for item in tbl["add"].to_pylist():
                    if isinstance(item, dict) and item.get("path"):
                        p = item["path"].lstrip("/")
                        active_rel.add(p)
                        added_ever_rel.add(p)
                        if item.get("deletionVector"):
                            dv_count += 1
            if "remove" in col_names:
                for item in tbl["remove"].to_pylist():
                    if isinstance(item, dict) and item.get("path"):
                        p = item["path"].lstrip("/")
                        active_rel.discard(p)
                        removed_rel.add(p)
            if "cdc" in col_names:
                for item in tbl["cdc"].to_pylist():
                    if isinstance(item, dict) and item.get("path"):
                        cdc_rel.add(item["path"].lstrip("/"))
        except Exception:
            continue

    for jfi in json_commits:
        fname = jfi.path.rsplit("/", 1)[-1]
        m = re.match(r"^(\d+)\.json$", fname)
        ver = int(m.group(1)) if m else latest_version
        latest_version = max(latest_version, ver)

        with fs.open_input_stream(jfi.path) as fh:
            text = fh.readall().decode("utf-8", errors="replace")

        op_info: dict[str, Any] = {}
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if "add" in obj and isinstance(obj["add"], dict) and obj["add"].get("path"):
                p = obj["add"]["path"].lstrip("/")
                active_rel.add(p)
                added_ever_rel.add(p)
                if obj["add"].get("deletionVector"):
                    dv_count += 1
            elif "remove" in obj and isinstance(obj["remove"], dict) and obj["remove"].get("path"):
                p = obj["remove"]["path"].lstrip("/")
                active_rel.discard(p)
                removed_rel.add(p)
            elif "cdc" in obj and isinstance(obj["cdc"], dict) and obj["cdc"].get("path"):
                cdc_rel.add(obj["cdc"]["path"].lstrip("/"))
            elif "commitInfo" in obj and isinstance(obj["commitInfo"], dict):
                ci = obj["commitInfo"]
                ts_ms = ci.get("timestamp", 0)
                ts_iso = (
                    datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
                    if ts_ms
                    else ""
                )
                op_info = {
                    "version": ver,
                    "timestamp": ts_iso,
                    "operation": ci.get("operation"),
                    "operation_metrics": ci.get("operationMetrics", {}),
                }
        if op_info:
            commits_summary.append(op_info)

    data_parquets = [
        fi for fi in all_files if fi.path.endswith(".parquet") and not fi.path.startswith(delta_prefix)
    ]
    tombstoned: list[dict[str, Any]] = []
    orphans: list[dict[str, Any]] = []
    cdc_files_count = 0
    for fi in data_parquets:
        rel = _rel_to_root(fi.path, root)
        if rel in active_rel:
            continue
        if rel in cdc_rel:
            cdc_files_count += 1
            continue
        sz = int(fi.size or 0)
        entry = {"file": rel, "size_bytes": sz, "size_human": _fmt_bytes(sz)}
        if (
            rel in removed_rel
            or rel in added_ever_rel
            or (checkpoints and rel.startswith("_change_data/"))
        ):
            tombstoned.append(entry)
        else:
            orphans.append(entry)

    orphan_bytes = sum(x["size_bytes"] for x in orphans)
    tomb_bytes = sum(x["size_bytes"] for x in tombstoned)
    read_amp = round((len(active_rel) + dv_count) / max(len(active_rel), 1), 2)

    return {
        "current_version": latest_version,
        "commit_json_count": len(json_commits),
        "checkpoint_count": len(checkpoints),
        "commits": list(reversed(commits_summary[-20:])),
        "active_data_files": len(active_rel),
        "cdc_files_count": cdc_files_count,
        "deletion_vectors_count": dv_count,
        "read_amplification_factor": read_amp,
        "historical_snapshot_only_files": tombstoned,
        "historical_snapshot_only_bytes": tomb_bytes,
        "unreferenced_orphan_files": orphans,
        "unreferenced_orphan_bytes": orphan_bytes,
    }


def _inspect_cloud_iceberg(
    fs: pafs.FileSystem,
    root: str,
    all_files: list[pafs.FileInfo],
    uri: str,
    io_props: dict[str, str],
) -> dict[str, Any]:
    """Inspect Apache Iceberg metadata.json + Avro manifests on cloud storage."""
    meta_prefix = root.rstrip("/") + "/metadata/"
    meta_files = [
        fi for fi in all_files if fi.path.startswith(meta_prefix) and fi.path.endswith(".metadata.json")
    ]
    if not meta_files:
        raise FileNotFoundError(f"No *.metadata.json found under {meta_prefix}")

    def _meta_sort_key(fi: pafs.FileInfo) -> tuple[int, str]:
        name = fi.path.rsplit("/", 1)[-1]
        m = re.match(r"v?(\d+)", name)
        return (int(m.group(1)) if m else -1, name)

    latest_meta = max(meta_files, key=_meta_sort_key)
    with fs.open_input_stream(latest_meta.path) as fh:
        raw_bytes = fh.readall()
    if latest_meta.path.endswith(".gz.metadata.json") or raw_bytes[:2] == b"\x1f\x8b":
        raw_bytes = gzip.decompress(raw_bytes)
    raw_meta = json.loads(raw_bytes.decode("utf-8"))

    snapshots_summary: list[dict[str, Any]] = []
    for snap in raw_meta.get("snapshots", []):
        ts_ms = snap.get("timestamp-ms", 0)
        ts_iso = (
            datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
            if ts_ms
            else ""
        )
        summary = snap.get("summary", {})
        snapshots_summary.append(
            {
                "snapshot_id": str(snap.get("snapshot-id")),
                "parent_id": str(snap.get("parent-snapshot-id")) if snap.get("parent-snapshot-id") else None,
                "timestamp": ts_iso,
                "operation": summary.get("operation", "unknown"),
                "added_data_files": int(summary.get("added-data-files", 0)),
                "deleted_data_files": int(summary.get("deleted-data-files", 0)),
                "added_delete_files": int(summary.get("added-delete-files", 0)),
                "total_data_files": int(summary.get("total-data-files", 0)),
                "total_delete_files": int(summary.get("total-delete-files", 0)),
                "total_records": int(summary.get("total-records", 0)),
            }
        )

    current_data_paths: set[str] = set()
    current_delete_paths: set[str] = set()
    all_snapshot_paths: set[str] = set()
    delete_file_details: list[dict[str, Any]] = []

    # Try PyIceberg StaticTable for full Avro manifest diff when standard s3:// / gs:// / file://
    t0 = time.perf_counter()
    scheme, bucket, _ = parse_cloud_uri(uri)
    meta_rel = _rel_to_root(latest_meta.path, root)
    if isinstance(fs, pafs.LocalFileSystem):
        pyiceberg_uri = f"file://{latest_meta.path}"
    elif scheme in {"s3", "r2"}:
        pyiceberg_uri = f"s3://{latest_meta.path}"
    elif scheme == "gs":
        pyiceberg_uri = f"gs://{latest_meta.path}"
    else:
        pyiceberg_uri = f"file://{latest_meta.path}"
    try:
        from pyiceberg.table import StaticTable

        st = StaticTable.from_metadata(pyiceberg_uri, properties=io_props)
        cur_snap = st.current_snapshot()
        if cur_snap is not None:
            for mf in cur_snap.manifests(st.io):
                for entry in mf.fetch_manifest_entry(st.io, discard_deleted=True):
                    df = entry.data_file
                    norm = _norm_cloud_ref(df.file_path, scheme, bucket)
                    if int(df.content) == 0:
                        current_data_paths.add(norm)
                    else:
                        current_delete_paths.add(norm)
                        delete_file_details.append(
                            {
                                "file": norm,
                                "content_type": "POSITION_DELETES" if int(df.content) == 1 else "EQUALITY_DELETES",
                                "record_count": df.record_count,
                                "file_size_bytes": df.file_size_in_bytes,
                            }
                        )
        for snap in st.metadata.snapshots:
            try:
                for mf in snap.manifests(st.io):
                    for entry in mf.fetch_manifest_entry(st.io, discard_deleted=True):
                        all_snapshot_paths.add(_norm_cloud_ref(entry.data_file.file_path, scheme, bucket))
            except Exception:
                continue
    except Exception:
        pass

    data_parquets = [
        fi for fi in all_files if fi.path.endswith(".parquet") and not fi.path.startswith(meta_prefix)
    ]
    unreferenced_orphans: list[dict[str, Any]] = []
    historical_only: list[dict[str, Any]] = []
    current_all = current_data_paths | current_delete_paths

    if all_snapshot_paths:
        for fi in data_parquets:
            norm = _norm_cloud_ref(fi.path, scheme, bucket)
            rel = _rel_to_root(fi.path, root)
            sz = int(fi.size or 0)
            if norm not in all_snapshot_paths:
                unreferenced_orphans.append({"file": rel, "size_bytes": sz, "size_human": _fmt_bytes(sz)})
            elif norm not in current_all:
                historical_only.append({"file": rel, "size_bytes": sz, "size_human": _fmt_bytes(sz)})

    orphan_bytes = sum(x["size_bytes"] for x in unreferenced_orphans)
    historical_bytes = sum(x["size_bytes"] for x in historical_only)
    active_data_cnt = len(current_data_paths)
    active_del_cnt = len(current_delete_paths)
    read_amp = round((active_data_cnt + active_del_cnt) / max(active_data_cnt, 1), 2)

    return {
        "latest_metadata_file": meta_rel.rsplit("/", 1)[-1],
        "metadata_files_count": len(meta_files),
        "format_version": raw_meta.get("format-version"),
        "table_uuid": raw_meta.get("table-uuid"),
        "current_snapshot_id": str(raw_meta.get("current-snapshot-id")),
        "snapshot_count": len(snapshots_summary),
        "snapshots": snapshots_summary[-20:],
        "active_data_files": active_data_cnt,
        "active_delete_files": active_del_cnt,
        "delete_files": delete_file_details,
        "read_amplification_factor": read_amp,
        "unreferenced_orphan_files": unreferenced_orphans,
        "unreferenced_orphan_bytes": orphan_bytes,
        "historical_snapshot_only_files": historical_only,
        "historical_snapshot_only_bytes": historical_bytes,
    }


def _is_partition_segment(seg: str) -> bool:
    return ("=" in seg) or (seg.isdigit() and len(seg) in {2, 4})


def _is_under_root(path: str, root: str) -> bool:
    norm_r = root.rstrip("/")
    return path == norm_r or path.startswith(norm_r + "/")


def discover_cloud_tables(
    fs_root: str,
    all_files: list[pafs.FileInfo],
    base_uri: str,
) -> list[dict[str, str]]:
    """Discover Iceberg, Delta, and Parquet table roots from a single recursive cloud listing."""
    norm_root = fs_root.rstrip("/")
    lakehouse_roots: dict[str, str] = {}

    for fi in all_files:
        p = fi.path
        if not _is_under_root(p, norm_root):
            continue
        if "/metadata/" in p and p.endswith(".metadata.json"):
            tbl_root = p.split("/metadata/", 1)[0].rstrip("/")
            if _is_under_root(tbl_root, norm_root):
                lakehouse_roots.setdefault(tbl_root, "iceberg")
        elif "/_delta_log/" in p and (p.endswith(".json") or p.endswith(".checkpoint.parquet")):
            tbl_root = p.split("/_delta_log/", 1)[0].rstrip("/")
            if _is_under_root(tbl_root, norm_root):
                lakehouse_roots.setdefault(tbl_root, "delta")

    # Deduplicate nested lakehouse roots (keep shallowest if any overlap)
    sorted_lh = sorted(lakehouse_roots.keys(), key=lambda s: (len(s), s))
    kept_lh: dict[str, str] = {}
    for lr in sorted_lh:
        if any(lr != k and lr.startswith(k + "/") for k in kept_lh):
            continue
        kept_lh[lr] = lakehouse_roots[lr]

    def _inside_lh(path: str) -> bool:
        return any(_is_under_root(path, lr) for lr in kept_lh)

    def _contains_lh(dir_path: str) -> bool:
        return any(lr == dir_path or lr.startswith(dir_path + "/") for lr in kept_lh)

    pq_dirs: set[str] = set()
    for fi in all_files:
        p = fi.path
        if not p.endswith(".parquet") or not _is_under_root(p, norm_root) or _inside_lh(p):
            continue
        parent = p.rsplit("/", 1)[0] if "/" in p else norm_root
        while parent != norm_root and "/" in parent:
            seg = parent.rsplit("/", 1)[-1]
            up = parent.rsplit("/", 1)[0]
            if _is_partition_segment(seg) and not _contains_lh(up):
                parent = up
            else:
                break
        pq_dirs.add(parent)

    # Collapse any nested Parquet directories if a parent partition root already covers them
    sorted_pq = sorted(pq_dirs, key=lambda s: (len(s), s))
    kept_pq: list[str] = []
    for pd in sorted_pq:
        if any(pd != k and pd.startswith(k + "/") for k in kept_pq):
            continue
        kept_pq.append(pd)

    clean_base = base_uri.rstrip("/")
    tables: list[dict[str, str]] = []
    for tbl_root, fmt in kept_lh.items():
        name = norm_root.rsplit("/", 1)[-1] if tbl_root == norm_root else tbl_root[len(norm_root) + 1 :]
        tbl_uri = clean_base if tbl_root == norm_root else f"{clean_base}/{name}"
        tables.append(
            {
                "name": name,
                "fs_root": tbl_root,
                "uri": tbl_uri,
                "format": fmt,
            }
        )
    for tbl_root in kept_pq:
        name = norm_root.rsplit("/", 1)[-1] if tbl_root == norm_root else tbl_root[len(norm_root) + 1 :]
        tbl_uri = clean_base if tbl_root == norm_root else f"{clean_base}/{name}"
        tables.append(
            {
                "name": name,
                "fs_root": tbl_root,
                "uri": tbl_uri,
                "format": "parquet",
            }
        )

    tables.sort(key=lambda x: x["name"])
    if not tables:
        raise ValueError(f"No Parquet, Iceberg, or Delta Lake tables found under {base_uri}")
    return tables


def _scan_cloud_table_from_files(
    fs: pafs.FileSystem,
    fs_root: str,
    uri: str,
    io_props: dict[str, str],
    all_files: list[pafs.FileInfo],
    pro: bool = True,
    allow_nested_guard: bool = True,
) -> dict[str, Any]:
    from .engine import _build_remediation, _compute_health_score

    t0 = time.perf_counter()
    scheme, bucket, _ = parse_cloud_uri(uri)
    norm_root = fs_root.rstrip("/")
    scoped_files = [fi for fi in all_files if _is_under_root(fi.path, norm_root)]
    meta_prefix = norm_root + "/metadata/"
    delta_prefix = norm_root + "/_delta_log/"

    has_iceberg = any(fi.path.startswith(meta_prefix) and fi.path.endswith(".metadata.json") for fi in scoped_files)
    has_delta = any(
        fi.path.startswith(delta_prefix)
        and (fi.path.endswith(".json") or fi.path.endswith(".checkpoint.parquet"))
        for fi in scoped_files
    )

    if allow_nested_guard and not has_iceberg and not has_delta:
        try:
            discovered = discover_cloud_tables(norm_root, scoped_files, uri)
            nested_lh = [t for t in discovered if t["fs_root"] != norm_root and t["format"] in {"iceberg", "delta"}]
            if nested_lh:
                preview = ", ".join(f"{t['name']} ({t['format']})" for t in nested_lh[:4])
                if len(nested_lh) > 4:
                    preview += f", +{len(nested_lh) - 4} more"
                raise ValueError(
                    f"Multiple lakehouse table roots detected under {uri}: {preview}. "
                    f"Run 'lakeprobe sweep {uri}' to audit all tables, or scan a specific table prefix."
                )
        except ValueError as exc:
            if "Multiple lakehouse table roots" in str(exc):
                raise

    lakehouse_meta: dict[str, Any] = {}
    if has_iceberg:
        fmt = "iceberg"
        lakehouse_meta = _inspect_cloud_iceberg(fs, norm_root, scoped_files, uri, io_props)
        parquet_files = [
            fi for fi in scoped_files if fi.path.endswith(".parquet") and not fi.path.startswith(meta_prefix)
        ]
    elif has_delta:
        fmt = "delta"
        lakehouse_meta = _inspect_cloud_delta(fs, norm_root, scoped_files, scheme, bucket)
        parquet_files = [
            fi for fi in scoped_files if fi.path.endswith(".parquet") and not fi.path.startswith(delta_prefix)
        ]
    else:
        fmt = "parquet"
        parquet_files = [fi for fi in scoped_files if fi.path.endswith(".parquet")]

    if not parquet_files:
        raise ValueError(f"No Parquet files found under {uri}")

    limit = None if pro else FREE_FILE_LIMIT
    parquet_stats = _scan_parquet_files_fs(fs, parquet_files, root=norm_root, limit=limit)
    score, penalties, est_waste = _compute_health_score(parquet_stats, lakehouse_meta, fmt)
    remediation = _build_remediation(fmt, uri.rstrip("/"), parquet_stats, lakehouse_meta)

    reclaimable_bytes = lakehouse_meta.get("unreferenced_orphan_bytes", 0) + lakehouse_meta.get(
        "historical_snapshot_only_bytes", 0
    )

    return {
        "target": uri,
        "format": fmt,
        "pro_mode": pro,
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scan_duration_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        "health_score": score,
        "health_grade": "Healthy" if score >= 85 else "Needs Tuning" if score >= 65 else "Critical Bloat",
        "penalties": penalties,
        "estimated_monthly_waste_usd": est_waste,
        "reclaimable_bytes": reclaimable_bytes,
        "reclaimable_human": _fmt_bytes(reclaimable_bytes),
        "parquet": parquet_stats,
        "lakehouse": lakehouse_meta if pro else {"locked_in_free_mode": True, **lakehouse_meta},
        "remediation": remediation,
    }


def scan_cloud_target(
    uri: str,
    pro: bool = True,
    anonymous: bool = False,
    fs_override: Optional[pafs.FileSystem] = None,
    root_override: Optional[str] = None,
) -> dict[str, Any]:
    """Scan a read-only s3://, r2://, or gs:// Parquet, Iceberg, or Delta prefix."""
    if fs_override is not None and root_override is not None:
        fs, fs_root, io_props = fs_override, root_override.rstrip("/"), {}
    else:
        fs, fs_root, io_props = open_cloud_fs(uri, anonymous=anonymous)

    all_files = _list_fs_files(fs, fs_root)
    return _scan_cloud_table_from_files(
        fs=fs,
        fs_root=fs_root,
        uri=uri,
        io_props=io_props,
        all_files=all_files,
        pro=pro,
        allow_nested_guard=True,
    )


def sweep_cloud_warehouse(
    uri: str,
    pro: bool = True,
    anonymous: bool = False,
    fs_override: Optional[pafs.FileSystem] = None,
    root_override: Optional[str] = None,
) -> dict[str, Any]:
    """Discover and audit all Parquet, Iceberg, and Delta tables under a cloud warehouse prefix."""
    t0 = time.perf_counter()
    scheme, _, _ = parse_cloud_uri(uri)
    if fs_override is not None and root_override is not None:
        fs, fs_root, io_props = fs_override, root_override.rstrip("/"), {}
    else:
        fs, fs_root, io_props = open_cloud_fs(uri, anonymous=anonymous)

    all_files = _list_fs_files(fs, fs_root)
    discovered = discover_cloud_tables(fs_root, all_files, uri)
    results: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []

    for tbl in discovered:
        try:
            res = _scan_cloud_table_from_files(
                fs=fs,
                fs_root=tbl["fs_root"],
                uri=tbl["uri"],
                io_props=io_props,
                all_files=all_files,
                pro=pro,
                allow_nested_guard=False,
            )
            res["table_name"] = tbl["name"]
            results.append(res)
        except Exception as exc:
            errors.append({"table_name": tbl["name"], "path": tbl["uri"], "error": str(exc)})

    results.sort(key=lambda r: (r["health_score"], -r.get("reclaimable_bytes", 0), r["table_name"]))
    total_reclaimable = sum(r.get("reclaimable_bytes", 0) for r in results)
    total_waste = round(sum(float(r.get("estimated_monthly_waste_usd", 0.0) or 0.0) for r in results), 2)
    min_score = min((r["health_score"] for r in results), default=100)
    avg_score = round(sum(r["health_score"] for r in results) / len(results), 1) if results else 0.0

    return {
        "target": uri,
        "pro_mode": pro,
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sweep_duration_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        "table_count": len(results),
        "error_count": len(errors),
        "min_health_score": min_score,
        "avg_health_score": avg_score,
        "total_reclaimable_bytes": total_reclaimable,
        "total_reclaimable_human": _fmt_bytes(total_reclaimable),
        "total_estimated_monthly_waste_usd": total_waste,
        "tables": results,
        "errors": errors,
    }
