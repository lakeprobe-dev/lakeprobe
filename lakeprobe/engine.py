# Copyright (c) 2026 LakeProbe (https://lakeprobe.dev)
# Licensed under the LakeProbe Source-Available License v1.0 (see LICENSE).

"""Core multi-file Parquet, Apache Iceberg, Delta Lake, and DuckLake forensic X-ray engine."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import statistics
import time
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import duckdb
import pyarrow.parquet as pq

from .brand import FREE_FILE_LIMIT
from .cloud import is_cloud_uri, scan_cloud_target, sweep_cloud_warehouse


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


def _normalize_path(p: str) -> str:
    if p.startswith("file://"):
        p = p[7:]
    try:
        return str(Path(p).resolve())
    except OSError:
        return str(p)


def detect_format(target: str | Path) -> str:
    """Auto-detect table/folder format: ducklake | iceberg | delta | parquet."""
    p = Path(target).expanduser().resolve()
    if p.is_file():
        if p.suffix.lower() in {".ducklake", ".db", ".sqlite"}:
            return "ducklake"
        if p.suffix.lower() == ".parquet":
            return "parquet"
        if p.name.endswith(".metadata.json"):
            return "iceberg"
        raise ValueError(f"Unsupported file type: {p}")

    if not p.exists():
        raise FileNotFoundError(f"Target path does not exist: {p}")

    # Check DuckLake catalog file inside directory
    for cand in sorted(p.iterdir()):
        if cand.is_file() and cand.suffix.lower() == ".ducklake":
            return "ducklake"

    # Check Iceberg metadata directory
    meta_dir = p / "metadata"
    if meta_dir.is_dir() and any(meta_dir.glob("*.metadata.json")):
        return "iceberg"

    # Check Delta Lake _delta_log directory
    delta_dir = p / "_delta_log"
    if delta_dir.is_dir() and (
        any(delta_dir.glob("*.json")) or any(delta_dir.glob("*.checkpoint.parquet"))
    ):
        return "delta"

    # Check if this is a parent warehouse directory containing nested Iceberg/Delta/DuckLake tables
    nested_lh = [t for t in _discover_lakehouse_tables(p) if Path(t["path"]) != p]
    if nested_lh:
        preview = ", ".join(f"{t['name']} ({t['format']})" for t in nested_lh[:4])
        if len(nested_lh) > 4:
            preview += f", +{len(nested_lh) - 4} more"
        raise ValueError(
            f"Multiple lakehouse table roots detected under {p}: {preview}. "
            f"Run 'lakeprobe sweep {p}' to audit all tables, or scan a specific table folder."
        )

    # Fallback: Parquet directory
    if any(p.rglob("*.parquet")):
        return "parquet"

    raise ValueError(f"No Parquet, Iceberg, Delta Lake, or DuckLake files found under {p}")


def _is_lakehouse_dir(d: Path) -> Optional[str]:
    for cand in sorted(d.iterdir()):
        if cand.is_file() and cand.suffix.lower() == ".ducklake":
            return "ducklake"
    meta_dir = d / "metadata"
    if meta_dir.is_dir() and any(meta_dir.glob("*.metadata.json")):
        return "iceberg"
    delta_dir = d / "_delta_log"
    if delta_dir.is_dir() and (
        any(delta_dir.glob("*.json")) or any(delta_dir.glob("*.checkpoint.parquet"))
    ):
        return "delta"
    return None


def _discover_lakehouse_tables(root: Path) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    for dirpath, dirnames, _ in os.walk(root):
        d = Path(dirpath)
        dirnames[:] = sorted(n for n in dirnames if not n.startswith(".") and n != "__pycache__")
        fmt = _is_lakehouse_dir(d)
        if fmt:
            rel = "." if d == root else str(d.relative_to(root))
            found.append({"name": d.name if d == root else rel, "path": str(d), "format": fmt})
            dirnames[:] = []
    return found


def discover_tables(target: str | Path) -> list[dict[str, str]]:
    """Discover all Parquet, Iceberg, Delta, and DuckLake table roots under a local directory."""
    p = Path(target).expanduser().resolve()
    if not p.exists():
        raise FileNotFoundError(f"Target path does not exist: {p}")
    if p.is_file():
        return [{"name": p.name, "path": str(p), "format": detect_format(p)}]

    top_fmt = _is_lakehouse_dir(p)
    if top_fmt:
        return [{"name": p.name, "path": str(p), "format": top_fmt}]

    lh_tables = _discover_lakehouse_tables(p)
    lh_roots = {Path(t["path"]).resolve() for t in lh_tables}

    def _contains_lh(d: Path) -> bool:
        return any(r == d or d in r.parents for r in lh_roots)

    pq_tables: list[dict[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(p):
        d = Path(dirpath).resolve()
        if d in lh_roots:
            dirnames[:] = []
            continue
        dirnames[:] = sorted(
            n for n in dirnames
            if not n.startswith(".") and n != "__pycache__" and (d / n).resolve() not in lh_roots
        )
        has_direct_pq = any(fn.endswith(".parquet") for fn in filenames)
        if has_direct_pq:
            rel = p.name if d == p else str(d.relative_to(p))
            pq_tables.append({"name": rel, "path": str(d), "format": "parquet"})
            dirnames[:] = []
            continue
        # If no lakehouse tables exist anywhere in this subtree, treat Hive/date-partitioned parents as one Parquet table
        if d != p and not _contains_lh(d):
            child_dirs = [n for n in dirnames]
            looks_partitioned = bool(child_dirs) and all(
                ("=" in n or (n.isdigit() and len(n) in {2, 4})) for n in child_dirs
            )
            if looks_partitioned and any(d.rglob("*.parquet")):
                pq_tables.append({"name": str(d.relative_to(p)), "path": str(d), "format": "parquet"})
                dirnames[:] = []

    tables = sorted(lh_tables + pq_tables, key=lambda x: x["name"])
    if not tables:
        raise ValueError(f"No Parquet, Iceberg, Delta Lake, or DuckLake tables found under {p}")
    return tables


def _list_parquet_files(root: Path, exclude_dirs: set[str] | None = None) -> list[Path]:
    if root.is_file() and root.suffix.lower() == ".parquet":
        return [root]
    excl = exclude_dirs or set()
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in excl and not d.startswith("."))
        for fn in sorted(filenames):
            if fn.endswith(".parquet"):
                files.append(Path(dirpath) / fn)
    return files


def _scan_parquet_files(
    files: list[Path],
    base_dir: Path,
    limit: Optional[int] = None,
) -> dict[str, Any]:
    """Read Parquet footers ONLY (zero data scan) across files."""
    total_discovered = len(files)
    truncated = False
    scan_list = files
    if limit is not None and total_discovered > limit:
        scan_list = files[:limit]
        truncated = True

    file_records: list[dict[str, Any]] = []
    schema_signatures: Counter[str] = Counter()
    schemas_by_sig: dict[str, list[dict[str, Any]]] = {}
    codec_counts: Counter[str] = Counter()
    size_buckets = {"<1 MB": 0, "1–16 MB": 0, "16–128 MB": 0, ">128 MB": 0}
    rg_row_counts: list[int] = []

    total_bytes = 0
    total_uncompressed = 0
    total_rows = 0
    total_row_groups = 0
    unreadable_files: list[dict[str, str]] = []

    duck_con = duckdb.connect()
    try:
        for fpath in scan_list:
            try:
                rel = str(fpath.relative_to(base_dir)) if fpath != base_dir else fpath.name
            except ValueError:
                rel = str(fpath)

            # Pre-check via DuckDB to avoid PyArrow C++ SIGABRT on malformed Geometry/Geography stats
            use_duckdb_fallback = False
            duck_schema_rows: list[tuple[Any, ...]] = []
            try:
                duck_schema_rows = duck_con.execute(
                    "SELECT name, type, repetition_type, logical_type, num_children FROM parquet_schema(?)",
                    [str(fpath)],
                ).fetchall()
                for _cname, ctype, _rep, ltype, _nchild in duck_schema_rows:
                    lt = str(ltype or "")
                    if (lt.startswith("Geometry") or lt.startswith("Geography")) and str(ctype or "") != "BYTE_ARRAY":
                        use_duckdb_fallback = True
                        break
            except Exception:
                duck_schema_rows = []

            try:
                st_size = fpath.stat().st_size
                if use_duckdb_fallback:
                    fm = duck_con.execute(
                        "SELECT num_rows, num_row_groups FROM parquet_file_metadata(?)",
                        [str(fpath)],
                    ).fetchone()
                    md_rows = duck_con.execute(
                        "SELECT row_group_id, row_group_num_rows, compression, total_uncompressed_size FROM parquet_metadata(?)",
                        [str(fpath)],
                    ).fetchall()
                    f_num_rows = int(fm[0] or 0) if fm else 0
                    f_num_rgs = int(fm[1] or 0) if fm else 0
                    rg_seen: dict[int, int] = {}
                    file_uncomp = 0
                    file_codecs: set[str] = set()
                    for rg_id, rg_rows, comp, uncomp_sz in md_rows:
                        rg_seen[int(rg_id)] = int(rg_rows or 0)
                        file_uncomp += int(uncomp_sz or 0)
                        codec = str(comp or "UNKNOWN")
                        file_codecs.add(codec)
                        codec_counts[codec] += 1
                    for _rg_id in sorted(rg_seen):
                        rg_row_counts.append(rg_seen[_rg_id])
                    cols_list = [
                        {
                            "name": str(r[0]),
                            "type": str(r[3] or r[1] or "unknown").lower(),
                            "nullable": str(r[2] or "").upper() != "REQUIRED",
                        }
                        for r in duck_schema_rows[1:]
                        if r[0] is not None
                    ]
                else:
                    pf = pq.ParquetFile(fpath)
                    meta = pf.metadata
                    arrow_schema = pf.schema_arrow
                    f_num_rows = meta.num_rows
                    f_num_rgs = meta.num_row_groups
                    file_uncomp = 0
                    file_codecs = set()
                    for rg_idx in range(meta.num_row_groups):
                        rg = meta.row_group(rg_idx)
                        rg_row_counts.append(rg.num_rows)
                        file_uncomp += rg.total_byte_size
                        for col_idx in range(rg.num_columns):
                            codec = str(rg.column(col_idx).compression)
                            file_codecs.add(codec)
                            codec_counts[codec] += 1
                    cols_list = [
                        {
                            "name": field.name,
                            "type": str(field.type),
                            "nullable": bool(field.nullable),
                        }
                        for field in arrow_schema
                    ]
            except Exception as exc:
                unreadable_files.append({"file": rel, "error": str(exc)})
                continue

            total_bytes += st_size
            if st_size < 1 * BYTES_PER_MB:
                size_buckets["<1 MB"] += 1
            elif st_size < 16 * BYTES_PER_MB:
                size_buckets["1–16 MB"] += 1
            elif st_size <= 128 * BYTES_PER_MB:
                size_buckets["16–128 MB"] += 1
            else:
                size_buckets[">128 MB"] += 1

            total_uncompressed += file_uncomp
            total_rows += f_num_rows
            total_row_groups += f_num_rgs
            sig = json.dumps(cols_list, sort_keys=True)
            schema_signatures[sig] += 1
            schemas_by_sig[sig] = cols_list

            file_records.append(
                {
                    "file": rel,
                    "abs_path": _normalize_path(str(fpath)),
                    "size_bytes": st_size,
                    "size_human": _fmt_bytes(st_size),
                    "uncompressed_bytes": file_uncomp,
                    "num_rows": f_num_rows,
                    "num_row_groups": f_num_rgs,
                    "codecs": sorted(file_codecs),
                    "schema_sig": sig,
                    "columns": cols_list,
                }
            )
    finally:
        duck_con.close()

    # Cross-Partition Schema-Drift Matrix
    canonical_schema: list[dict[str, Any]] = []
    canonical_sig = ""
    drifting_files: list[dict[str, Any]] = []
    column_matrix: list[dict[str, Any]] = []

    if schema_signatures:
        canonical_sig, _ = schema_signatures.most_common(1)[0]
        canonical_schema = schemas_by_sig[canonical_sig]
        base_map = {c["name"]: c for c in canonical_schema}

        col_types_seen: dict[str, Counter[str]] = defaultdict(Counter)
        col_null_seen: dict[str, Counter[bool]] = defaultdict(Counter)
        col_presence: Counter[str] = Counter()

        for rec in file_records:
            fmap = {c["name"]: c for c in rec["columns"]}
            for cname, cinfo in fmap.items():
                col_types_seen[cname][cinfo["type"]] += 1
                col_null_seen[cname][cinfo["nullable"]] += 1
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

    small_files = size_buckets["<1 MB"] + size_buckets["1–16 MB"]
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

    comp_ratio = (
        round(total_uncompressed / total_bytes, 2) if total_bytes > 0 else 1.0
    )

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


def _read_iceberg_metadata_json(meta_path: Path) -> tuple[dict[str, Any], Optional[Path]]:
    """Read plain or gzip-compressed Iceberg *.metadata.json; return (dict, temp_plain_path_if_gz)."""
    import gzip
    import tempfile

    raw_bytes = meta_path.read_bytes()
    if raw_bytes.startswith(b"\x1f\x8b"):
        raw_bytes = gzip.decompress(raw_bytes)
        tmp = tempfile.NamedTemporaryFile(suffix=".metadata.json", delete=False)
        tmp.write(raw_bytes)
        tmp.close()
        return json.loads(raw_bytes.decode("utf-8")), Path(tmp.name)
    return json.loads(raw_bytes.decode("utf-8")), None


class _RelocatedLocalFileIO:
    """Proxy PyIceberg FileIO that resolves moved local metadata/data paths relative to table root."""

    def __init__(self, inner: Any, root: Path, meta_dir: Path) -> None:
        self._inner = inner
        self._root = root
        self._meta_dir = meta_dir

    def new_input(self, location: str) -> Any:
        raw = location[7:] if location.startswith("file://") else location
        lp = Path(raw)
        if not lp.exists():
            meta_cand = self._meta_dir / lp.name
            if meta_cand.exists():
                location = str(meta_cand)
            else:
                data_cand = self._root / "data" / lp.name
                if data_cand.exists():
                    location = str(data_cand)
        return self._inner.new_input(location)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def _resolve_iceberg_local_path(file_path: str, root: Path, disk_map: dict[str, Path]) -> str:
    norm = _normalize_path(file_path)
    if norm in disk_map:
        return norm
    raw = file_path[7:] if file_path.startswith("file://") else file_path
    parts = Path(raw).parts
    if "data" in parts:
        idx = len(parts) - 1 - parts[::-1].index("data")
        rel_cand = root.joinpath(*parts[idx:])
        rel_norm = _normalize_path(str(rel_cand))
        if rel_norm in disk_map:
            return rel_norm
    name_matches = [k for k, p in disk_map.items() if p.name == Path(raw).name]
    if len(name_matches) == 1:
        return name_matches[0]
    return norm


def _inspect_iceberg(root: Path) -> dict[str, Any]:
    """Inspect Apache Iceberg metadata.json, Avro manifests, delete files & orphans."""
    from pyiceberg.table import StaticTable

    meta_dir = root / "metadata"
    meta_files = sorted(meta_dir.glob("*.metadata.json"))
    if not meta_files:
        raise FileNotFoundError(f"No *.metadata.json found in {meta_dir}")

    # Pick latest versioned metadata file (v2.metadata.json or 00001-xxx.metadata.json)
    def _meta_sort_key(p: Path) -> tuple[int, float, str]:
        m = re.match(r"v?(\d+)", p.stem)
        ver = int(m.group(1)) if m else -1
        return (ver, p.stat().st_mtime, p.name)

    latest_meta = max(meta_files, key=_meta_sort_key)
    raw_meta, tmp_meta_path = _read_iceberg_metadata_json(latest_meta)
    try:
        meta_load_path = tmp_meta_path or latest_meta
        try:
            st = StaticTable.from_metadata(str(meta_load_path))
        except Exception as exc:
            raise ValueError(f"Invalid Iceberg metadata in {latest_meta.name}: {exc}") from exc
    finally:
        if tmp_meta_path and tmp_meta_path.exists():
            try:
                tmp_meta_path.unlink()
            except OSError:
                pass

    rio = _RelocatedLocalFileIO(st.io, root=root, meta_dir=meta_dir)
    disk_parquets = _list_parquet_files(root, exclude_dirs={"metadata"})
    disk_map = {_normalize_path(str(p)): p for p in disk_parquets}

    snapshots_summary: list[dict[str, Any]] = []
    for snap in raw_meta.get("snapshots", []):
        ts_ms = snap.get("timestamp-ms", 0)
        ts_iso = (
            datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc).strftime(
                "%Y-%m-%d %H:%M:%SZ"
            )
            if ts_ms
            else ""
        )
        summary = snap.get("summary", {})
        snapshots_summary.append(
            {
                "snapshot_id": str(snap.get("snapshot-id")),
                "parent_id": str(snap.get("parent-snapshot-id"))
                if snap.get("parent-snapshot-id")
                else None,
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

    current_snap = st.current_snapshot()
    if current_snap is not None:
        try:
            for mf in current_snap.manifests(rio):
                for entry in mf.fetch_manifest_entry(rio, discard_deleted=True):
                    df = entry.data_file
                    norm = _resolve_iceberg_local_path(df.file_path, root, disk_map)
                    if int(df.content) == 0:
                        current_data_paths.add(norm)
                    else:
                        current_delete_paths.add(norm)
                        delete_file_details.append(
                            {
                                "file": norm,
                                "content_type": "POSITION_DELETES"
                                if int(df.content) == 1
                                else "EQUALITY_DELETES",
                                "record_count": df.record_count,
                                "file_size_bytes": df.file_size_in_bytes,
                            }
                        )
        except Exception:
            pass

    for snap in st.metadata.snapshots:
        try:
            for mf in snap.manifests(rio):
                for entry in mf.fetch_manifest_entry(rio, discard_deleted=True):
                    all_snapshot_paths.add(
                        _resolve_iceberg_local_path(entry.data_file.file_path, root, disk_map)
                    )
        except Exception:
            continue

    unreferenced_orphans: list[dict[str, Any]] = []
    historical_only: list[dict[str, Any]] = []
    current_all = current_data_paths | current_delete_paths

    for norm_p, path_obj in sorted(disk_map.items()):
        sz = path_obj.stat().st_size
        try:
            rel = str(path_obj.relative_to(root))
        except ValueError:
            rel = str(path_obj)
        if norm_p not in all_snapshot_paths:
            unreferenced_orphans.append(
                {"file": rel, "size_bytes": sz, "size_human": _fmt_bytes(sz)}
            )
        elif norm_p not in current_all:
            historical_only.append(
                {"file": rel, "size_bytes": sz, "size_human": _fmt_bytes(sz)}
            )

    orphan_bytes = sum(x["size_bytes"] for x in unreferenced_orphans)
    historical_bytes = sum(x["size_bytes"] for x in historical_only)
    active_data_cnt = len(current_data_paths)
    active_del_cnt = len(current_delete_paths)
    read_amp = round(
        (active_data_cnt + active_del_cnt) / max(active_data_cnt, 1), 2
    )

    return {
        "latest_metadata_file": latest_meta.name,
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


def _inspect_delta(root: Path) -> dict[str, Any]:
    """Inspect Delta Lake _delta_log commits, checkpoints, CDC files, tombstones, DVs & orphans."""
    from deltalake import DeltaTable

    delta_dir = root / "_delta_log"
    json_commits = sorted(delta_dir.glob("*.json"))
    checkpoints = sorted(delta_dir.glob("*.checkpoint.parquet"))

    active_uris: set[str] = set()
    history: list[dict[str, Any]] = []
    current_version: int = 0
    delta_kernel_warning: Optional[str] = None

    try:
        dt = DeltaTable(str(root))
        active_uris = {_normalize_path(u) for u in dt.file_uris()}
        history = dt.history(limit=30)
        current_version = dt.version()
    except Exception as exc:
        delta_kernel_warning = str(exc)

    removed_paths: set[str] = set()
    added_ever_paths: set[str] = set()
    cdc_paths: set[str] = set()
    fallback_active: set[str] = set()
    fallback_commits: list[dict[str, Any]] = []
    dv_count = 0

    # Parse .checkpoint.parquet files first (supports vacuumed JSON logs)
    for ckpt_path in checkpoints:
        try:
            tbl = pq.read_table(ckpt_path)
            col_names = set(tbl.column_names)
            if "add" in col_names:
                for item in tbl["add"].to_pylist():
                    if isinstance(item, dict) and item.get("path"):
                        p = _normalize_path(str(root / item["path"]))
                        added_ever_paths.add(p)
                        fallback_active.add(p)
                        if item.get("deletionVector"):
                            dv_count += 1
            if "remove" in col_names:
                for item in tbl["remove"].to_pylist():
                    if isinstance(item, dict) and item.get("path"):
                        p = _normalize_path(str(root / item["path"]))
                        removed_paths.add(p)
                        fallback_active.discard(p)
            if "cdc" in col_names:
                for item in tbl["cdc"].to_pylist():
                    if isinstance(item, dict) and item.get("path"):
                        cdc_paths.add(_normalize_path(str(root / item["path"])))
        except Exception:
            continue

    for jpath in json_commits:
        m = re.match(r"^(\d+)\.json$", jpath.name)
        ver = int(m.group(1)) if m else 0
        if delta_kernel_warning is not None:
            current_version = max(current_version, ver)
        op_info: dict[str, Any] = {}
        for line in jpath.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if "add" in obj and isinstance(obj["add"], dict) and obj["add"].get("path"):
                p = _normalize_path(str(root / obj["add"]["path"]))
                added_ever_paths.add(p)
                fallback_active.add(p)
                if obj["add"].get("deletionVector"):
                    dv_count += 1
            elif "remove" in obj and isinstance(obj["remove"], dict) and obj["remove"].get("path"):
                p = _normalize_path(str(root / obj["remove"]["path"]))
                removed_paths.add(p)
                fallback_active.discard(p)
            elif "cdc" in obj and isinstance(obj["cdc"], dict) and obj["cdc"].get("path"):
                cdc_paths.add(_normalize_path(str(root / obj["cdc"]["path"])))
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
            fallback_commits.append(op_info)

    if delta_kernel_warning is not None:
        active_uris = fallback_active

    # Check deletion vector .bin files on disk
    dv_bin_files = sorted(root.glob("deletion_vector_*.bin"))
    dv_total = max(dv_count, len(dv_bin_files))

    disk_parquets = _list_parquet_files(root, exclude_dirs={"_delta_log"})
    disk_map = {_normalize_path(str(p)): p for p in disk_parquets}

    tombstoned_on_disk: list[dict[str, Any]] = []
    unreferenced_orphans: list[dict[str, Any]] = []
    cdc_referenced_count = 0

    for norm_p, path_obj in sorted(disk_map.items()):
        if norm_p in active_uris:
            continue
        if norm_p in cdc_paths:
            cdc_referenced_count += 1
            continue
        sz = path_obj.stat().st_size
        try:
            rel = str(path_obj.relative_to(root))
        except ValueError:
            rel = str(path_obj)
        if (
            norm_p in removed_paths
            or norm_p in added_ever_paths
            or (checkpoints and rel.startswith("_change_data/"))
        ):
            tombstoned_on_disk.append(
                {"file": rel, "size_bytes": sz, "size_human": _fmt_bytes(sz)}
            )
        else:
            unreferenced_orphans.append(
                {"file": rel, "size_bytes": sz, "size_human": _fmt_bytes(sz)}
            )

    commits_summary = []
    if history:
        for h in history:
            ts_ms = h.get("timestamp", 0)
            ts_iso = (
                datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc).strftime(
                    "%Y-%m-%d %H:%M:%SZ"
                )
                if ts_ms
                else ""
            )
            commits_summary.append(
                {
                    "version": h.get("version"),
                    "timestamp": ts_iso,
                    "operation": h.get("operation"),
                    "operation_metrics": h.get("operationMetrics", {}),
                }
            )
    else:
        commits_summary = list(reversed(fallback_commits[-30:]))

    orphan_bytes = sum(x["size_bytes"] for x in unreferenced_orphans)
    tombstone_bytes = sum(x["size_bytes"] for x in tombstoned_on_disk)
    read_amp = round(
        (len(active_uris) + dv_total) / max(len(active_uris), 1), 2
    )

    out: dict[str, Any] = {
        "current_version": current_version,
        "commit_json_count": len(json_commits),
        "checkpoint_count": len(checkpoints),
        "commits": commits_summary,
        "active_data_files": len(active_uris),
        "cdc_files_count": cdc_referenced_count,
        "deletion_vectors_count": dv_total,
        "read_amplification_factor": read_amp,
        "historical_snapshot_only_files": tombstoned_on_disk,
        "historical_snapshot_only_bytes": tombstone_bytes,
        "unreferenced_orphan_files": unreferenced_orphans,
        "unreferenced_orphan_bytes": orphan_bytes,
    }
    if delta_kernel_warning:
        out["delta_kernel_warning"] = delta_kernel_warning
    return out


def _table_columns(conn: Any, table_name: str, is_sqlite: bool) -> set[str]:
    try:
        if is_sqlite:
            rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
            return {str(r[1]) for r in rows}
        rows = conn.execute(f"DESCRIBE {table_name}").fetchall()
        return {str(r[0]) for r in rows}
    except Exception:
        return set()


def _inspect_ducklake(target: Path) -> tuple[dict[str, Any], list[Path], Path]:
    """Inspect DuckLake catalog (v0.1–v1.1, DuckDB or SQLite backend) and resolve data Parquet files."""
    if target.is_dir():
        cands = sorted(target.glob("*.ducklake"))
        if not cands:
            raise FileNotFoundError(f"No .ducklake catalog file found in {target}")
        catalog_path = cands[0]
    else:
        catalog_path = target

    meta_kv: dict[str, str] = {}
    snapshots: list[dict[str, Any]] = []
    schemas_rows: list[tuple[Any, ...]] = []
    tables_rows: list[tuple[Any, ...]] = []
    data_rows: list[tuple[Any, ...]] = []
    delete_rows: list[tuple[Any, ...]] = []
    scheduled_deletions: list[tuple[Any, ...]] = []

    is_sqlite = False
    try:
        with open(catalog_path, "rb") as fh:
            is_sqlite = fh.read(16).startswith(b"SQLite format 3")
    except OSError:
        pass

    if is_sqlite:
        conn = sqlite3.connect(str(catalog_path))
    else:
        conn = duckdb.connect(str(catalog_path), read_only=True)

    try:
        if _table_columns(conn, "ducklake_metadata", is_sqlite):
            for k, v in conn.execute("SELECT key, value FROM ducklake_metadata").fetchall():
                meta_kv[str(k)] = str(v)

        if _table_columns(conn, "ducklake_snapshot", is_sqlite):
            for sid, stime, sver in conn.execute(
                "SELECT snapshot_id, CAST(snapshot_time AS VARCHAR), schema_version FROM ducklake_snapshot ORDER BY snapshot_id"
            ).fetchall():
                snapshots.append(
                    {"snapshot_id": sid, "timestamp": str(stime), "schema_version": sver}
                )

        scols = _table_columns(conn, "ducklake_schema", is_sqlite)
        if scols:
            sp_expr = "path" if "path" in scols else "''"
            srel_expr = "path_is_relative" if "path_is_relative" in scols else "1"
            schemas_rows = conn.execute(
                f"SELECT schema_id, schema_name, {sp_expr}, {srel_expr} FROM ducklake_schema"
            ).fetchall()

        tcols = _table_columns(conn, "ducklake_table", is_sqlite)
        if tcols:
            tp_expr = "path" if "path" in tcols else "''"
            trel_expr = "path_is_relative" if "path_is_relative" in tcols else "1"
            end_expr = "end_snapshot" if "end_snapshot" in tcols else "NULL"
            tables_rows = conn.execute(
                f"SELECT table_id, schema_id, table_name, {tp_expr}, {trel_expr}, {end_expr} FROM ducklake_table"
            ).fetchall()

        dfcols = _table_columns(conn, "ducklake_data_file", is_sqlite)
        if dfcols:
            df_rel = "path_is_relative" if "path_is_relative" in dfcols else "1"
            df_rc = "record_count" if "record_count" in dfcols else "0"
            df_sz = "file_size_bytes" if "file_size_bytes" in dfcols else "0"
            df_end = "end_snapshot" if "end_snapshot" in dfcols else "NULL"
            data_rows = conn.execute(
                f"SELECT data_file_id, table_id, path, {df_rel}, {df_rc}, {df_sz}, {df_end} FROM ducklake_data_file"
            ).fetchall()

        dlcols = _table_columns(conn, "ducklake_delete_file", is_sqlite)
        if dlcols:
            dl_rel = "path_is_relative" if "path_is_relative" in dlcols else "1"
            dl_cnt = "delete_count" if "delete_count" in dlcols else "0"
            dl_sz = "file_size_bytes" if "file_size_bytes" in dlcols else "0"
            dl_end = "end_snapshot" if "end_snapshot" in dlcols else "NULL"
            delete_rows = conn.execute(
                f"SELECT delete_file_id, table_id, path, {dl_rel}, {dl_cnt}, {dl_sz}, {dl_end} FROM ducklake_delete_file"
            ).fetchall()

        sdcols = _table_columns(conn, "ducklake_files_scheduled_for_deletion", is_sqlite)
        if sdcols:
            scheduled_deletions = conn.execute(
                "SELECT data_file_id, path FROM ducklake_files_scheduled_for_deletion"
            ).fetchall()
    finally:
        conn.close()

    data_root_str = meta_kv.get("data_path") or str(catalog_path.parent)
    data_root = Path(data_root_str)
    if not data_root.is_absolute():
        data_root = (catalog_path.parent / data_root).resolve()

    data_path_missing = False
    if not data_root.exists():
        stem_dir = catalog_path.parent / catalog_path.stem
        if stem_dir.is_dir():
            data_root = stem_dir.resolve()
        else:
            data_path_missing = True

    schema_base_map: dict[int, Path] = {}
    for sid, _sname, spath, srel in schemas_rows:
        sp = str(spath or "")
        schema_base_map[sid] = (data_root / sp) if (srel or srel is None) else Path(sp)

    table_base_map: dict[int, Path] = {}
    tables_info: list[dict[str, Any]] = []
    for tid, sid, tname, tpath, trel, end_snap in tables_rows:
        sbase = schema_base_map.get(sid, data_root)
        tp = str(tpath or "")
        table_base_map[tid] = (sbase / tp) if (trel or trel is None) else Path(tp)
        if end_snap is None:
            tables_info.append({"table_id": tid, "table_name": tname, "path": tp})

    active_norm: set[str] = set()
    all_tracked_norm: set[str] = set()
    active_data_cnt = 0
    active_del_cnt = 0

    for _, tid, rel_p, is_rel, _cnt, _sz, end_snap in data_rows:
        tbase = table_base_map.get(tid, data_root)
        resolved = (tbase / str(rel_p)) if (is_rel or is_rel is None) else Path(str(rel_p))
        norm = _normalize_path(str(resolved))
        all_tracked_norm.add(norm)
        if end_snap is None:
            active_norm.add(norm)
            active_data_cnt += 1

    for _, tid, rel_p, is_rel, _cnt, _sz, end_snap in delete_rows:
        tbase = table_base_map.get(tid, data_root)
        resolved = (tbase / str(rel_p)) if (is_rel or is_rel is None) else Path(str(rel_p))
        norm = _normalize_path(str(resolved))
        all_tracked_norm.add(norm)
        if end_snap is None:
            active_norm.add(norm)
            active_del_cnt += 1

    disk_parquets = [] if data_path_missing else _list_parquet_files(data_root)
    unreferenced_orphans: list[dict[str, Any]] = []
    historical_only: list[dict[str, Any]] = []
    for p in disk_parquets:
        np = _normalize_path(str(p))
        sz = p.stat().st_size
        try:
            rel = str(p.relative_to(data_root))
        except ValueError:
            rel = str(p)
        if np not in all_tracked_norm:
            unreferenced_orphans.append({"file": rel, "size_bytes": sz, "size_human": _fmt_bytes(sz)})
        elif np not in active_norm:
            historical_only.append({"file": rel, "size_bytes": sz, "size_human": _fmt_bytes(sz)})

    orphan_bytes = sum(x["size_bytes"] for x in unreferenced_orphans)
    historical_bytes = sum(x["size_bytes"] for x in historical_only)
    read_amp = round((active_data_cnt + active_del_cnt) / max(active_data_cnt, 1), 2)

    meta_summary = {
        "ducklake_version": meta_kv.get("version", "unknown"),
        "created_by": meta_kv.get("created_by", ""),
        "data_path": str(data_root),
        "data_path_missing": data_path_missing,
        "snapshot_count": len(snapshots),
        "snapshots": snapshots[-20:],
        "tables": tables_info,
        "active_data_files": active_data_cnt,
        "active_delete_files": active_del_cnt,
        "scheduled_for_deletion_count": len(scheduled_deletions),
        "read_amplification_factor": read_amp,
        "unreferenced_orphan_files": unreferenced_orphans,
        "unreferenced_orphan_bytes": orphan_bytes,
        "historical_snapshot_only_files": historical_only,
        "historical_snapshot_only_bytes": historical_bytes,
    }
    return meta_summary, disk_parquets, data_root


def _compute_health_score(
    parquet_stats: dict[str, Any],
    lakehouse_meta: dict[str, Any],
    fmt: str,
) -> tuple[int, list[dict[str, Any]], float]:
    """Compute 0-100 Health Score, itemized deductions, and estimated monthly waste ($)."""
    score = 100
    penalties: list[dict[str, Any]] = []

    scanned = parquet_stats["scanned_files"]
    small_pct = parquet_stats["small_file_pct"]
    if scanned >= 3 and small_pct > 20.0:
        pts = min(30, int(round((small_pct - 10.0) * 0.35)))
        if pts > 0:
            score -= pts
            penalties.append(
                {
                    "category": "Small-File Bloat",
                    "points": -pts,
                    "detail": f"{parquet_stats['small_files_count']}/{scanned} files ({small_pct}%) are under 16 MB.",
                }
            )

    drifting = len(parquet_stats["drifting_files"])
    if drifting > 0:
        pts = min(25, 8 + drifting * 2)
        score -= pts
        penalties.append(
            {
                "category": "Cross-Partition Schema Drift",
                "points": -pts,
                "detail": f"{drifting} file(s) diverge from canonical schema ({parquet_stats['schema_variants_count']} schema variants).",
            }
        )

    rg_stats = parquet_stats["row_group_stats"]
    total_rg = rg_stats["total_row_groups"]
    tiny_rg = rg_stats["tiny_row_groups_lt_50k"]
    if total_rg >= 4 and tiny_rg / max(total_rg, 1) > 0.5 and parquet_stats["total_rows"] > 10_000:
        pts = 10
        score -= pts
        penalties.append(
            {
                "category": "Tiny Row-Group Skew",
                "points": -pts,
                "detail": f"{tiny_rg}/{total_rg} row groups have <50K rows (median {rg_stats['median_rows']:,} rows).",
            }
        )

    uncompressed_cnt = parquet_stats["codecs"].get("UNCOMPRESSED", 0)
    if uncompressed_cnt > 0:
        pts = 8
        score -= pts
        penalties.append(
            {
                "category": "Uncompressed Columns",
                "points": -pts,
                "detail": f"{uncompressed_cnt} column chunks use UNCOMPRESSED instead of ZSTD.",
            }
        )

    orphans = lakehouse_meta.get("unreferenced_orphan_files", [])
    if orphans:
        pts = min(20, 6 + len(orphans) * 3)
        score -= pts
        penalties.append(
            {
                "category": "Unreferenced Orphan Files",
                "points": -pts,
                "detail": f"{len(orphans)} file(s) ({_fmt_bytes(lakehouse_meta.get('unreferenced_orphan_bytes', 0))}) are unreferenced by active manifests.",
            }
        )

    hist = lakehouse_meta.get("historical_snapshot_only_files", [])
    if len(hist) >= 3:
        pts = min(10, 3 + len(hist))
        score -= pts
        penalties.append(
            {
                "category": "Reclaimable Stale/Tombstoned Files",
                "points": -pts,
                "detail": f"{len(hist)} stale file(s) ({_fmt_bytes(lakehouse_meta.get('historical_snapshot_only_bytes', 0))}) await snapshot expiration / VACUUM.",
            }
        )

    del_cnt = lakehouse_meta.get("active_delete_files", 0) or lakehouse_meta.get(
        "deletion_vectors_count", 0
    )
    if del_cnt > 0:
        amp = lakehouse_meta.get("read_amplification_factor", 1.0)
        pts = min(15, 5 + del_cnt * 2)
        score -= pts
        penalties.append(
            {
                "category": "Delete-File Read Amplification",
                "points": -pts,
                "detail": f"{del_cnt} active delete/DV artifact(s) causing ~{amp}x file-open read amplification.",
            }
        )

    unreadable = parquet_stats.get("unreadable_files", [])
    if unreadable:
        pts = min(15, 5 + len(unreadable) * 3)
        score -= pts
        penalties.append(
            {
                "category": "Corrupt / Unreadable Parquet Files",
                "points": -pts,
                "detail": f"{len(unreadable)} file(s) failed Parquet footer validation.",
            }
        )

    if lakehouse_meta.get("delta_kernel_warning"):
        pts = 10
        score -= pts
        penalties.append(
            {
                "category": "Delta Protocol / Log Integrity Warning",
                "points": -pts,
                "detail": str(lakehouse_meta["delta_kernel_warning"])[:180],
            }
        )

    # Transparent monthly waste estimate ($0.023/GB S3 Standard + $0.0004/1k GET requests @ 500 scans/mo)
    reclaim_bytes = lakehouse_meta.get("unreferenced_orphan_bytes", 0) + lakehouse_meta.get(
        "historical_snapshot_only_bytes", 0
    )
    storage_waste = (reclaim_bytes / BYTES_PER_GB) * 0.023
    extra_small_files = max(0, parquet_stats["small_files_count"] - 1)
    # 500 queries/mo * 3 metadata+footer GETs per small file
    get_waste = (extra_small_files * 3 * 500 / 1000.0) * 0.0004
    est_monthly_waste = round(storage_waste + get_waste, 2)

    return max(0, score), penalties, est_monthly_waste


def _build_remediation(
    fmt: str,
    target_path: str,
    parquet_stats: dict[str, Any],
    lakehouse_meta: dict[str, Any],
) -> list[dict[str, str]]:
    cmds: list[dict[str, str]] = []
    if fmt == "parquet":
        if parquet_stats["small_files_count"] > 0 or parquet_stats["drifting_files"]:
            cmds.append(
                {
                    "title": "Compact & Normalize Schema with DuckDB (128 MB target files, ZSTD)",
                    "language": "sql",
                    "code": (
                        f"COPY (\n"
                        f"  SELECT * FROM read_parquet('{target_path}/**/*.parquet', union_by_name=true)\n"
                        f") TO '{target_path}_compacted'\n"
                        f"(FORMAT PARQUET, COMPRESSION ZSTD, FILE_SIZE_BYTES '134217728', OVERWRITE_OR_IGNORE true);"
                    ),
                }
            )
    elif fmt == "iceberg":
        cmds.append(
            {
                "title": "Compact Data/Delete Files + Expire Snapshots + Purge Orphans (Spark / PyIceberg)",
                "language": "sql",
                "code": (
                    "-- 1. Rewrite small files & merge positional/equality deletes\n"
                    "CALL system.rewrite_data_files(table => 'db.table', options => map('target-file-size-bytes', '134217728'));\n"
                    "-- 2. Expire old snapshots (older than 7 days)\n"
                    "CALL system.expire_snapshots(table => 'db.table', older_than => TIMESTAMP '2026-12-02 00:00:00');\n"
                    "-- 3. Remove unreferenced orphan files\n"
                    "CALL system.remove_orphan_files(table => 'db.table', dry_run => true);"
                ),
            }
        )
    elif fmt == "delta":
        cmds.append(
            {
                "title": "Compact Small Files & VACUUM Tombstoned Files (delta-rs Python)",
                "language": "python",
                "code": (
                    "from deltalake import DeltaTable\n\n"
                    f"dt = DeltaTable({target_path!r})\n"
                    "dt.optimize.compact(target_size=134_217_728)  # 128 MB ZSTD targets\n"
                    "dt.vacuum(retention_hours=168, dry_run=True)  # verify before dry_run=False"
                ),
            }
        )
    elif fmt == "ducklake":
        cmds.append(
            {
                "title": "Merge Small Files & Expire Snapshots (DuckLake SQL)",
                "language": "sql",
                "code": (
                    f"ATTACH 'ducklake:{target_path}' AS dl;\n"
                    "CALL ducklake_merge_adjacent_files('dl');\n"
                    "CALL ducklake_expire_snapshots('dl', older_than => now() - INTERVAL '7 days');\n"
                    "CALL ducklake_cleanup_old_files('dl', cleanup_all => true);"
                ),
            }
        )

    if lakehouse_meta.get("unreferenced_orphan_files"):
        orphans_preview = "\n".join(
            f"# rm {x['file']}  ({x['size_human']})"
            for x in lakehouse_meta["unreferenced_orphan_files"][:10]
        )
        cmds.append(
            {
                "title": f"Dry-Run Audit of {len(lakehouse_meta['unreferenced_orphan_files'])} Unreferenced Orphan Files",
                "language": "bash",
                "code": orphans_preview,
            }
        )
    return cmds


def scan_target(target: str | Path, pro: bool = True, anonymous: bool = False) -> dict[str, Any]:
    """Run a complete offline or read-only cloud LakeProbe X-ray scan on Parquet, Iceberg, Delta, or DuckLake."""
    if is_cloud_uri(target):
        return scan_cloud_target(str(target), pro=pro, anonymous=anonymous)
    t0 = time.perf_counter()
    p = Path(target).expanduser().resolve()
    fmt = detect_format(p)
    lakehouse_meta: dict[str, Any] = {}

    if fmt == "iceberg":
        lakehouse_meta = _inspect_iceberg(p)
        files = _list_parquet_files(p, exclude_dirs={"metadata"})
        base_dir = p
    elif fmt == "delta":
        lakehouse_meta = _inspect_delta(p)
        files = _list_parquet_files(p, exclude_dirs={"_delta_log"})
        base_dir = p
    elif fmt == "ducklake":
        lakehouse_meta, files, base_dir = _inspect_ducklake(p)
    else:
        files = _list_parquet_files(p)
        base_dir = p.parent if p.is_file() else p

    limit = None if pro else FREE_FILE_LIMIT
    parquet_stats = _scan_parquet_files(files, base_dir=base_dir, limit=limit)
    score, penalties, est_waste = _compute_health_score(parquet_stats, lakehouse_meta, fmt)
    remediation = _build_remediation(fmt, str(p), parquet_stats, lakehouse_meta)

    reclaimable_bytes = lakehouse_meta.get(
        "unreferenced_orphan_bytes", 0
    ) + lakehouse_meta.get("historical_snapshot_only_bytes", 0)

    return {
        "target": str(p),
        "format": fmt,
        "pro_mode": pro,
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scan_duration_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        "health_score": score,
        "health_grade": (
            "Healthy" if score >= 85 else "Needs Tuning" if score >= 65 else "Critical Bloat"
        ),
        "penalties": penalties,
        "estimated_monthly_waste_usd": est_waste,
        "reclaimable_bytes": reclaimable_bytes,
        "reclaimable_human": _fmt_bytes(reclaimable_bytes),
        "parquet": parquet_stats,
        "lakehouse": lakehouse_meta if pro else {"locked_in_free_mode": True, **lakehouse_meta},
        "remediation": remediation,
    }


def sweep_warehouse(target: str | Path, pro: bool = True, anonymous: bool = False) -> dict[str, Any]:
    """Audit all discovered tables under a local or cloud warehouse prefix and rank worst-first."""
    if is_cloud_uri(target):
        return sweep_cloud_warehouse(str(target), pro=pro, anonymous=anonymous)
    t0 = time.perf_counter()
    p = Path(target).expanduser().resolve()
    discovered = discover_tables(p)
    results: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []

    for tbl in discovered:
        try:
            res = scan_target(tbl["path"], pro=pro)
            res["table_name"] = tbl["name"]
            results.append(res)
        except Exception as exc:
            errors.append({"table_name": tbl["name"], "path": tbl["path"], "error": str(exc)})

    results.sort(key=lambda r: (r["health_score"], -r.get("reclaimable_bytes", 0), r["table_name"]))
    total_reclaimable = sum(r.get("reclaimable_bytes", 0) for r in results)
    total_waste = round(sum(float(r.get("estimated_monthly_waste_usd", 0.0) or 0.0) for r in results), 2)
    min_score = min((r["health_score"] for r in results), default=100)
    avg_score = round(sum(r["health_score"] for r in results) / len(results), 1) if results else 0.0

    return {
        "target": str(p),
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
