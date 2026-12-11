# Copyright (c) 2026 LakeProbe (https://lakeprobe.dev)
# Licensed under the LakeProbe Source-Available License v1.0 (see LICENSE).

"""Health-score, schema-drift, and orphan regression diffing for LakeProbe."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .cloud import is_cloud_uri
from .engine import _fmt_bytes, scan_target


def _load_or_scan(ref: str, pro: bool = True, anonymous: bool = False) -> tuple[dict[str, Any], str]:
    """Load a saved LakeProbe JSON report or run a live scan on local/cloud target."""
    raw = str(ref).strip()
    if not is_cloud_uri(raw):
        p = Path(raw).expanduser()
        if p.is_file() and p.suffix.lower() == ".json":
            data = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or "health_score" not in data or "parquet" not in data:
                raise ValueError(
                    f"JSON file {p} is not a single-table LakeProbe scan report "
                    "(expected 'health_score' and 'parquet' keys)."
                )
            return data, str(p.resolve())
    scan = scan_target(raw, pro=pro, anonymous=anonymous)
    return scan, str(scan.get("target", raw))


def _canonical_col_map(scan: dict[str, Any]) -> dict[str, dict[str, Any]]:
    pq_s = scan.get("parquet", {})
    cols = pq_s.get("canonical_schema") or []
    return {str(c["name"]): c for c in cols if isinstance(c, dict) and "name" in c}


def diff_scans(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Compare two LakeProbe scan payloads and flag regressions."""
    b_pq = baseline.get("parquet", {})
    c_pq = current.get("parquet", {})
    b_lh = baseline.get("lakehouse", {})
    c_lh = current.get("lakehouse", {})

    score_before = int(baseline.get("health_score", 0))
    score_after = int(current.get("health_score", 0))
    score_delta = score_after - score_before

    waste_before = round(float(baseline.get("estimated_monthly_waste_usd", 0.0) or 0.0), 2)
    waste_after = round(float(current.get("estimated_monthly_waste_usd", 0.0) or 0.0), 2)
    waste_delta = round(waste_after - waste_before, 2)

    rec_before = int(baseline.get("reclaimable_bytes", 0) or 0)
    rec_after = int(current.get("reclaimable_bytes", 0) or 0)
    rec_delta = rec_after - rec_before

    files_before = int(b_pq.get("total_discovered_files", 0) or 0)
    files_after = int(c_pq.get("total_discovered_files", 0) or 0)
    files_delta = files_after - files_before

    rows_before = int(b_pq.get("total_rows", 0) or 0)
    rows_after = int(c_pq.get("total_rows", 0) or 0)
    rows_delta = rows_after - rows_before

    small_before = float(b_pq.get("small_file_pct", 0.0) or 0.0)
    small_after = float(c_pq.get("small_file_pct", 0.0) or 0.0)
    small_delta = round(small_after - small_before, 1)

    amp_before = float(b_lh.get("read_amplification_factor", 1.0) or 1.0)
    amp_after = float(c_lh.get("read_amplification_factor", 1.0) or 1.0)
    amp_delta = round(amp_after - amp_before, 2)

    b_drift = {str(d.get("file", "")) for d in b_pq.get("drifting_files", []) if d.get("file")}
    c_drift = {str(d.get("file", "")) for d in c_pq.get("drifting_files", []) if d.get("file")}
    new_drifting_files = sorted(c_drift - b_drift)
    resolved_drifting_files = sorted(b_drift - c_drift)

    b_orphans = {str(o.get("file", "")) for o in b_lh.get("unreferenced_orphan_files", []) if o.get("file")}
    c_orphans = {str(o.get("file", "")) for o in c_lh.get("unreferenced_orphan_files", []) if o.get("file")}
    new_orphans = sorted(c_orphans - b_orphans)
    resolved_orphans = sorted(b_orphans - c_orphans)

    # Canonical schema diff across baseline vs current
    b_cols = _canonical_col_map(baseline)
    c_cols = _canonical_col_map(current)
    added_columns = sorted(c for c in c_cols if c not in b_cols)
    removed_columns = sorted(c for c in b_cols if c not in c_cols)
    type_changes: list[dict[str, str]] = []
    nullability_changes: list[dict[str, Any]] = []
    for col in sorted(set(b_cols) & set(c_cols)):
        if b_cols[col].get("type") != c_cols[col].get("type"):
            type_changes.append(
                {
                    "column": col,
                    "before": str(b_cols[col].get("type", "")),
                    "after": str(c_cols[col].get("type", "")),
                }
            )
        elif b_cols[col].get("nullable") != c_cols[col].get("nullable"):
            nullability_changes.append(
                {
                    "column": col,
                    "before": bool(b_cols[col].get("nullable")),
                    "after": bool(c_cols[col].get("nullable")),
                }
            )

    regression_reasons: list[str] = []
    if score_delta < 0:
        regression_reasons.append(f"Health score dropped {score_before} -> {score_after} ({score_delta})")
    if new_drifting_files:
        regression_reasons.append(f"{len(new_drifting_files)} new schema-drifting file(s)")
    if new_orphans:
        regression_reasons.append(f"{len(new_orphans)} new unreferenced orphan file(s)")
    if amp_delta > 0:
        regression_reasons.append(f"Delete-file read amplification increased {amp_before}x -> {amp_after}x")
    if removed_columns:
        regression_reasons.append(f"{len(removed_columns)} canonical column(s) removed: {', '.join(removed_columns[:5])}")
    if type_changes:
        preview = "; ".join(f"{t['column']}: {t['before']}->{t['after']}" for t in type_changes[:4])
        regression_reasons.append(f"{len(type_changes)} canonical column type change(s): {preview}")

    sign_bytes = "+" if rec_delta > 0 else "-" if rec_delta < 0 else ""
    rec_delta_human = f"{sign_bytes}{_fmt_bytes(abs(rec_delta))}" if rec_delta != 0 else "0 B"

    return {
        "baseline_target": baseline.get("target", ""),
        "current_target": current.get("target", ""),
        "baseline_format": baseline.get("format", ""),
        "current_format": current.get("format", ""),
        "pro_mode": bool(baseline.get("pro_mode", False) and current.get("pro_mode", False)),
        "score_before": score_before,
        "score_after": score_after,
        "score_delta": score_delta,
        "waste_before_usd": waste_before,
        "waste_after_usd": waste_after,
        "waste_delta_usd": waste_delta,
        "reclaimable_before_bytes": rec_before,
        "reclaimable_after_bytes": rec_after,
        "reclaimable_delta_bytes": rec_delta,
        "reclaimable_delta_human": rec_delta_human,
        "files_before": files_before,
        "files_after": files_after,
        "files_delta": files_delta,
        "rows_before": rows_before,
        "rows_after": rows_after,
        "rows_delta": rows_delta,
        "small_file_pct_before": small_before,
        "small_file_pct_after": small_after,
        "small_file_pct_delta": small_delta,
        "read_amp_before": amp_before,
        "read_amp_after": amp_after,
        "read_amp_delta": amp_delta,
        "drifting_files_before": len(b_drift),
        "drifting_files_after": len(c_drift),
        "new_drifting_files": new_drifting_files,
        "resolved_drifting_files": resolved_drifting_files,
        "orphans_before": len(b_orphans),
        "orphans_after": len(c_orphans),
        "new_orphans": new_orphans,
        "resolved_orphans": resolved_orphans,
        "canonical_schema_diff": {
            "added_columns": added_columns,
            "removed_columns": removed_columns,
            "type_changes": type_changes,
            "nullability_changes": nullability_changes,
        },
        "regression_detected": len(regression_reasons) > 0,
        "regression_reasons": regression_reasons,
    }


def diff_targets(
    baseline_ref: str,
    current_ref: str,
    pro: bool = True,
    anonymous: bool = False,
) -> dict[str, Any]:
    """Compare two targets (JSON scan snapshots and/or live local/cloud paths)."""
    b_scan, b_lbl = _load_or_scan(baseline_ref, pro=pro, anonymous=anonymous)
    c_scan, c_lbl = _load_or_scan(current_ref, pro=pro, anonymous=anonymous)
    out = diff_scans(b_scan, c_scan)
    out["baseline_ref"] = b_lbl
    out["current_ref"] = c_lbl
    return out
