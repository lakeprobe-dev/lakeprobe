# Copyright (c) 2026 LakeProbe (https://lakeprobe.dev)
# Licensed under the LakeProbe Source-Available License v1.0 (see LICENSE).

"""Generate self-contained offline HTML Executive Health Report for LakeProbe."""

from __future__ import annotations

import html
from typing import Any

from .brand import BRAND_NAME, BRAND_DOMAIN, VERSION


def generate_html_report(scan: dict[str, Any]) -> str:
    """Return a zero-CDN, single-file offline HTML executive report."""
    score = scan["health_score"]
    score_color = "#10b981" if score >= 85 else "#f59e0b" if score >= 65 else "#ef4444"
    pq_s = scan["parquet"]
    lh = scan.get("lakehouse", {})
    dur_ms = scan.get("scan_duration_ms")
    dur_lbl = f" &bull; {dur_ms:.1f} ms" if isinstance(dur_ms, (int, float)) else ""
    est_waste = float(scan.get("estimated_monthly_waste_usd", 0.0) or 0.0)

    penalties_html = "".join(
        f"<tr><td><strong>{html.escape(p['category'])}</strong></td>"
        f"<td class='neg'>{p['points']}</td>"
        f"<td>{html.escape(p['detail'])}</td></tr>"
        for p in scan.get("penalties", [])
    ) or "<tr><td colspan='3'>No health penalties detected — table layout is clean.</td></tr>"

    buckets = pq_s.get("size_buckets", {})
    max_bucket = max(buckets.values()) if buckets and max(buckets.values()) > 0 else 1
    buckets_html = "".join(
        f"<div class='bar-row'><span class='bar-lbl'>{html.escape(k)}</span>"
        f"<div class='bar-track'><div class='bar-fill' style='width:{int(v / max_bucket * 100)}%'></div></div>"
        f"<span class='bar-val'>{v} files</span></div>"
        for k, v in buckets.items()
    )

    rg = pq_s.get("row_group_stats", {})
    codecs = pq_s.get("codecs", {})
    codecs_html = (
        ", ".join(f"<code>{html.escape(str(k))}</code>: {v}" for k, v in sorted(codecs.items()))
        or "—"
    )

    lh_items: list[tuple[str, str]] = []
    if lh.get("snapshot_count") is not None:
        lh_items.append(("Snapshots", str(lh["snapshot_count"])))
    if lh.get("current_version") is not None:
        lh_items.append(("Delta Version", f"v{lh['current_version']}"))
    if lh.get("ducklake_version"):
        lh_items.append(("DuckLake Version", str(lh["ducklake_version"])))
    if lh.get("active_data_files") is not None:
        lh_items.append(("Active Data Files", str(lh["active_data_files"])))
    del_cnt = lh.get("active_delete_files")
    if del_cnt is None:
        del_cnt = lh.get("deletion_vectors_count")
    if del_cnt is not None:
        lh_items.append(("Active Delete / DV Artifacts", str(del_cnt)))
    if lh.get("read_amplification_factor") is not None:
        lh_items.append(("File-Open Read Amplification", f"{lh['read_amplification_factor']}x"))

    lh_grid_html = ""
    if lh_items:
        cells = "".join(
            f"<div class='mini-kpi'><div class='lbl'>{html.escape(k)}</div>"
            f"<div class='val'>{html.escape(v)}</div></div>"
            for k, v in lh_items
        )
        lh_grid_html = f"<div class='mini-grid'>{cells}</div>"

    hist = lh.get("historical_snapshot_only_files", [])
    hist_rows = "".join(
        f"<tr><td><code>{html.escape(h['file'])}</code></td><td>{html.escape(h['size_human'])}</td></tr>"
        for h in hist[:50]
    )
    hist_table_html = ""
    if hist:
        hist_table_html = (
            f"<h3 style='margin-top:14px;'>Historical-Snapshot / Tombstoned Files Awaiting Cleanup ({len(hist)})</h3>"
            f"<table><thead><tr><th>Path</th><th>Size</th></tr></thead><tbody>{hist_rows}</tbody></table>"
        )

    lakehouse_section_html = ""
    if lh_grid_html or hist_table_html:
        lakehouse_section_html = (
            "<div class='card'>"
            "<h2>Lakehouse Metadata, Delete-Amp &amp; Snapshot Bloat</h2>"
            f"{lh_grid_html}{hist_table_html}"
            "</div>"
        )

    drift_rows = "".join(
        f"<tr><td><code>{html.escape(d['file'])}</code></td>"
        f"<td>{html.escape(', '.join(d['added_columns']) or '—')}</td>"
        f"<td>{html.escape(', '.join(d['missing_columns']) or '—')}</td>"
        f"<td>{html.escape('; '.join(m['column'] + ': ' + m['expected'] + ' -> ' + m['actual'] for m in d['type_mismatches']) or '—')}</td></tr>"
        for d in pq_s.get("drifting_files", [])
    ) or "<tr><td colspan='4'>All scanned files match the canonical schema.</td></tr>"

    orphans = lh.get("unreferenced_orphan_files", [])
    orphan_rows = "".join(
        f"<tr><td><code>{html.escape(o['file'])}</code></td><td>{html.escape(o['size_human'])}</td></tr>"
        for o in orphans[:100]
    ) or "<tr><td colspan='2'>Zero unreferenced orphan files detected.</td></tr>"

    remed_html = "".join(
        f"<div class='card'><h3>{html.escape(r['title'])}</h3>"
        f"<pre><code>{html.escape(r['code'])}</code></pre></div>"
        for r in scan.get("remediation", [])
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{html.escape(BRAND_NAME)} Health Report — {html.escape(scan['format'].upper())}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, sans-serif; background:#0b1120; color:#e2e8f0; margin:0; padding:32px; line-height:1.5; }}
  .wrap {{ max-width: 1040px; margin: 0 auto; }}
  .hdr {{ display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid #1e293b; padding-bottom:20px; margin-bottom:24px; gap:16px; flex-wrap:wrap; }}
  .badge {{ display:inline-block; background:#1e293b; color:#38bdf8; font-weight:700; padding:4px 10px; border-radius:6px; font-size:12px; text-transform:uppercase; }}
  .score-box {{ text-align:right; }}
  .score {{ font-size:44px; font-weight:800; color:{score_color}; line-height:1; }}
  .grid {{ display:grid; grid-template-columns: repeat(4, 1fr); gap:14px; margin-bottom:24px; }}
  .kpi {{ background:#111827; border:1px solid #1f2937; border-radius:10px; padding:14px; }}
  .kpi .lbl {{ color:#94a3b8; font-size:12px; text-transform:uppercase; }}
  .kpi .val {{ font-size:22px; font-weight:700; margin-top:4px; }}
  .mini-grid {{ display:grid; grid-template-columns: repeat(3, 1fr); gap:10px; margin-bottom:10px; }}
  .mini-kpi {{ background:#090f1d; border:1px solid #1e293b; border-radius:8px; padding:10px 12px; }}
  .mini-kpi .lbl {{ color:#94a3b8; font-size:11px; text-transform:uppercase; }}
  .mini-kpi .val {{ font-size:17px; font-weight:700; margin-top:2px; color:#f8fafc; }}
  .card {{ background:#111827; border:1px solid #1f2937; border-radius:10px; padding:18px; margin-bottom:18px; overflow-x:auto; }}
  h2 {{ font-size:16px; margin:0 0 12px 0; color:#f8fafc; }}
  h3 {{ font-size:14px; margin:0 0 8px 0; color:#93c5fd; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ text-align:left; padding:8px 10px; border-bottom:1px solid #1f2937; }}
  th {{ white-space:nowrap; word-break:normal; }}
  td {{ word-break:break-word; }}
  th {{ color:#94a3b8; font-weight:600; }}
  .neg {{ color:#f87171; font-weight:700; }}
  .bar-row {{ display:flex; align-items:center; gap:10px; margin-bottom:8px; font-size:13px; }}
  .bar-lbl {{ width:80px; color:#cbd5e1; }}
  .bar-track {{ flex:1; background:#1e293b; height:12px; border-radius:6px; overflow:hidden; }}
  .bar-fill {{ background:#38bdf8; height:100%; }}
  .bar-val {{ width:70px; text-align:right; color:#94a3b8; }}
  pre {{ background:#020617; border:1px solid #1e293b; padding:12px; border-radius:8px; overflow-x:auto; font-size:12px; color:#a7f3d0; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; overflow-wrap:anywhere; }}
  .ftr {{ color:#64748b; font-size:12px; margin-top:24px; text-align:center; }}
  @media (max-width:720px) {{ body {{ padding:14px; }} .grid, .mini-grid {{ grid-template-columns:1fr 1fr; }} }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div>
      <span class="badge">{html.escape(scan['format'])} X-Ray{dur_lbl}</span>
      <h1 style="margin:8px 0 4px 0; font-size:22px;">{html.escape(BRAND_NAME)} Executive Health Report</h1>
      <div style="color:#94a3b8; font-size:13px;">Target: <code>{html.escape(scan['target'])}</code> &bull; Scanned {html.escape(scan['scanned_at'])}</div>
    </div>
    <div class="score-box">
      <div class="score">{score}<span style="font-size:18px;color:#64748b">/100</span></div>
      <div style="color:{score_color}; font-weight:600; font-size:13px;">{html.escape(scan['health_grade'])} &bull; Est. ${est_waste:.2f}/mo waste</div>
    </div>
  </div>

  <div class="grid">
    <div class="kpi"><div class="lbl">Scanned Files</div><div class="val">{pq_s['scanned_files']} <span style="font-size:13px;color:#64748b">/ {pq_s['total_discovered_files']}</span></div></div>
    <div class="kpi"><div class="lbl">Total Size / Rows</div><div class="val">{html.escape(pq_s['total_human'])}</div><div style="font-size:12px;color:#94a3b8">{pq_s['total_rows']:,} rows</div></div>
    <div class="kpi"><div class="lbl">Small Files (&lt;16MB)</div><div class="val">{pq_s['small_file_pct']}%</div><div style="font-size:12px;color:#94a3b8">{pq_s['small_files_count']} files</div></div>
    <div class="kpi"><div class="lbl">Reclaimable / Orphans</div><div class="val">{html.escape(scan['reclaimable_human'])}</div><div style="font-size:12px;color:#94a3b8">{len(orphans)} unreferenced</div></div>
  </div>

  <div class="card">
    <h2>Health Score Deductions</h2>
    <table><thead><tr><th>Category</th><th>Impact</th><th>Detail</th></tr></thead><tbody>{penalties_html}</tbody></table>
  </div>

  {lakehouse_section_html}

  <div class="card">
    <h2>File Size Distribution &amp; Row-Group Health</h2>
    {buckets_html}
    <div style="margin-top:12px; padding-top:10px; border-top:1px solid #1f2937; font-size:13px; color:#cbd5e1;">
      <strong>Row Groups:</strong> {rg.get('total_row_groups', 0)} total &bull;
      {rg.get('tiny_row_groups_lt_50k', 0)} tiny (&lt;50K rows) &bull;
      median {rg.get('median_rows', 0):,} rows/RG
      <br/><strong>Column Codecs:</strong> {codecs_html}
    </div>
  </div>

  <div class="card">
    <h2>Cross-Partition Schema-Drift Matrix ({len(pq_s.get('drifting_files', []))} drifting files)</h2>
    <table><thead><tr><th>File</th><th>Added Columns</th><th>Missing Columns</th><th>Type Mismatches</th></tr></thead><tbody>{drift_rows}</tbody></table>
  </div>

  <div class="card">
    <h2>Unreferenced Orphan Files ({len(orphans)})</h2>
    <table><thead><tr><th>Path</th><th>Size</th></tr></thead><tbody>{orphan_rows}</tbody></table>
  </div>

  {remed_html}

  <div class="ftr">Generated 100% offline by {html.escape(BRAND_NAME)} v{html.escape(VERSION)} ({html.escape(BRAND_DOMAIN)}) — Zero cloud uploads.</div>
</div>
</body>
</html>"""


def generate_markdown_report(scan: dict[str, Any]) -> str:
    """Return a crisp GitHub-Flavored Markdown report for $GITHUB_STEP_SUMMARY or PR comments."""
    pq_s = scan["parquet"]
    lh = scan.get("lakehouse", {})
    orphans = lh.get("unreferenced_orphan_files", [])
    est = float(scan.get("estimated_monthly_waste_usd", 0.0) or 0.0)
    dur = scan.get("scan_duration_ms")
    dur_txt = f" in `{dur} ms`" if dur is not None else ""
    badge = "🟢" if scan["health_score"] >= 85 else "🟡" if scan["health_score"] >= 65 else "🔴"

    lines = [
        f"### {badge} {BRAND_NAME} `{scan['format'].upper()}` Health Report — **{scan['health_score']}/100** ({scan['health_grade']}){dur_txt}",
        "",
        f"- **Target:** `{scan['target']}`",
        f"- **Files:** `{pq_s['scanned_files']}/{pq_s['total_discovered_files']}` ({pq_s['total_human']}, `{pq_s['total_rows']:,}` rows, `{pq_s['small_file_pct']}%` `<16MB`)",
        f"- **Schema Drift:** `{len(pq_s['drifting_files'])}` drifting file(s) across `{pq_s['schema_variants_count']}` variant(s)",
        f"- **Orphans & Reclaimable:** `{len(orphans)}` unreferenced file(s) | `{scan['reclaimable_human']}` reclaimable | Est. `${est:.2f}/mo` waste",
    ]
    if scan.get("penalties"):
        lines.extend(["", "| Penalty Category | Impact | Detail |", "| :--- | :---: | :--- |"])
        for p in scan["penalties"]:
            detail = str(p["detail"]).replace("|", "\\|")
            lines.append(f"| {p['category']} | `{p['points']}` | {detail} |")
    if pq_s.get("truncated_by_free_limit"):
        lines.append(
            f"\n> **Free Lite Cap:** Scanned {pq_s['scanned_files']} of {pq_s['total_discovered_files']} files. "
            f"Unlock unlimited files, `s3://`/`r2://`/`gs://`, `--html`, and `--fail-below`: https://{BRAND_DOMAIN}/#pricing"
        )
    return "\n".join(lines)


def generate_sweep_markdown(sweep: dict[str, Any]) -> str:
    """Return a ranked Markdown scorecard across all tables in a warehouse sweep."""
    lines = [
        f"### {BRAND_NAME} Warehouse Sweep — **{sweep['table_count']} table(s)** in `{sweep['sweep_duration_ms']} ms`",
        "",
        f"- **Target:** `{sweep['target']}`",
        f"- **Min / Avg Health:** `{sweep['min_health_score']}/100` min | `{sweep['avg_health_score']}/100` avg",
        f"- **Total Reclaimable:** `{sweep['total_reclaimable_human']}` | **Est. Waste:** `${sweep['total_estimated_monthly_waste_usd']:.2f}/mo`",
        "",
        "| Table | Format | Health | Files | Drift | Orphans | Reclaimable | Est. Waste |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | ---: |",
    ]
    for r in sweep["tables"]:
        pq_s = r["parquet"]
        orphans = r.get("lakehouse", {}).get("unreferenced_orphan_files", [])
        est = float(r.get("estimated_monthly_waste_usd", 0.0) or 0.0)
        badge = "🟢" if r["health_score"] >= 85 else "🟡" if r["health_score"] >= 65 else "🔴"
        lines.append(
            f"| `{r['table_name']}` | `{r['format']}` | {badge} **{r['health_score']}/100** | "
            f"{pq_s['scanned_files']}/{pq_s['total_discovered_files']} | {len(pq_s['drifting_files'])} | "
            f"{len(orphans)} | {r['reclaimable_human']} | ${est:.2f}/mo |"
        )
    if sweep.get("errors"):
        lines.extend(["", "**Skipped / Errors:**"])
        for e in sweep["errors"]:
            lines.append(f"- `{e['table_name']}`: {e['error']}")
    return "\n".join(lines)


def generate_sweep_html_report(sweep: dict[str, Any]) -> str:
    """Return a zero-CDN, single-file offline Executive Warehouse Scorecard HTML report."""
    min_score = int(sweep.get("min_health_score", 0))
    avg_score = float(sweep.get("avg_health_score", 0.0))
    min_color = "#10b981" if min_score >= 85 else "#f59e0b" if min_score >= 65 else "#ef4444"
    dur_ms = sweep.get("sweep_duration_ms")
    dur_lbl = f" &bull; {dur_ms:.1f} ms" if isinstance(dur_ms, (int, float)) else ""
    total_waste = float(sweep.get("total_estimated_monthly_waste_usd", 0.0) or 0.0)

    table_rows_html = []
    remediation_cards = []
    for r in sweep.get("tables", []):
        pq_s = r.get("parquet", {})
        lh = r.get("lakehouse", {})
        orphans = lh.get("unreferenced_orphan_files", [])
        sc = int(r.get("health_score", 0))
        sc_color = "#34d399" if sc >= 85 else "#fbbf24" if sc >= 65 else "#fb7185"
        amp = float(lh.get("read_amplification_factor", 1.0) or 1.0)
        est = float(r.get("estimated_monthly_waste_usd", 0.0) or 0.0)
        top_pen = r["penalties"][0]["category"] if r.get("penalties") else "Clean"
        table_rows_html.append(
            f"<tr>"
            f"<td><code>{html.escape(str(r.get('table_name', r.get('target', ''))))}</code></td>"
            f"<td><span class='fmt'>{html.escape(str(r.get('format', '')).upper())}</span></td>"
            f"<td><strong style='color:{sc_color};'>{sc}/100</strong></td>"
            f"<td>{pq_s.get('scanned_files', 0)}/{pq_s.get('total_discovered_files', 0)}</td>"
            f"<td>{pq_s.get('small_file_pct', 0.0)}%</td>"
            f"<td>{len(pq_s.get('drifting_files', []))}</td>"
            f"<td>{len(orphans)}</td>"
            f"<td>{amp:.1f}x</td>"
            f"<td>{html.escape(str(r.get('reclaimable_human', '0 B')))}</td>"
            f"<td>${est:.2f}/mo</td>"
            f"<td>{html.escape(top_pen)}</td>"
            f"</tr>"
        )
        if sc < 85 or r.get("reclaimable_bytes", 0) > 0:
            rems = r.get("remediation", [])
            if rems:
                first_rem = rems[0]
                remediation_cards.append(
                    f"<div class='card'>"
                    f"<div style='display:flex;justify-content:space-between;align-items:center;gap:8px;'>"
                    f"<h3><code>{html.escape(str(r.get('table_name', '')))}</code> &mdash; {html.escape(first_rem['title'])}</h3>"
                    f"<span style='color:{sc_color};font-weight:700;font-size:13px;'>{sc}/100</span>"
                    f"</div>"
                    f"<pre><code>{html.escape(first_rem['code'])}</code></pre>"
                    f"</div>"
                )

    rows_joined = "".join(table_rows_html) or "<tr><td colspan='11'>No tables discovered.</td></tr>"
    rems_joined = "".join(remediation_cards)

    errors_html = ""
    if sweep.get("errors"):
        err_items = "".join(
            f"<li><code>{html.escape(str(e.get('table_name', '')))}</code>: {html.escape(str(e.get('error', '')))}</li>"
            for e in sweep["errors"]
        )
        errors_html = f"<div class='card'><h2>Skipped / Errors ({len(sweep['errors'])})</h2><ul>{err_items}</ul></div>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{html.escape(BRAND_NAME)} Warehouse Scorecard &mdash; {sweep.get('table_count', 0)} Tables</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, sans-serif; background:#0b1120; color:#e2e8f0; margin:0; padding:32px; line-height:1.5; }}
  .wrap {{ max-width: 1180px; margin: 0 auto; }}
  .hdr {{ display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid #1e293b; padding-bottom:20px; margin-bottom:24px; gap:16px; flex-wrap:wrap; }}
  .badge {{ display:inline-block; background:#1e293b; color:#38bdf8; font-weight:700; padding:4px 10px; border-radius:6px; font-size:12px; text-transform:uppercase; }}
  .fmt {{ display:inline-block; background:#0c4a6e; color:#7dd3fc; font-weight:700; padding:2px 7px; border-radius:999px; font-size:11px; }}
  .score-box {{ text-align:right; }}
  .score {{ font-size:42px; font-weight:800; color:{min_color}; line-height:1; }}
  .grid {{ display:grid; grid-template-columns: repeat(4, 1fr); gap:14px; margin-bottom:24px; }}
  .kpi {{ background:#111827; border:1px solid #1f2937; border-radius:10px; padding:14px; }}
  .kpi .lbl {{ color:#94a3b8; font-size:12px; text-transform:uppercase; }}
  .kpi .val {{ font-size:22px; font-weight:700; margin-top:4px; }}
  .card {{ background:#111827; border:1px solid #1f2937; border-radius:10px; padding:18px; margin-bottom:18px; overflow-x:auto; }}
  h2 {{ font-size:16px; margin:0 0 12px 0; color:#f8fafc; }}
  h3 {{ font-size:14px; margin:0 0 8px 0; color:#93c5fd; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ text-align:left; padding:8px 10px; border-bottom:1px solid #1f2937; white-space:nowrap; }}
  th {{ color:#94a3b8; font-weight:600; font-size:12px; text-transform:uppercase; }}
  pre {{ background:#020617; border:1px solid #1e293b; padding:12px; border-radius:8px; overflow-x:auto; font-size:12px; color:#a7f3d0; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; overflow-wrap:anywhere; }}
  .ftr {{ color:#64748b; font-size:12px; margin-top:24px; text-align:center; }}
  @media (max-width:760px) {{ .grid {{ grid-template-columns:1fr 1fr; }} }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div>
      <span class="badge">Warehouse Sweep{dur_lbl}</span>
      <h1 style="margin:8px 0 4px 0; font-size:22px;">{html.escape(BRAND_NAME)} Executive Warehouse Scorecard</h1>
      <div style="color:#94a3b8; font-size:13px;">Target: <code>{html.escape(str(sweep.get('target', '')))}</code> &bull; Scanned {html.escape(str(sweep.get('scanned_at', '')))}</div>
    </div>
    <div class="score-box">
      <div class="score">{min_score}<span style="font-size:18px;color:#64748b">/100 min</span></div>
      <div style="color:#cbd5e1; font-weight:600; font-size:13px;">Avg {avg_score:.1f}/100 &bull; Est. ${total_waste:.2f}/mo waste</div>
    </div>
  </div>

  <div class="grid">
    <div class="kpi"><div class="lbl">Tables Audited</div><div class="val">{sweep.get('table_count', 0)}</div><div style="font-size:12px;color:#94a3b8">{sweep.get('error_count', 0)} errors</div></div>
    <div class="kpi"><div class="lbl">Min / Avg Score</div><div class="val">{min_score} / {avg_score:.1f}</div><div style="font-size:12px;color:#94a3b8">Worst-first ranked</div></div>
    <div class="kpi"><div class="lbl">Total Reclaimable</div><div class="val">{html.escape(str(sweep.get('total_reclaimable_human', '0 B')))}</div><div style="font-size:12px;color:#94a3b8">Orphans + stale history</div></div>
    <div class="kpi"><div class="lbl">Est. Monthly Waste</div><div class="val">${total_waste:.2f}/mo</div><div style="font-size:12px;color:#94a3b8">S3 LIST/GET + bloat</div></div>
  </div>

  <div class="card">
    <h2>Ranked Warehouse Scorecard ({sweep.get('table_count', 0)} Tables)</h2>
    <table>
      <thead>
        <tr>
          <th>Table</th><th>Format</th><th>Health</th><th>Files</th><th>&lt;16MB</th>
          <th>Drift</th><th>Orphans</th><th>Read Amp</th><th>Reclaimable</th><th>Est. Waste</th><th>Primary Issue</th>
        </tr>
      </thead>
      <tbody>{rows_joined}</tbody>
    </table>
  </div>

  {rems_joined}
  {errors_html}

  <div class="ftr">Generated 100% offline by {html.escape(BRAND_NAME)} v{html.escape(VERSION)} ({html.escape(BRAND_DOMAIN)}) &mdash; Zero cloud uploads.</div>
</div>
</body>
</html>"""


def generate_diff_markdown(diff: dict[str, Any]) -> str:
    """Return a PR-ready GitHub-Flavored Markdown regression diff summary."""
    reg = bool(diff.get("regression_detected"))
    badge = "🔴 REGRESSION DETECTED" if reg else "🟢 NO REGRESSION"
    sd = int(diff.get("score_delta", 0))
    sd_str = f"+{sd}" if sd > 0 else str(sd)
    wd = float(diff.get("waste_delta_usd", 0.0))
    wd_str = f"+${wd:.2f}" if wd > 0 else f"-${abs(wd):.2f}" if wd < 0 else "$0.00"
    fd = int(diff.get("files_delta", 0))
    fd_str = f"+{fd}" if fd > 0 else str(fd)

    lines = [
        f"### {badge} — {BRAND_NAME} Table Health Diff",
        "",
        f"- **Baseline:** `{diff.get('baseline_target', '')}` (`{diff.get('baseline_format', '').upper()}`)",
        f"- **Current:** `{diff.get('current_target', '')}` (`{diff.get('current_format', '').upper()}`)",
        "",
        "| Metric | Baseline | Current | Delta |",
        "| :--- | ---: | ---: | ---: |",
        f"| **Health Score** | `{diff['score_before']}/100` | `{diff['score_after']}/100` | `{sd_str}` |",
        f"| **Files** | `{diff['files_before']}` | `{diff['files_after']}` | `{fd_str}` |",
        f"| **Drifting Files** | `{diff['drifting_files_before']}` | `{diff['drifting_files_after']}` | `{len(diff['new_drifting_files']):+d}` new |",
        f"| **Orphan Files** | `{diff['orphans_before']}` | `{diff['orphans_after']}` | `{len(diff['new_orphans']):+d}` new |",
        f"| **Read Amplification** | `{diff['read_amp_before']}x` | `{diff['read_amp_after']}x` | `{diff['read_amp_delta']:+.2f}x` |",
        f"| **Reclaimable / Waste** | `${diff['waste_before_usd']:.2f}/mo` | `${diff['waste_after_usd']:.2f}/mo` | `{wd_str}/mo` (`{diff['reclaimable_delta_human']}`) |",
    ]
    if diff.get("regression_reasons"):
        lines.extend(["", "**Regressions Flagged:**"])
        for r in diff["regression_reasons"]:
            lines.append(f"- {r}")

    if diff.get("new_drifting_files"):
        lines.extend(["", "**New Drifting Files:**"])
        for fn in diff["new_drifting_files"][:10]:
            lines.append(f"- `{fn}`")

    if diff.get("new_orphans"):
        lines.extend(["", "**New Unreferenced Orphan Files:**"])
        for fn in diff["new_orphans"][:10]:
            lines.append(f"- `{fn}`")

    csd = diff.get("canonical_schema_diff", {})
    if any(csd.get(k) for k in ("added_columns", "removed_columns", "type_changes", "nullability_changes")):
        lines.extend(["", "**Canonical Schema Changes:**"])
        if csd.get("added_columns"):
            lines.append(f"- Added columns: `{', '.join(csd['added_columns'])}`")
        if csd.get("removed_columns"):
            lines.append(f"- Removed columns: `{', '.join(csd['removed_columns'])}`")
        for tc in csd.get("type_changes", []):
            lines.append(f"- Type changed `{tc['column']}`: `{tc['before']}` -> `{tc['after']}`")
        for nc in csd.get("nullability_changes", []):
            lines.append(f"- Nullability changed `{nc['column']}`: `{nc['before']}` -> `{nc['after']}`")
    return "\n".join(lines)
