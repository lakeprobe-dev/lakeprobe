# Copyright (c) 2026 LakeProbe (https://lakeprobe.dev)
# Licensed under the LakeProbe Source-Available License v1.0 (see LICENSE).

"""LakeProbe CLI entrypoint (scan, sweep, diff, ui, report, demo, license)."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import webbrowser
from pathlib import Path

import uvicorn

from .brand import BRAND_DOMAIN, BRAND_NAME, FREE_FILE_LIMIT, VERSION
from .diff import diff_targets
from .engine import scan_target, sweep_warehouse
from .fixtures import generate_demo_fixtures
from .license import resolve_license, save_license_token
from .report import (
    generate_diff_markdown,
    generate_html_report,
    generate_markdown_report,
    generate_sweep_html_report,
    generate_sweep_markdown,
)


def _print_summary(scan: dict) -> None:
    pq = scan["parquet"]
    lh = scan.get("lakehouse", {})
    print(f"\n[{BRAND_NAME} v{VERSION}] {scan['format'].upper()} X-Ray -> {scan['target']}")
    dur = scan.get("scan_duration_ms")
    dur_txt = f" in {dur} ms" if dur is not None else ""
    print(f"Health Score : {scan['health_score']}/100 ({scan['health_grade']}){dur_txt}")
    print(
        f"Files        : {pq['scanned_files']}/{pq['total_discovered_files']} "
        f"({pq['total_human']}, {pq['total_rows']:,} rows, {pq['small_file_pct']}% <16MB)"
    )
    print(f"Schema Drift : {len(pq['drifting_files'])} drifting file(s) across {pq['schema_variants_count']} variant(s)")
    orphans = lh.get("unreferenced_orphan_files", [])
    est = float(scan.get("estimated_monthly_waste_usd", 0.0) or 0.0)
    print(f"Orphans      : {len(orphans)} unreferenced file(s) | Reclaimable: {scan['reclaimable_human']} | Est. Waste: ${est:.2f}/mo")
    if scan["penalties"]:
        print("\nDeductions:")
        for p in scan["penalties"]:
            print(f"  [{p['points']:>3}] {p['category']}: {p['detail']}")
    if pq.get("truncated_by_free_limit"):
        print(
            f"\nLite Cap     : Scanned {pq['scanned_files']} of {pq['total_discovered_files']} discovered files "
            f"(Free Lite limit = {FREE_FILE_LIMIT})."
        )
        print(
            f"               Unlock unlimited files, s3:///r2:///gs://, HTML reports & CI gates "
            f"($59 one-time): https://{BRAND_DOMAIN}/#pricing"
        )


def _print_sweep_summary(sweep: dict) -> None:
    print(f"\n[{BRAND_NAME} v{VERSION}] Warehouse Sweep -> {sweep['target']}")
    print(
        f"Discovered   : {sweep['table_count']} table(s) audited in {sweep['sweep_duration_ms']} ms | "
        f"Min Score: {sweep['min_health_score']}/100 | Avg: {sweep['avg_health_score']}/100"
    )
    print(
        f"Reclaimable  : {sweep['total_reclaimable_human']} | "
        f"Est. Waste: ${sweep['total_estimated_monthly_waste_usd']:.2f}/mo"
    )
    print("")
    print(f"{'Table':<28} {'Format':<9} {'Score':>7} {'Files':>9} {'Drift':>6} {'Orphans':>8} {'Reclaimable':>12}")
    print("-" * 85)
    any_truncated = False
    for r in sweep["tables"]:
        pq = r["parquet"]
        orphans = r.get("lakehouse", {}).get("unreferenced_orphan_files", [])
        if pq.get("truncated_by_free_limit"):
            any_truncated = True
        name = r["table_name"][:27]
        files_s = f"{pq['scanned_files']}/{pq['total_discovered_files']}"
        print(
            f"{name:<28} {r['format']:<9} {r['health_score']:>3}/100 "
            f"{files_s:>9} {len(pq['drifting_files']):>6} {len(orphans):>8} {r['reclaimable_human']:>12}"
        )
    if sweep.get("errors"):
        print("\nErrors:")
        for e in sweep["errors"]:
            print(f"  - {e['table_name']}: {e['error']}")
    if any_truncated:
        print(
            f"\nLite Cap     : One or more tables exceeded Free Lite limit ({FREE_FILE_LIMIT} files). "
            f"Unlock unlimited & CI gates: https://{BRAND_DOMAIN}/#pricing"
        )


def _print_diff_summary(diff: dict) -> None:
    status = "REGRESSION DETECTED" if diff["regression_detected"] else "NO REGRESSION"
    sd = diff["score_delta"]
    sd_str = f"+{sd}" if sd > 0 else str(sd)
    print(f"\n[{BRAND_NAME} v{VERSION}] Table Health Diff -> {status}")
    print(f"Baseline     : {diff['baseline_target']} ({diff['score_before']}/100)")
    print(f"Current      : {diff['current_target']} ({diff['score_after']}/100, delta {sd_str})")
    print(
        f"Files        : {diff['files_before']} -> {diff['files_after']} ({diff['files_delta']:+d}) | "
        f"New Drift: {len(diff['new_drifting_files'])} | New Orphans: {len(diff['new_orphans'])}"
    )
    print(
        f"Read Amp     : {diff['read_amp_before']}x -> {diff['read_amp_after']}x | "
        f"Waste Delta: {diff['waste_delta_usd']:+.2f}/mo ({diff['reclaimable_delta_human']})"
    )
    if diff["regression_reasons"]:
        print("\nRegressions:")
        for r in diff["regression_reasons"]:
            print(f"  - {r}")


def _require_pro(feature_label: str) -> int:
    print(
        f"ERROR: {feature_label} requires a Pro license key ($59 one-time, 100% offline).\n"
        f"       Get a perpetual key at https://{BRAND_DOMAIN}/#pricing "
        f"then run: lakeprobe license --activate LP1...",
        file=sys.stderr,
    )
    return 3


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="lakeprobe",
        description=f"{BRAND_NAME} — 100% offline Parquet, Iceberg, Delta & DuckLake X-ray.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="Scan a local path or read-only s3://, r2://, gs:// Parquet, Iceberg, Delta, or DuckLake prefix")
    p_scan.add_argument("target", help="Folder, .parquet file, .ducklake catalog, or s3:// / r2:// / gs:// URI")
    p_scan.add_argument("--json", action="store_true", help="Output raw JSON report")
    p_scan.add_argument("--md", action="store_true", help="Output GitHub-Flavored Markdown summary (great for $GITHUB_STEP_SUMMARY)")
    p_scan.add_argument("--html", metavar="OUT.html", help="Export offline HTML Executive Report (Pro)")
    p_scan.add_argument("--fail-below", type=int, default=None, help="CI exit code 2 if score < N (Pro)")
    p_scan.add_argument("--anonymous", "--no-sign-request", action="store_true", help="Read public s3:// or gs:// prefixes without credentials")
    p_scan.add_argument("--license", default=None, help="Explicit LP1 license token")

    p_sweep = sub.add_parser("sweep", help="Discover and audit all Parquet, Iceberg, Delta, and DuckLake tables under a local or cloud warehouse")
    p_sweep.add_argument("target", help="Parent warehouse directory or s3://, r2://, gs:// prefix containing multiple tables")
    p_sweep.add_argument("--json", action="store_true", help="Output raw JSON sweep scorecard")
    p_sweep.add_argument("--md", action="store_true", help="Output Markdown scorecard table")
    p_sweep.add_argument("--html", metavar="OUT.html", help="Export offline HTML Executive Warehouse Scorecard (Pro)")
    p_sweep.add_argument("--fail-below", type=int, default=None, help="CI exit code 2 if any table scores < N (Pro)")
    p_sweep.add_argument("--anonymous", "--no-sign-request", action="store_true", help="Read public s3:// or gs:// prefixes without credentials")
    p_sweep.add_argument("--license", default=None, help="Explicit LP1 license token")

    p_diff = sub.add_parser("diff", help="Compare two LakeProbe JSON snapshots or live local/cloud table paths for health & schema regressions")
    p_diff.add_argument("baseline", help="Baseline .json report, local folder, or cloud URI")
    p_diff.add_argument("current", help="Current .json report, local folder, or cloud URI")
    p_diff.add_argument("--json", action="store_true", help="Output raw JSON diff")
    p_diff.add_argument("--md", action="store_true", help="Output PR-ready Markdown diff scorecard")
    p_diff.add_argument("--fail-on-regression", action="store_true", help="CI exit code 2 if score drops or new drift/orphans appear (Pro)")
    p_diff.add_argument("--anonymous", "--no-sign-request", action="store_true", help="Read public s3:// or gs:// prefixes without credentials")
    p_diff.add_argument("--license", default=None, help="Explicit LP1 license token")

    p_ui = sub.add_parser("ui", help="Launch 100% offline local web X-ray UI")
    p_ui.add_argument("--host", default="127.0.0.1")
    p_ui.add_argument("--port", type=int, default=8420)
    p_ui.add_argument("--no-browser", action="store_true")

    p_demo = sub.add_parser("demo", help="Generate broken synthetic lakehouse fixtures for testing")
    p_demo.add_argument("--dir", default=str(Path(tempfile.gettempdir()) / "lakeprobe_demos"))

    p_lic = sub.add_parser("license", help="Inspect or activate an offline Ed25519 LP1 license key")
    p_lic.add_argument("--activate", metavar="TOKEN", help="Save and verify LP1 license token locally")

    args = parser.parse_args(argv)

    if args.cmd == "demo":
        paths = generate_demo_fixtures(args.dir)
        print(json.dumps(paths, indent=2))
        return 0

    if args.cmd == "license":
        if args.activate:
            st = save_license_token(args.activate)
            print(json.dumps(st.__dict__, indent=2))
            return 0 if st.valid else 1
        st = resolve_license()
        print(json.dumps(st.__dict__, indent=2))
        return 0

    if args.cmd == "ui":
        url = f"http://{args.host}:{args.port}"
        print(f"Starting {BRAND_NAME} offline UI at {url} (Ctrl+C to stop)")
        if not args.no_browser:
            try:
                webbrowser.open(url)
            except Exception:
                pass
        uvicorn.run("lakeprobe.server:app", host=args.host, port=args.port, log_level="warning")
        return 0

    if args.cmd == "diff":
        lic = resolve_license(args.license)
        pro = lic.is_pro
        try:
            diff_res = diff_targets(args.baseline, args.current, pro=pro, anonymous=args.anonymous)
        except (FileNotFoundError, ValueError, OSError, json.JSONDecodeError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(diff_res, indent=2))
        elif args.md:
            print(generate_diff_markdown(diff_res))
        else:
            _print_diff_summary(diff_res)
        if args.fail_on_regression:
            if not pro:
                return _require_pro("--fail-on-regression CI gate")
            if diff_res["regression_detected"]:
                return 2
        return 0

    if args.cmd == "sweep":
        lic = resolve_license(args.license)
        pro = lic.is_pro
        try:
            sweep = sweep_warehouse(args.target, pro=pro, anonymous=args.anonymous)
        except (FileNotFoundError, ValueError, OSError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        if args.html:
            if not pro:
                return _require_pro("--html warehouse scorecard export")
            Path(args.html).write_text(generate_sweep_html_report(sweep), encoding="utf-8")
        if args.json:
            print(json.dumps(sweep, indent=2))
        elif args.md:
            print(generate_sweep_markdown(sweep))
        else:
            _print_sweep_summary(sweep)
        if args.fail_below is not None:
            if not pro:
                return _require_pro("--fail-below CI gate")
            if sweep["min_health_score"] < args.fail_below:
                return 2
        return 0

    if args.cmd == "scan":
        lic = resolve_license(args.license)
        pro = lic.is_pro
        try:
            result = scan_target(args.target, pro=pro, anonymous=args.anonymous)
        except (FileNotFoundError, ValueError, OSError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        if args.html:
            if not pro:
                return _require_pro("--html export")
            Path(args.html).write_text(generate_html_report(result), encoding="utf-8")
        if args.json:
            print(json.dumps(result, indent=2))
        elif args.md:
            print(generate_markdown_report(result))
        else:
            _print_summary(result)
        if args.fail_below is not None:
            if not pro:
                return _require_pro("--fail-below CI gate")
            if result["health_score"] < args.fail_below:
                return 2
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
