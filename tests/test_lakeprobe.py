# Copyright (c) 2026 LakeProbe (https://lakeprobe.dev)
# Licensed under the LakeProbe Source-Available License v1.0 (see LICENSE).

"""End-to-end tests for LakeProbe engine, cloud fs URIs, Ed25519 licensing, CLI, and FastAPI UI."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pyarrow.fs as pafs
import pytest
from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from lakeprobe.cli import main as cli_main
from lakeprobe.cloud import is_cloud_uri, parse_cloud_uri, scan_cloud_target
from lakeprobe.brand import VERSION
from lakeprobe.engine import detect_format, discover_tables, scan_target, sweep_warehouse
from lakeprobe.fixtures import generate_demo_fixtures
from lakeprobe.license import verify_license_token
from lakeprobe.server import app
import base64
from datetime import datetime, timedelta, timezone
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def generate_keypair() -> tuple[str, str]:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    return (
        _b64u(priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())),
        _b64u(pub.public_bytes(Encoding.Raw, PublicFormat.Raw)),
    )


def sign_license(priv_b64: str, email: str, tier: str = "solo", seats: int = 1, order_id: str = "ORD-001", expires_days: int | None = None, expires_at: str | None = None) -> str:
    pad = "=" * (-len(priv_b64) % 4)
    priv = Ed25519PrivateKey.from_private_bytes(base64.urlsafe_b64decode(priv_b64 + pad))
    payload = {
        "ver": 1,
        "tier": tier,
        "seats": seats,
        "email": email,
        "order_id": order_id,
        "issued_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if expires_at:
        payload["expires_at"] = expires_at
    elif expires_days is not None:
        payload["expires_at"] = (datetime.now(timezone.utc) + timedelta(days=expires_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload_b64 = _b64u(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = priv.sign(f"LP1.{payload_b64}".encode("utf-8"))
    return f"LP1.{payload_b64}.{_b64u(sig)}"


@pytest.fixture(scope="module")
def demo_paths(tmp_path_factory):
    root = tmp_path_factory.mktemp("lakeprobe_demos")
    return generate_demo_fixtures(root)


def test_ed25519_license_roundtrip_and_tamper():
    priv_b64, pub_b64 = generate_keypair()
    tok = sign_license(priv_b64, email="eng@acme.dev", tier="team", seats=5, order_id="POL-99")
    st = verify_license_token(tok, public_key_b64=pub_b64)
    assert st.valid is True
    assert st.is_pro is True
    assert st.tier == "team"
    assert st.seats == 5
    assert st.email == "eng@acme.dev"

    parts = tok.split(".")
    tampered = f"{parts[0]}.{parts[1]}A.{parts[2]}"
    bad = verify_license_token(tampered, public_key_b64=pub_b64)
    assert bad.valid is False
    assert bad.is_pro is False


def test_parquet_drift_and_free_limit(demo_paths):
    p = demo_paths["parquet"]
    assert detect_format(p) == "parquet"

    free_scan = scan_target(p, pro=False)
    assert free_scan["parquet"]["total_discovered_files"] == 30
    assert free_scan["parquet"]["scanned_files"] == 25
    assert free_scan["parquet"]["truncated_by_free_limit"] is True

    pro_scan = scan_target(p, pro=True)
    assert pro_scan["parquet"]["scanned_files"] == 30
    assert pro_scan["parquet"]["truncated_by_free_limit"] is False
    assert pro_scan["parquet"]["small_file_pct"] == 100.0
    assert len(pro_scan["parquet"]["drifting_files"]) == 2
    assert pro_scan["health_score"] < 70
    assert any(pen["category"] == "Cross-Partition Schema Drift" for pen in pro_scan["penalties"])


def test_iceberg_snapshots_and_orphans(demo_paths):
    p = demo_paths["iceberg"]
    assert detect_format(p) == "iceberg"
    res = scan_target(p, pro=True)
    lh = res["lakehouse"]
    assert lh["snapshot_count"] >= 7
    assert len(lh["unreferenced_orphan_files"]) == 2
    assert len(lh["historical_snapshot_only_files"]) >= 1
    assert res["reclaimable_bytes"] > 0


def test_delta_tombstones_and_orphans(demo_paths):
    p = demo_paths["delta"]
    assert detect_format(p) == "delta"
    res = scan_target(p, pro=True)
    lh = res["lakehouse"]
    assert lh["current_version"] == 3
    assert len(lh["unreferenced_orphan_files"]) == 1
    assert len(lh["historical_snapshot_only_files"]) >= 3


def test_ducklake_metadata_and_orphans(demo_paths):
    p = demo_paths["ducklake"]
    assert detect_format(p) == "ducklake"
    res = scan_target(p, pro=True)
    lh = res["lakehouse"]
    assert lh["ducklake_version"] in {"1.0", "1.1"}
    assert lh["snapshot_count"] >= 4
    assert len(lh["unreferenced_orphan_files"]) == 1


def test_cloud_uri_parsing_and_fs_scans(demo_paths, monkeypatch):
    assert is_cloud_uri("s3://acme-lake/prod/orders") is True
    assert is_cloud_uri("r2://lake-bucket/iceberg/events") is True
    assert is_cloud_uri("gs://gcp-lake/delta/tx") is True
    assert is_cloud_uri("/tmp/local_dir") is False

    assert parse_cloud_uri("s3://acme-lake/prod/orders/") == ("s3", "acme-lake", "prod/orders")
    assert parse_cloud_uri("r2://lake-bucket") == ("r2", "lake-bucket", "")
    assert parse_cloud_uri("gs://gcp-lake/v1/table") == ("gs", "gcp-lake", "v1/table")

    # Exercise full PyArrow FileSystem scan path offline using LocalFileSystem for Parquet, Delta & Iceberg
    lfs = pafs.LocalFileSystem()
    pq_res = scan_cloud_target(
        "s3://demo-bucket/parquet_drift",
        pro=True,
        fs_override=lfs,
        root_override=demo_paths["parquet"],
    )
    assert pq_res["format"] == "parquet"
    assert pq_res["parquet"]["scanned_files"] == 30
    assert len(pq_res["parquet"]["drifting_files"]) == 2

    delta_res = scan_cloud_target(
        "r2://demo-bucket/delta_table",
        pro=True,
        fs_override=lfs,
        root_override=demo_paths["delta"],
    )
    assert delta_res["format"] == "delta"
    assert delta_res["lakehouse"]["current_version"] == 3
    assert len(delta_res["lakehouse"]["unreferenced_orphan_files"]) == 1
    assert len(delta_res["lakehouse"]["historical_snapshot_only_files"]) >= 3

    ice_res = scan_cloud_target(
        "gs://demo-bucket/iceberg_table",
        pro=True,
        fs_override=lfs,
        root_override=demo_paths["iceberg"],
    )
    assert ice_res["format"] == "iceberg"
    assert ice_res["lakehouse"]["snapshot_count"] >= 7
    assert len(ice_res["lakehouse"]["unreferenced_orphan_files"]) == 2

    # Ensure server.py does not mangle cloud URIs via Path().resolve()
    called = {}
    def _fake_scan_target(target, pro=True, anonymous=False):
        called["target"] = target
        return ice_res

    monkeypatch.setattr("lakeprobe.server.scan_target", _fake_scan_target)
    client = TestClient(app)
    r = client.post("/api/scan", json={"path": "s3://acme-bucket/warehouse/orders"})
    assert r.status_code == 200
    assert called["target"] == "s3://acme-bucket/warehouse/orders"


def test_html_report_and_cli(demo_paths, tmp_path, monkeypatch, capsys):
    priv_b64, pub_b64 = generate_keypair()
    tok = sign_license(priv_b64, email="cli@acme.dev", tier="solo", seats=1, order_id="ORD-1")
    monkeypatch.setenv("LAKEPROBE_PUBLIC_KEY_B64", pub_b64)
    monkeypatch.setenv("LAKEPROBE_LICENSE", tok)

    html_out = tmp_path / "report.html"
    rc = cli_main(["scan", demo_paths["iceberg"], "--json", "--html", str(html_out), "--fail-below", "95"])
    assert rc == 2
    assert html_out.exists()
    html_text = html_out.read_text(encoding="utf-8")
    assert "LakeProbe Executive Health Report" in html_text
    assert "failed-writer-orphan-1.parquet" in html_text
    assert "Lakehouse Metadata, Delete-Amp" in html_text
    assert "File Size Distribution &amp; Row-Group Health" in html_text
    assert "Column Codecs:" in html_text

    captured = capsys.readouterr()
    parsed = json.loads(captured.out)
    assert parsed["format"] == "iceberg"
    assert parsed["scan_duration_ms"] >= 0


def test_fastapi_server_endpoints(demo_paths, monkeypatch):
    monkeypatch.setenv("LAKEPROBE_DEMO_DIR", str(Path(demo_paths["parquet"]).parent))
    client = TestClient(app)

    r_idx = client.get("/")
    assert r_idx.status_code == 200
    assert "LakeProbe" in r_idx.text

    r_st = client.get("/api/status")
    assert r_st.status_code == 200
    assert r_st.json()["brand"] == "LakeProbe"

    r_scan = client.post("/api/scan", json={"path": demo_paths["iceberg"], "pro_demo": True})
    assert r_scan.status_code == 200
    data = r_scan.json()
    assert data["format"] == "iceberg"
    assert len(data["lakehouse"]["unreferenced_orphan_files"]) == 2

    r_rep = client.get(f"/api/report?path={demo_paths['iceberg']}&pro_demo=true")
    assert r_rep.status_code == 200
    assert "Executive Health Report" in r_rep.text



def test_delta_cdc_not_flagged_as_orphan(tmp_path):
    """Delta _change_data/*.parquet referenced by 'cdc' actions must never be flagged as orphans."""
    import pyarrow as pa
    import pyarrow.parquet as pq

    tbl_dir = tmp_path / "delta_cdc"
    log_dir = tbl_dir / "_delta_log"
    cdc_dir = tbl_dir / "_change_data"
    log_dir.mkdir(parents=True)
    cdc_dir.mkdir(parents=True)

    t = pa.table({"id": pa.array([1, 2], type=pa.int64())})
    pq.write_table(t, tbl_dir / "part-000.parquet")
    pq.write_table(t, cdc_dir / "cdc-000.parquet")

    commit0 = "\n".join([
        json.dumps({"protocol": {"minReaderVersion": 1, "minWriterVersion": 2}}),
        json.dumps({
            "metaData": {
                "id": "11111111-1111-1111-1111-111111111111",
                "format": {"provider": "parquet", "options": {}},
                "schemaString": json.dumps({
                    "type": "struct",
                    "fields": [{"name": "id", "type": "long", "nullable": True, "metadata": {}}],
                }),
                "partitionColumns": [],
            }
        }),
        json.dumps({"add": {"path": "part-000.parquet", "partitionValues": {}, "size": 100, "modificationTime": 1, "dataChange": True}}),
        json.dumps({"cdc": {"path": "_change_data/cdc-000.parquet", "partitionValues": {}, "size": 100, "dataChange": False}}),
    ])
    (log_dir / "00000000000000000000.json").write_text(commit0, encoding="utf-8")

    res = scan_target(tbl_dir, pro=True)
    lh = res["lakehouse"]
    assert lh["cdc_files_count"] == 1
    assert lh["unreferenced_orphan_files"] == []

    # Cloud fs parity check
    cloud_res = scan_cloud_target(
        "s3://demo-bucket/delta_cdc",
        pro=True,
        fs_override=pafs.LocalFileSystem(),
        root_override=str(tbl_dir),
    )
    assert cloud_res["lakehouse"]["cdc_files_count"] == 1
    assert cloud_res["lakehouse"]["unreferenced_orphan_files"] == []


def test_delta_broken_protocol_fallback_and_ducklake_v01(tmp_path):
    """Broken Delta protocol actions and DuckLake v0.1 schemas (without path col) must not crash."""
    import sqlite3

    # 1. Broken Delta protocol (minReaderVersion=1 with readerFeatures)
    d_dir = tmp_path / "broken_delta"
    (d_dir / "_delta_log").mkdir(parents=True)
    import pyarrow as pa
    import pyarrow.parquet as pq
    pq.write_table(pa.table({"x": [1]}), d_dir / "part-0.parquet")
    (d_dir / "_delta_log" / "00000000000000000000.json").write_text(
        json.dumps({"protocol": {"minReaderVersion": 1, "minWriterVersion": 2, "readerFeatures": ["columnMapping"]}})
        + "\n"
        + json.dumps({"add": {"path": "part-0.parquet", "partitionValues": {}, "size": 100, "modificationTime": 1, "dataChange": True}}),
        encoding="utf-8",
    )
    d_res = scan_target(d_dir, pro=True)
    assert d_res["lakehouse"].get("delta_kernel_warning")
    assert d_res["lakehouse"]["active_data_files"] == 1

    # 2. DuckLake v0.1 SQLite-like minimal schema (no path/path_is_relative on ducklake_schema/table)
    dl_dir = tmp_path / "dl_v01"
    dl_dir.mkdir()
    cat = dl_dir / "v01.ducklake"
    con = sqlite3.connect(cat)
    con.executescript("""
        CREATE TABLE ducklake_metadata(key TEXT, value TEXT);
        INSERT INTO ducklake_metadata VALUES ('version', '0.1'), ('data_path', 'missing_files/');
        CREATE TABLE ducklake_snapshot(snapshot_id INT, snapshot_time TEXT, schema_version INT);
        INSERT INTO ducklake_snapshot VALUES (0, '2025-01-01', 0);
        CREATE TABLE ducklake_schema(schema_id INT, schema_name TEXT);
        INSERT INTO ducklake_schema VALUES (0, 'main');
        CREATE TABLE ducklake_table(table_id INT, schema_id INT, table_name TEXT);
        INSERT INTO ducklake_table VALUES (1, 0, 'events');
        CREATE TABLE ducklake_data_file(data_file_id INT, table_id INT, path TEXT);
        CREATE TABLE ducklake_delete_file(delete_file_id INT, table_id INT, path TEXT);
        CREATE TABLE ducklake_files_scheduled_for_deletion(data_file_id INT, path TEXT);
    """)
    con.close()
    dl_res = scan_target(cat, pro=True)
    assert dl_res["lakehouse"]["ducklake_version"] == "0.1"
    assert dl_res["lakehouse"]["data_path_missing"] is True


def test_corrupt_parquet_file_does_not_crash_scan(tmp_path):
    import pyarrow as pa
    import pyarrow.parquet as pq

    pq_dir = tmp_path / "mixed_pq"
    pq_dir.mkdir()
    pq.write_table(pa.table({"id": [1, 2, 3]}), pq_dir / "good.parquet")
    (pq_dir / "corrupt.parquet").write_bytes(b"NOT_A_VALID_PARQUET_FILE")

    res = scan_target(pq_dir, pro=True)
    assert res["parquet"]["scanned_files"] == 1
    assert len(res["parquet"]["unreadable_files"]) == 1
    assert res["parquet"]["unreadable_files"][0]["file"] == "corrupt.parquet"
    assert any(p["category"] == "Corrupt / Unreadable Parquet Files" for p in res["penalties"])


def test_cli_version_and_free_lite_upgrade_prompts(demo_paths, tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("LAKEPROBE_LICENSE", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))

    with pytest.raises(SystemExit) as exc_info:
        cli_main(["--version"])
    assert exc_info.value.code == 0
    ver_out = capsys.readouterr().out.strip()
    assert VERSION in ver_out

    rc = cli_main(["scan", demo_paths["parquet"]])
    assert rc == 0
    scan_out = capsys.readouterr().out
    assert "Lite Cap" in scan_out
    assert "https://lakeprobe.dev/#pricing" in scan_out

    rc_html = cli_main(["scan", demo_paths["parquet"], "--html", str(tmp_path / "nope.html")])
    assert rc_html == 3
    err_out = capsys.readouterr().err
    assert "https://lakeprobe.dev/#pricing" in err_out
    assert "lakeprobe license --activate" in err_out


def test_warehouse_discover_sweep_and_markdown_outputs(demo_paths, tmp_path, monkeypatch, capsys):
    demo_root = Path(demo_paths["parquet"]).parent

    # Scanning a parent warehouse dir with multiple lakehouse tables should guide user to 'sweep'
    with pytest.raises(ValueError, match="lakeprobe sweep"):
        detect_format(demo_root)

    tables = discover_tables(demo_root)
    fmts = {t["format"] for t in tables}
    assert fmts == {"parquet", "iceberg", "delta", "ducklake"}
    assert len(tables) == 4

    sweep = sweep_warehouse(demo_root, pro=True)
    assert sweep["table_count"] == 4
    assert sweep["error_count"] == 0
    scores = [t["health_score"] for t in sweep["tables"]]
    assert scores == sorted(scores)  # sorted worst-first

    # CLI sweep --md & scan --md & --fail-below CI gate
    priv_b64, pub_b64 = generate_keypair()
    tok = sign_license(priv_b64, email="ci@acme.dev", tier="team", seats=5, order_id="POL-SWEEP")
    monkeypatch.setenv("LAKEPROBE_LICENSE", tok)
    import lakeprobe.license as lic_mod
    monkeypatch.setattr(lic_mod, "DEFAULT_PUBLIC_KEY_B64", pub_b64)

    rc_md = cli_main(["scan", demo_paths["iceberg"], "--md"])
    assert rc_md == 0
    md_scan = capsys.readouterr().out
    assert "### " in md_scan and "ICEBERG" in md_scan

    rc_sw_md = cli_main(["sweep", str(demo_root), "--md"])
    assert rc_sw_md == 0
    md_sweep = capsys.readouterr().out
    assert "| Table | Format | Health |" in md_sweep
    assert "| `demo_ducklake_health` |" in md_sweep

    rc_gate = cli_main(["sweep", str(demo_root), "--fail-below", "95", "--json"])
    assert rc_gate == 2
    sw_json = json.loads(capsys.readouterr().out)
    assert sw_json["table_count"] == 4


def test_fastapi_ui_sweep_endpoint(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from lakeprobe.server import app

    monkeypatch.setenv("LAKEPROBE_DEMO_DIR", str(tmp_path / "demos"))
    client = TestClient(app)

    d_res = client.post("/api/demos")
    assert d_res.status_code == 200
    demo_root = d_res.json()["demo_root"]

    sw_res = client.post("/api/sweep", json={"path": demo_root, "pro_demo": True})
    assert sw_res.status_code == 200
    payload = sw_res.json()
    assert payload["table_count"] == 4
    assert payload["pro_mode"] is True
    scores = [t["health_score"] for t in payload["tables"]]
    assert scores == sorted(scores)

    bad_res = client.post("/api/sweep", json={"path": "s3:///missing-bucket", "pro_demo": False, "anonymous": True})
    assert bad_res.status_code == 400


def test_cloud_anonymous_env_and_region_resolution(monkeypatch):
    import pyarrow.fs as pafs
    from lakeprobe.cloud import open_cloud_fs

    monkeypatch.delenv("AWS_REGION", raising=False)
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
    monkeypatch.delenv("AWS_ENDPOINT_URL", raising=False)
    monkeypatch.setenv("AWS_NO_SIGN_REQUEST", "YES")
    monkeypatch.setattr(pafs, "resolve_s3_region", lambda bucket: "eu-west-1")

    fs, root, io_props = open_cloud_fs("s3://example-public-bucket/table/v1/")
    assert isinstance(fs, pafs.S3FileSystem)
    assert root == "example-public-bucket/table/v1"
    assert io_props.get("s3.region") == "eu-west-1"

def test_cloud_warehouse_sweep_gzip_iceberg_and_partitioned_parquet(tmp_path):
    import gzip
    import pyarrow as pa
    import pyarrow.fs as pafs
    import pyarrow.parquet as pq
    from lakeprobe.cloud import scan_cloud_target, sweep_cloud_warehouse

    wh = tmp_path / "cloud_wh"
    # 1. Iceberg table with gzipped .gz.metadata.json
    ice = wh / "orders_iceberg"
    (ice / "metadata").mkdir(parents=True)
    (ice / "data").mkdir()
    pq.write_table(pa.table({"id": [1, 2], "amt": [10.0, 20.0]}), ice / "data" / "part-0.parquet")
    meta_json = json.dumps(
        {
            "format-version": 2,
            "table-uuid": "ice-gz-001",
            "current-snapshot-id": 101,
            "snapshots": [
                {
                    "snapshot-id": 101,
                    "timestamp-ms": 1765000000000,
                    "summary": {"operation": "append", "total-data-files": "1", "total-records": "2"},
                }
            ],
        }
    ).encode("utf-8")
    (ice / "metadata" / "v1.gz.metadata.json").write_bytes(gzip.compress(meta_json))

    # 2. Delta table
    dlt = wh / "events_delta"
    (dlt / "_delta_log").mkdir(parents=True)
    pq.write_table(pa.table({"ev": ["click", "view"]}), dlt / "p0.parquet")
    (dlt / "_delta_log" / "00000000000000000000.json").write_text(
        json.dumps({"add": {"path": "p0.parquet", "partitionValues": {}, "size": 100, "modificationTime": 1, "dataChange": True}}),
        encoding="utf-8",
    )

    # 3. Hive-partitioned Parquet table
    raw = wh / "raw_logs" / "year=2025" / "month=01"
    raw.mkdir(parents=True)
    pq.write_table(pa.table({"msg": ["ok"]}), raw / "log-0.parquet")
    raw2 = wh / "raw_logs" / "year=2025" / "month=02"
    raw2.mkdir(parents=True)
    pq.write_table(pa.table({"msg": [123]}), raw2 / "log-1.parquet")  # schema drift!

    lfs = pafs.LocalFileSystem()
    # Scanning warehouse root directly should guide user to lakeprobe sweep
    with pytest.raises(ValueError, match="lakeprobe sweep"):
        scan_cloud_target("s3://mock-bucket/cloud_wh", pro=True, fs_override=lfs, root_override=str(wh))

    sw = sweep_cloud_warehouse("s3://mock-bucket/cloud_wh", pro=True, fs_override=lfs, root_override=str(wh))
    assert sw["table_count"] == 3
    assert sw["error_count"] == 0
    names = {t["table_name"]: t for t in sw["tables"]}
    assert set(names.keys()) == {"orders_iceberg", "events_delta", "raw_logs"}
    assert names["orders_iceberg"]["format"] == "iceberg"
    assert names["orders_iceberg"]["lakehouse"]["table_uuid"] == "ice-gz-001"
    assert names["events_delta"]["format"] == "delta"
    assert names["raw_logs"]["format"] == "parquet"
    assert len(names["raw_logs"]["parquet"]["drifting_files"]) == 1


def test_sweep_html_and_diff_regression_cli(demo_paths, tmp_path, capsys, monkeypatch):
    import pyarrow as pa
    import pyarrow.parquet as pq
    from lakeprobe.diff import diff_targets

    priv_b64, pub_b64 = generate_keypair()
    tok = sign_license(priv_b64, email="ci@acme.dev", tier="team", seats=5, order_id="POL-DIFF")
    monkeypatch.setenv("LAKEPROBE_PUBLIC_KEY_B64", pub_b64)
    monkeypatch.setenv("LAKEPROBE_LICENSE", tok)

    # 1. Sweep HTML export via CLI & FastAPI /api/sweep-report
    demo_root = Path(demo_paths["parquet"]).parent
    sweep_html = tmp_path / "warehouse_scorecard.html"
    rc = cli_main(["sweep", str(demo_root), "--html", str(sweep_html), "--license", tok])
    assert rc == 0
    html_txt = sweep_html.read_text(encoding="utf-8")
    assert "Executive Warehouse Scorecard" in html_txt
    assert "Ranked Warehouse Scorecard" in html_txt

    monkeypatch.setenv("LAKEPROBE_DEMO_DIR", str(demo_root))
    client = TestClient(app)
    r_sw = client.get("/api/sweep-report", params={"path": str(demo_root), "pro_demo": "true"})
    assert r_sw.status_code == 200
    assert "Executive Warehouse Scorecard" in r_sw.text

    # 2. Diff: clean baseline vs drifted/degraded table
    v1 = tmp_path / "tbl_v1"
    v2 = tmp_path / "tbl_v2"
    v1.mkdir()
    v2.mkdir()
    for i in range(2):
        tbl = pa.table({"id": list(range(1000)), "amt": [1.5] * 1000})
        pq.write_table(tbl, v1 / f"part-{i}.parquet")
        pq.write_table(tbl, v2 / f"part-{i}.parquet")
    # Introduce schema drift in v2
    pq.write_table(pa.table({"id": ["bad_str"], "amt": [1.5], "extra": [True]}), v2 / "part-2-drift.parquet")

    base_json = tmp_path / "baseline.json"
    base_json.write_text(json.dumps(scan_target(v1, pro=True)), encoding="utf-8")

    d_res = diff_targets(str(base_json), str(v2), pro=True)
    assert d_res["regression_detected"] is True
    assert d_res["score_delta"] < 0
    assert d_res["new_drifting_files"] == ["part-2-drift.parquet"]

    # CLI diff --md --fail-on-regression -> exit code 2
    rc_diff = cli_main(["diff", str(base_json), str(v2), "--md", "--fail-on-regression", "--license", tok])
    assert rc_diff == 2
    md_out = capsys.readouterr().out
    assert "REGRESSION DETECTED" in md_out
    assert "part-2-drift.parquet" in md_out

    # Clean self-diff -> exit code 0
    rc_clean = cli_main(["diff", str(base_json), str(v1), "--fail-on-regression", "--license", tok])
    assert rc_clean == 0

    # Free Lite gating on diff --fail-on-regression -> exit code 3
    monkeypatch.delenv("LAKEPROBE_LICENSE", raising=False)
    rc_free = cli_main(["diff", str(base_json), str(v2), "--fail-on-regression", "--license", ""])
    assert rc_free == 3


def test_ed25519_evaluation_license_expiry():
    priv_b64, pub_b64 = generate_keypair()
    active_tok = sign_license(priv_b64, email="eval@acme.dev", tier="solo", seats=1, order_id="EVAL-1", expires_days=14)
    st_ok = verify_license_token(active_tok, public_key_b64=pub_b64)
    assert st_ok.valid is True
    assert st_ok.is_pro is True
    assert st_ok.expires_at

    expired_tok = sign_license(priv_b64, email="eval@acme.dev", tier="solo", seats=1, order_id="EVAL-2", expires_at="2020-01-01T00:00:00Z")
    st_exp = verify_license_token(expired_tok, public_key_b64=pub_b64)
    assert st_exp.valid is False
    assert st_exp.is_pro is False
    assert "expired" in (st_exp.error or "").lower()
