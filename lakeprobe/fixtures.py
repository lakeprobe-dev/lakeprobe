# Copyright (c) 2026 LakeProbe (https://lakeprobe.dev)
# Licensed under the LakeProbe Source-Available License v1.0 (see LICENSE).

"""Generate realistic local Parquet, Iceberg, Delta Lake & DuckLake demo fixtures."""

from __future__ import annotations

import shutil
from pathlib import Path

import duckdb
import pyarrow as pa
import pyarrow.parquet as pq
from deltalake import write_deltalake
from pyiceberg.catalog.sql import SqlCatalog


def generate_demo_fixtures(base_dir: str | Path) -> dict[str, str]:
    """Create 4 realistic broken lakehouse demo datasets under base_dir."""
    root = Path(base_dir).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    paths: dict[str, str] = {}

    # 1. Partitioned Parquet with small-file bloat + schema drift + uncompressed file
    pq_dir = root / "demo_parquet_drift"
    if pq_dir.exists():
        shutil.rmtree(pq_dir)
    for day_idx in range(1, 6):
        part_dir = pq_dir / f"dt=2026-12-0{day_idx}"
        part_dir.mkdir(parents=True, exist_ok=True)
        for part_i in range(6):
            if day_idx == 5 and part_i == 4:
                # Type widening drift (int32 -> int64) + added column
                tbl = pa.table(
                    {
                        "event_id": pa.array(list(range(100)), type=pa.int64()),
                        "user_id": pa.array([42] * 100, type=pa.int64()),
                        "amount_usd": pa.array([19.99] * 100, type=pa.float64()),
                        "agent_tag": pa.array(["claude-code"] * 100, type=pa.string()),
                    }
                )
                pq.write_table(tbl, part_dir / f"part-{part_i:03d}.parquet", compression="NONE")
            elif day_idx == 4 and part_i == 2:
                # Missing column drift
                tbl = pa.table(
                    {
                        "event_id": pa.array(list(range(80)), type=pa.int32()),
                        "user_id": pa.array([7] * 80, type=pa.int32()),
                    }
                )
                pq.write_table(tbl, part_dir / f"part-{part_i:03d}.parquet", compression="SNAPPY")
            else:
                tbl = pa.table(
                    {
                        "event_id": pa.array(list(range(150)), type=pa.int32()),
                        "user_id": pa.array([12] * 150, type=pa.int32()),
                        "amount_usd": pa.array([12.50] * 150, type=pa.float64()),
                    }
                )
                pq.write_table(tbl, part_dir / f"part-{part_i:03d}.parquet", compression="ZSTD")
    paths["parquet"] = str(pq_dir)

    # 2. Apache Iceberg with multiple snapshots + historical files + unreferenced orphans
    ice_root = root / "demo_iceberg_bloat"
    if ice_root.exists():
        shutil.rmtree(ice_root)
    wh_dir = ice_root / "warehouse"
    wh_dir.mkdir(parents=True, exist_ok=True)
    cat = SqlCatalog(
        "demo",
        **{
            "uri": f"sqlite:///{ice_root}/catalog.db",
            "warehouse": f"file://{wh_dir}",
        },
    )
    cat.create_namespace("prod")
    itbl = cat.create_table(
        "prod.orders",
        schema=pa.schema([("order_id", pa.int64()), ("region", pa.string()), ("total", pa.float64())]),
    )
    for batch in range(6):
        itbl.append(
            pa.table(
                {
                    "order_id": pa.array(range(batch * 100, (batch + 1) * 100), type=pa.int64()),
                    "region": pa.array(["us-east"] * 100, type=pa.string()),
                    "total": pa.array([49.5 + batch] * 100, type=pa.float64()),
                }
            )
        )
    # Overwrite/delete creates historical-snapshot-only data files
    itbl.delete("order_id < 150")
    table_dir = wh_dir / "prod" / "orders"
    data_dir = table_dir / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    # Drop 2 unreferenced orphan Parquet files from a crashed writer
    for orphan_idx in range(1, 3):
        orphan_tbl = pa.table(
            {
                "order_id": pa.array(range(9000, 9500), type=pa.int64()),
                "region": pa.array(["orphan"] * 500, type=pa.string()),
                "total": pa.array([0.0] * 500, type=pa.float64()),
            }
        )
        pq.write_table(orphan_tbl, data_dir / f"failed-writer-orphan-{orphan_idx}.parquet")
    paths["iceberg"] = str(table_dir)

    # 3. Delta Lake with tombstoned files + unreferenced orphan
    delta_dir = root / "demo_delta_vacuum"
    if delta_dir.exists():
        shutil.rmtree(delta_dir)
    for step in range(4):
        mode = "overwrite" if step == 3 else "append"
        dtbl = pa.table(
            {
                "tx_id": pa.array(range(step * 200, (step + 1) * 200), type=pa.int64()),
                "tier": pa.array(["pro" if step % 2 == 0 else "free"] * 200, type=pa.string()),
            }
        )
        write_deltalake(str(delta_dir), dtbl, mode=mode)
    # Add an unreferenced orphan file directly in the Delta folder
    pq.write_table(
        pa.table({"tx_id": pa.array([99999] * 400, type=pa.int64()), "tier": pa.array(["orphan"] * 400)}),
        delta_dir / "part-orphaned-crash-999.parquet",
    )
    paths["delta"] = str(delta_dir)

    # 4. DuckLake v1.1 table with small files + delete file + orphan
    dl_dir = root / "demo_ducklake_health"
    if dl_dir.exists():
        shutil.rmtree(dl_dir)
    dl_dir.mkdir(parents=True, exist_ok=True)
    db_file = dl_dir / "lake.ducklake"
    dl_data = dl_dir / "data"
    import os, tempfile
    con = duckdb.connect()
    if not os.environ.get("HOME"):
        con.execute(f"SET home_directory='{tempfile.gettempdir()}';")
    con.execute("LOAD ducklake;")
    con.execute(
        f"ATTACH 'ducklake:{db_file}' AS dl (DATA_PATH '{dl_data}', DATA_INLINING_ROW_LIMIT 0);"
    )
    con.execute("CREATE TABLE dl.metrics (id INT, host VARCHAR, latency_ms DOUBLE);")
    con.execute("INSERT INTO dl.metrics SELECT i, 'node-' || (i % 5), i * 0.25 FROM range(1, 500) t(i);")
    con.execute("INSERT INTO dl.metrics SELECT i, 'node-' || (i % 5), i * 0.30 FROM range(500, 1000) t(i);")
    con.execute("DELETE FROM dl.metrics WHERE id % 4 = 0;")
    con.close()
    # Add 1 orphan parquet inside dl_data
    pq.write_table(
        pa.table({"id": [1, 2], "host": ["x", "y"], "latency_ms": [1.0, 2.0]}),
        dl_data / "aborted-staging-orphan.parquet",
    )
    paths["ducklake"] = str(db_file)

    return paths
