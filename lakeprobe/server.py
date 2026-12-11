# Copyright (c) 2026 LakeProbe (https://lakeprobe.dev)
# Licensed under the LakeProbe Source-Available License v1.0 (see LICENSE).

"""Zero-CDN offline FastAPI local web server for LakeProbe UI."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from .brand import BRAND_DOMAIN, BRAND_NAME, PRICING, VERSION
from .cloud import is_cloud_uri
from .engine import scan_target, sweep_warehouse
from .fixtures import generate_demo_fixtures
from .license import resolve_license, save_license_token
from .report import generate_html_report, generate_sweep_html_report

STATIC_DIR = Path(__file__).parent / "static"


def _get_demo_root() -> Path:
    return Path(os.environ.get("LAKEPROBE_DEMO_DIR", Path(tempfile.gettempdir()) / "lakeprobe_demos"))


app = FastAPI(title=f"{BRAND_NAME} Local X-Ray", version=VERSION)


class ScanRequest(BaseModel):
    path: str
    pro_demo: bool = False
    anonymous: bool = False


class LicenseRequest(BaseModel):
    token: str


def _resolve_target_and_pro(raw: str, pro_demo: bool) -> tuple[str | Path, bool]:
    lic = resolve_license()
    raw_target = raw.strip()
    if is_cloud_uri(raw_target):
        return raw_target, lic.is_pro
    target_path = Path(raw_target).expanduser().resolve()
    is_demo_path = str(target_path).startswith(str(_get_demo_root().resolve()))
    return target_path, (lic.is_pro or (pro_demo and is_demo_path))


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    html_file = STATIC_DIR / "index.html"
    return HTMLResponse(content=html_file.read_text(encoding="utf-8"))


@app.get("/api/status")
def status() -> dict:
    lic = resolve_license()
    return {
        "brand": BRAND_NAME,
        "domain": BRAND_DOMAIN,
        "version": VERSION,
        "pricing": PRICING,
        "license": {
            "valid": lic.valid,
            "is_pro": lic.is_pro,
            "tier": lic.tier,
            "seats": lic.seats,
            "email": lic.email,
            "source": lic.source,
            "error": lic.error,
        },
    }


@app.post("/api/license")
def activate_license(req: LicenseRequest) -> JSONResponse:
    st = save_license_token(req.token)
    if not st.valid:
        raise HTTPException(status_code=400, detail=st.error or "Invalid license key")
    return JSONResponse(
        {
            "ok": True,
            "tier": st.tier,
            "seats": st.seats,
            "email": st.email,
            "source": st.source,
        }
    )


@app.post("/api/demos")
def create_demos() -> dict:
    paths = generate_demo_fixtures(_get_demo_root())
    return {"demo_root": str(_get_demo_root()), "fixtures": paths}


@app.post("/api/scan")
def api_scan(req: ScanRequest) -> JSONResponse:
    target_arg, pro = _resolve_target_and_pro(req.path, req.pro_demo)
    try:
        result = scan_target(target_arg, pro=pro, anonymous=req.anonymous)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return JSONResponse(result)


@app.get("/api/report", response_class=HTMLResponse)
def api_report(
    path: str = Query(...),
    pro_demo: bool = Query(False),
    anonymous: bool = Query(False),
) -> HTMLResponse:
    target_arg, pro = _resolve_target_and_pro(path, pro_demo)
    if not pro:
        raise HTTPException(
            status_code=402,
            detail="HTML Executive Report export requires a Solo ($59) or Team ($149) license.",
        )
    try:
        result = scan_target(target_arg, pro=True, anonymous=anonymous)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return HTMLResponse(content=generate_html_report(result))


@app.post("/api/sweep")
def api_sweep(req: ScanRequest) -> JSONResponse:
    target_arg, pro = _resolve_target_and_pro(req.path, req.pro_demo)
    try:
        result = sweep_warehouse(target_arg, pro=pro, anonymous=req.anonymous)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return JSONResponse(result)


@app.get("/api/sweep-report", response_class=HTMLResponse)
def api_sweep_report(
    path: str = Query(...),
    pro_demo: bool = Query(False),
    anonymous: bool = Query(False),
) -> HTMLResponse:
    target_arg, pro = _resolve_target_and_pro(path, pro_demo)
    if not pro:
        raise HTTPException(
            status_code=402,
            detail="Warehouse HTML Scorecard export requires a Solo ($59) or Team ($149) license.",
        )
    try:
        result = sweep_warehouse(target_arg, pro=True, anonymous=anonymous)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return HTMLResponse(content=generate_sweep_html_report(result))
