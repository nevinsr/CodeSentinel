"""FastAPI REST backend for CodeSentinel scanning, patching, and report export."""

from __future__ import annotations

import json
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Response
from pydantic import BaseModel, Field

from src.config_loader import load_config
from src.pipeline import run_patch_for_finding, run_scan_pipeline
from src.storage.db import ScanDatabase
from src.storage.exporters import export_markdown, export_sarif

app = FastAPI(
    title="CodeSentinel API",
    version="0.1.0",
    description="Privacy-preserving hybrid Python security analyzer and self-verifying RAG patcher.",
)


class ScanRequest(BaseModel):
    target: str = Field(..., description="GitHub URL, local directory, unified diff, or Python snippet")
    input_mode: Literal["github_url", "local_dir", "pr_diff", "snippet"] | None = None
    force_rescan: bool = False
    target_name: str | None = None


def get_db() -> ScanDatabase:
    custom_path = getattr(app.state, "db_path", None)
    return ScanDatabase(db_path=custom_path) if custom_path else ScanDatabase()


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "CodeSentinel"}


@app.post("/api/scan")
def create_scan(req: ScanRequest) -> dict[str, Any]:
    db = get_db()
    try:
        cfg = load_config()
        result = run_scan_pipeline(
            target=req.target,
            input_mode=req.input_mode,
            force_rescan=req.force_rescan,
            target_name=req.target_name,
            db=db,
            config=cfg,
        )
        return result
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Scan failed: {exc}") from exc


@app.get("/api/scans")
def list_scans() -> dict[str, Any]:
    db = get_db()
    return {"scans": db.list_scans()}


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str) -> dict[str, Any]:
    db = get_db()
    scan = db.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan not found: {scan_id}")
    return scan


@app.post("/api/patch/{finding_id}")
def generate_patch(finding_id: str) -> dict[str, Any]:
    db = get_db()
    if db.get_finding(finding_id) is None:
        raise HTTPException(status_code=404, detail=f"Finding not found: {finding_id}")
    try:
        return run_patch_for_finding(finding_id=finding_id, db=db)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Patch generation failed: {exc}") from exc


@app.get("/api/export/{scan_id}/sarif")
def download_sarif(scan_id: str) -> Response:
    db = get_db()
    scan = db.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan not found: {scan_id}")
    sarif_doc = export_sarif(scan)
    filename = f"codesentinel_{scan_id}.sarif.json"
    return Response(
        content=json.dumps(sarif_doc, indent=2),
        media_type="application/sarif+json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/api/export/{scan_id}/markdown")
def download_markdown(scan_id: str) -> Response:
    db = get_db()
    scan = db.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan not found: {scan_id}")
    md_text = export_markdown(scan)
    filename = f"codesentinel_{scan_id}.md"
    return Response(
        content=md_text,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )

