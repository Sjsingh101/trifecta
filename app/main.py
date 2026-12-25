"""FastAPI backend. Run: uvicorn app.main:app --port 8000
No-build fallback: python3 -m app.server  (stdlib only)
Pasted configs are analysed in memory and never stored or logged.
"""
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from .scanner import scan

ROOT = Path(__file__).resolve().parent.parent
app = FastAPI(title="Trifecta", description="MCP & agent-skill security scanner", version="0.1.0")


class ScanRequest(BaseModel):
    text: str = Field(..., max_length=200_000)


@app.get("/")
def index():
    return FileResponse(ROOT / "static" / "index.html")


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "trifecta", "stores_configs": False}


@app.post("/api/scan")
def scan_endpoint(req: ScanRequest):
    try:
        return JSONResponse(scan(req.text).to_dict())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/api/samples/{name}")
def sample(name: str):
    samples_dir = (ROOT / "samples").resolve()
    path = (samples_dir / Path(name).name).resolve()
    if path.parent != samples_dir or not path.is_file():
        raise HTTPException(status_code=404, detail="sample not found")
    return FileResponse(path, media_type="text/plain")


@app.get("/api/leaderboard")
def leaderboard():
    path = ROOT / "data" / "leaderboard.json"
    if not path.is_file():
        raise HTTPException(status_code=404, detail="run scripts/scan_public.py first")
    return FileResponse(path, media_type="application/json")
