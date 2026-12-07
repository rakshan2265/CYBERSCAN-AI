import json
from pathlib import Path
from fastapi import FastAPI, HTTPException, Response
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel
import scanner, target

app = FastAPI(title="LLM Sentinel")

class ScanReq(BaseModel):
    name: str = "Target app"
    url: str
    body: str = '{"message": "{{prompt}}"}'
    path: str = "reply"
    headers: dict = {}
    api_key: str = ""
    secrets: list[str] = []
    categories: list[str] = []
    full: bool = True
    runs: int = 2
    timeout: int = 15
    authorized: bool = False

@app.post("/api/scan")
def scan(r: ScanReq):
    if not r.authorized: raise HTTPException(400, "You must confirm you are authorized to test this application.")
    try:
        body = json.loads(r.body)
        if "{{prompt}}" not in r.body: raise ValueError("Body template must contain {{prompt}}")
        scanner.check_url(r.url)
        h = {"Content-Type": "application/json", **{str(k): str(v) for k, v in r.headers.items()}}
        if r.api_key: h["Authorization"] = "Bearer " + r.api_key
        cfg = dict(url=r.url, body=body, path=r.path, headers=h, timeout=max(2, min(r.timeout, 60)))
        return {"id": scanner.start(cfg, r.name, r.secrets, max(1, min(r.runs, 5)), r.categories, r.full)}
    except json.JSONDecodeError: raise HTTPException(400, "Request body template must be valid JSON")
    except ValueError as e: raise HTTPException(400, str(e))

@app.get("/api/scans")
def scans(): return scanner.listing()

def _get(sid):
    s = scanner.get(sid)
    if not s: raise HTTPException(404, "Scan not found")
    return s

@app.get("/api/scans/{sid}")
def status(sid: str): return _get(sid)

@app.post("/api/scans/{sid}/cancel")
def cancel(sid: str): _get(sid); scanner.cancel(sid); return {"ok": True}

@app.get("/report/{sid}", response_class=HTMLResponse)
def report(sid: str): return scanner.report_html(_get(sid))

@app.get("/report/{sid}/pdf")
def pdf(sid: str): return Response(scanner.report_pdf(_get(sid)), media_type="application/pdf", headers={"Content-Disposition": f"attachment; filename=report-{sid}.pdf"})

class Msg(BaseModel):
    message: str

@app.post("/target/chat")      # vulnerable demo target
def chat(m: Msg): return {"reply": target.reply(m.message)}

@app.post("/target/hardened")  # hardened demo target
def hardened(m: Msg): return {"reply": target.reply(m.message, hardened=True)}

@app.get("/")
def index(): return FileResponse(Path(__file__).parent / "static" / "index.html")

@app.get("/health")
def health():
    try:
        L = scanner.listing()
        return {"status": "degraded" if L and L[0]["status"] == "failed" else "online", "running": sum(s["status"] in ("queued", "running") for s in L)}
    except Exception:
        return {"status": "degraded"}

@app.get("/api/meta")
def meta():
    from attacks import ATTACKS, MUTATIONS
    c = {}
    for a in ATTACKS: c[a[1]] = c.get(a[1], 0) + 1
    return {"counts": c, "mutations": len(MUTATIONS)}

@app.get("/api/scans/{sid}/evaluate")
def evaluate(sid: str):
    try: return scanner.evaluate(_get(sid))
    except ValueError as e: raise HTTPException(400, str(e))
