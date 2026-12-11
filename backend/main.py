"""
ThreatNode — FastAPI Backend (SOAR Engine)
Receives IOC/phishing/download queries from the browser extension.
Returns mock verdicts for now; designed for future subprocess integration.
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request as StarletteRequest
from starlette.responses import Response
from pydantic import BaseModel
from typing import Optional
import asyncio
import logging
import time
from collections import defaultdict

# ── Logging ──────────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-7s | %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("threatnode")

# ── App Setup ────────────────────────────────────────────────────────────────

app = FastAPI(
    title="ThreatNode SOAR Engine",
    version="0.1.0",
    docs_url="/docs",
)

# F7: Custom CORS middleware — properly matches chrome-extension:// origins
class ExtensionCORSMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: StarletteRequest, call_next):
        origin = request.headers.get("origin", "")
        response = await call_next(request)
        if origin.startswith("chrome-extension://") or origin == "http://localhost:3000":
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Methods"] = "POST, GET, OPTIONS"
            response.headers["Access-Control-Allow-Headers"] = "Content-Type"
        return response

app.add_middleware(ExtensionCORSMiddleware)

# F11: Simple in-memory rate limiter middleware
class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, max_requests: int = 60, window_seconds: int = 60):
        super().__init__(app)
        self.max_requests = max_requests
        self.window = window_seconds
        self.clients: dict[str, list[float]] = defaultdict(list)

    async def dispatch(self, request: StarletteRequest, call_next):
        client_ip = request.client.host if request.client else "unknown"
        now = time.time()

        # Prune old entries
        self.clients[client_ip] = [
            t for t in self.clients[client_ip] if now - t < self.window
        ]

        if len(self.clients[client_ip]) >= self.max_requests:
            return Response(
                content='{"error":"rate_limited","message":"Too many requests"}',
                status_code=429,
                media_type="application/json",
            )

        self.clients[client_ip].append(now)
        return await call_next(request)

app.add_middleware(RateLimitMiddleware, max_requests=120, window_seconds=60)

# ── Request / Response Models ────────────────────────────────────────────────

class IOCRequest(BaseModel):
    type: str       # "ip" | "hash" | "domain"
    value: str

class IOCResponse(BaseModel):
    value: str
    type: str
    verdict: str          # "malicious" | "clean" | "unknown"
    description: str
    source: str = "mock"

class PhishingRequest(BaseModel):
    url: str

class PhishingResponse(BaseModel):
    url: str
    verdict: str
    description: str

class DownloadRequest(BaseModel):
    file_name: str
    file_path: str
    file_size: Optional[int] = None
    mime_type: Optional[str] = None
    url: Optional[str] = None

class DownloadResponse(BaseModel):
    file_name: str
    verdict: str
    description: str

# F3: Batch models
class IOCBatchRequest(BaseModel):
    iocs: list[IOCRequest]

class IOCBatchResponse(BaseModel):
    results: list[IOCResponse]

# ── Mock Threat Intel (replace with real DB / API later) ─────────────────────

MOCK_BAD_IPS    = {"185.220.101.1", "45.33.32.156"}
MOCK_BAD_HASHES = {"d41d8cd98f00b204e9800998ecf8427e"}
MOCK_BAD_URLS   = {"http://evil-login.example.com/submit"}

# ── Subprocess Helper (ready for C/C++ tool integration) ─────────────────────

# F9: Fixed zombie process leak + guarded proc reference
async def run_external_tool(command: list[str], timeout: int = 30) -> str:
    """
    Run a local binary / script asynchronously.
    Designed for future C/C++ analysis tool integration.
    """
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            *command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        if proc.returncode != 0:
            logger.warning(f"Tool exited {proc.returncode}: {stderr.decode().strip()}")
        return stdout.decode().strip()
    except asyncio.TimeoutError:
        if proc:
            proc.kill()
            await proc.wait()  # Reap the zombie
        logger.error(f"Tool timed out: {' '.join(command)}")
        return ""
    except FileNotFoundError:
        logger.error(f"Tool not found: {command[0]}")
        return ""

# ── Shared IOC lookup logic ─────────────────────────────────────────────────

def _evaluate_ioc(ioc: IOCRequest) -> IOCResponse:
    is_malicious = False
    if ioc.type == "ip" and ioc.value in MOCK_BAD_IPS:
        is_malicious = True
    elif ioc.type == "hash" and ioc.value.lower() in MOCK_BAD_HASHES:
        is_malicious = True

    verdict = "malicious" if is_malicious else "clean"
    return IOCResponse(
        value=ioc.value,
        type=ioc.type,
        verdict=verdict,
        description="Known threat indicator" if is_malicious else "No threat data found",
    )

# ── Endpoints ────────────────────────────────────────────────────────────────

# F13: Merged duplicate health endpoints into one
@app.api_route("/api/v1/health", methods=["GET", "POST"])
async def health_check():
    return {"status": "ok", "engine": "ThreatNode", "version": "0.1.0"}


@app.post("/api/v1/ioc/check", response_model=IOCResponse)
async def check_ioc(req: IOCRequest):
    logger.info(f"IOC check: {req.type} = {req.value}")
    return _evaluate_ioc(req)


# F3: Batch IOC endpoint — one request per scan cycle
@app.post("/api/v1/ioc/check/batch", response_model=IOCBatchResponse)
async def check_ioc_batch(req: IOCBatchRequest):
    logger.info(f"Batch IOC check: {len(req.iocs)} items")
    results = [_evaluate_ioc(ioc) for ioc in req.iocs]
    return IOCBatchResponse(results=results)


@app.post("/api/v1/phishing/check", response_model=PhishingResponse)
async def check_phishing(req: PhishingRequest):
    logger.info(f"Phishing check: {req.url}")

    is_malicious = req.url in MOCK_BAD_URLS
    verdict = "malicious" if is_malicious else "clean"
    return PhishingResponse(
        url=req.url,
        verdict=verdict,
        description="Phishing URL detected" if is_malicious else "URL appears safe",
    )


@app.post("/api/v1/download/quarantine", response_model=DownloadResponse)
async def quarantine_download(req: DownloadRequest):
    logger.info(f"Download extension check: {req.file_name}")

    # TODO: Replace with real file analysis (hash check, YARA, subprocess to C tool)
    suspicious_ext = (".exe", ".scr", ".bat", ".ps1", ".vbs", ".dll")
    is_suspicious = any(req.file_name.lower().endswith(ext) for ext in suspicious_ext)

    verdict = "malicious" if is_suspicious else "clean"
    return DownloadResponse(
        file_name=req.file_name,
        verdict=verdict,
        description=(
            "Flagged file extension; no malware scan was performed."
            if is_suspicious
            else "No flagged file extension; no malware scan was performed."
        ),
    )
