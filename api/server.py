"""
DAST-Agent API Layer — FastAPI endpoints for scan management.
Supports both simple mode (threading) and enterprise mode (Celery).
"""
import os
import uuid
import time
import threading
from typing import Optional

from fastapi import FastAPI, HTTPException, BackgroundTasks, Security, Depends
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, Field
from dotenv import load_dotenv

from core.models import ScanRequest, ScanResult
from core.llm_provider import LLMProvider
from core.agents.coordinator import DASTCoordinator
from core.report_generator import ReportGenerator
from core.constants import REPORTS_DIR

load_dotenv()

# Check if running in enterprise mode (Celery available)
CELERY_BROKER_URL = os.getenv("CELERY_BROKER_URL")
ENTERPRISE_MODE = bool(CELERY_BROKER_URL)

if ENTERPRISE_MODE:
    try:
        from orchestration.tasks import run_scan_task
        from orchestration.state_manager import StateManager
        print("✓ Enterprise mode enabled (Celery + Redis)")
    except ImportError:
        ENTERPRISE_MODE = False
        print("⚠ Celery modules not available, falling back to simple mode")

# ═══════════════════════════════════════════════════
# API Key Authentication
# ═══════════════════════════════════════════════════

_API_KEY = os.getenv("DAST_API_KEY")
if not _API_KEY:
    _API_KEY = str(uuid.uuid4())
    print(f"\n⚠️  No DAST_API_KEY set — auto-generated key: {_API_KEY}")
    print(f"   Pass this as X-API-Key header or set DAST_API_KEY env var.\n")

_api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


async def verify_api_key(api_key: str = Security(_api_key_header)):
    """Validate the X-API-Key header on protected endpoints."""
    if not api_key or api_key != _API_KEY:
        raise HTTPException(
            status_code=403,
            detail="Invalid or missing API key. Set DAST_API_KEY env var or pass X-API-Key header.",
        )
    return api_key


# ═══════════════════════════════════════════════════
# Response Schemas
# ═══════════════════════════════════════════════════

class QuickScanRequest(BaseModel):
    target_url: str = Field(..., description="URL to scan")
    scan_type: str = Field("light", description="light/standard/full")


class ScanStatusResponse(BaseModel):
    scan_id: str
    status: str
    target_url: str
    duration: float = 0
    findings_count: int = 0
    risk_score: float = 0


class ScanResultResponse(BaseModel):
    scan_id: str
    target_url: str
    status: str
    duration_seconds: float
    tech_stack: list[str]
    severity_counts: dict
    risk_score: float
    findings: list[dict]
    errors: list[str]


# ═══════════════════════════════════════════════════
# App + State
# ═══════════════════════════════════════════════════

app = FastAPI(
    title="DAST-Agent API",
    description="Production-Grade Multi-Agent DAST Security Testing System",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

# In-memory scan store (production would use Redis/DB)
scan_store: dict[str, ScanResult] = {}


def _get_llm() -> LLMProvider:
    """Create LLM provider from environment."""
    return LLMProvider(
        model=os.getenv("OLLAMA_MODEL"),
        gemini_key=os.getenv("GEMINI_API_KEY"),
        openai_key=os.getenv("OPENAI_API_KEY"),
        openai_base_url=os.getenv("OPENAI_BASE_URL"),
        llm_provider=os.getenv("LLM_PROVIDER", "ollama"),
    )


def _run_scan(scan_request: ScanRequest, scan_id: str):
    """Run scan in background thread."""
    try:
        llm = _get_llm()
        coordinator = DASTCoordinator(llm=llm, scan_request=scan_request)
        coordinator.scan_result.scan_id = scan_id
        scan_store[scan_id] = coordinator.scan_result

        result = coordinator.execute_full_scan()
        scan_store[scan_id] = result

        # Auto-generate reports
        reporter = ReportGenerator(result)
        reporter.generate(formats=scan_request.output.report_format)

    except Exception as e:
        if scan_id in scan_store:
            scan_store[scan_id].status = "failed"
            scan_store[scan_id].errors.append(str(e))


# ═══════════════════════════════════════════════════
# Endpoints
# ═══════════════════════════════════════════════════

@app.get("/")
async def root():
    return {
        "service": "DAST-Agent API",
        "version": "1.0.0",
        "mode": "enterprise (Celery)" if ENTERPRISE_MODE else "simple (threading)",
        "endpoints": {
            "POST /scan": "Submit a full scan request",
            "POST /scan/quick": "Quick scan with just a URL",
            "GET /scan/{scan_id}/status": "Check scan status",
            "GET /scan/{scan_id}/results": "Get scan results",
            "GET /health": "Health check",
        },
    }


@app.get("/health")
async def health():
    return {"status": "healthy", "active_scans": len([s for s in scan_store.values() if s.status == "running"])}


@app.post("/scan", response_model=ScanStatusResponse, dependencies=[Depends(verify_api_key)])
async def submit_scan(request: ScanRequest):
    """Submit a full DAST scan with complete configuration."""
    scan_id = str(uuid.uuid4())

    if ENTERPRISE_MODE:
        # Enterprise mode: Queue scan with Celery
        run_scan_task.delay(request.dict(), scan_id)
    else:
        # Simple mode: Run in background thread
        thread = threading.Thread(target=_run_scan, args=(request, scan_id), daemon=True)
        thread.start()
        time.sleep(0.5)

    return ScanStatusResponse(
        scan_id=scan_id,
        status="running",
        target_url=request.target.base_url,
    )


@app.post("/scan/quick", response_model=ScanStatusResponse, dependencies=[Depends(verify_api_key)])
async def quick_scan(request: QuickScanRequest):
    """Quick scan — just provide a URL."""
    full_request = ScanRequest.from_url(request.target_url)
    full_request.scan_config.scan_type = request.scan_type

    scan_id = str(uuid.uuid4())

    if ENTERPRISE_MODE:
        # Enterprise mode: Queue scan with Celery
        run_scan_task.delay(full_request.dict(), scan_id)
    else:
        # Simple mode: Run in background thread
        thread = threading.Thread(target=_run_scan, args=(full_request, scan_id), daemon=True)
        thread.start()
        time.sleep(0.5)

    return ScanStatusResponse(
        scan_id=scan_id,
        status="running",
        target_url=request.target_url,
    )


@app.get("/scan/{scan_id}/status", response_model=ScanStatusResponse, dependencies=[Depends(verify_api_key)])
async def get_scan_status(scan_id: str):
    """Check the status of a running scan."""
    if scan_id not in scan_store:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

    result = scan_store[scan_id]
    return ScanStatusResponse(
        scan_id=scan_id,
        status=result.status,
        target_url=result.target_url,
        duration=round(result.duration, 2),
        findings_count=len(result.get_confirmed()),
        risk_score=round(result.risk_score, 2),
    )


@app.get("/scan/{scan_id}/results", dependencies=[Depends(verify_api_key)])
async def get_scan_results(scan_id: str):
    """Get full scan results."""
    if scan_id not in scan_store:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

    result = scan_store[scan_id]
    if result.status == "running":
        raise HTTPException(status_code=202, detail="Scan still in progress")

    return result.to_dict()
