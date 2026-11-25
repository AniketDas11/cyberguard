import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import os
from typing import List
from fastapi import FastAPI, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import desc
from sqlalchemy.orm import selectinload

from app.database import SessionLocal, init_db
from app.engine.remediator import enrich_and_generate_patches
from app.engine.scorer import calculate_score, sort_findings
from app.models import FindingRecord, ScanRecord
from app.scanners.orchestrator import run_all_scanners
from app.schemas import (
    FindingSchema,
    ModuleSummary,
    PatchBundle,
    RemediationSnippets,
    ScanListItem,
    ScanRequest,
    ScanResponse,
    Severity,
)
from app.security.ssrf_guard import SSRFError, validate_target_url


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Initialize database tables once when the server boots."""
    await asyncio.to_thread(init_db)
    yield


app = FastAPI(
    title="CyberGuard MSME API",
    description="Passive website security auditing and deterministic remediation engine for MSMEs.",
    version="0.2.0",
    lifespan=lifespan,
)

raw_origins = os.getenv(
    "ALLOWED_ORIGINS",
    "http://localhost:5173,http://127.0.0.1:5173,http://localhost:8080,http://127.0.0.1:8080",
)
allowed_origins = [origin.strip() for origin in raw_origins.split(",") if origin.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _save_scan_to_db(response: ScanResponse) -> int:
    """Persist a completed ScanResponse and its child findings inside one atomic DB transaction."""
    with SessionLocal() as db:
        record = ScanRecord(
            domain=response.domain,
            normalized_url=response.normalized_url,
            resolved_ip=response.resolved_ip,
            score=response.score,
            grade=response.grade,
            duration_ms=response.duration_ms,
            scanned_at=response.scanned_at,
            module_summary={k: v.model_dump() for k, v in response.module_summary.items()},
            patch_bundle=response.patch_bundle.model_dump(),
        )
        for f in response.findings:
            record.findings.append(
                FindingRecord(
                    module=f.module,
                    code=f.code,
                    cwe_id=f.cwe_id,
                    owasp_category=f.owasp_category,
                    severity=f.severity.value,
                    title=f.title,
                    technical_detail=f.technical_detail,
                    business_impact=f.business_impact,
                    remediation=f.remediation.model_dump(),
                )
            )
        db.add(record)
        db.commit()
        db.refresh(record)
        return record.id

def _ensure_utc(dt: datetime) -> datetime:
    """Attach UTC tzinfo if a DB backend (like SQLite) returns a naive datetime."""
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt
def _list_recent_scans(limit: int) -> List[ScanListItem]:
    with SessionLocal() as db:
        rows = (
            db.query(ScanRecord)
            .options(selectinload(ScanRecord.findings))
            .order_by(desc(ScanRecord.scanned_at), desc(ScanRecord.id))
            .limit(limit)
            .all()
        )
        return [
            ScanListItem(
                scan_id=row.id,
                domain=row.domain,
                score=row.score,
                grade=row.grade,
                findings_count=len(row.findings),
                scanned_at=_ensure_utc(row.scanned_at),
            )
            for row in rows
        ]


def _get_scan_by_id(scan_id: int) -> ScanResponse | None:
    with SessionLocal() as db:
        row = (
            db.query(ScanRecord)
            .options(selectinload(ScanRecord.findings))
            .filter(ScanRecord.id == scan_id)
            .first()
        )
        if not row:
            return None

        findings = [
            FindingSchema(
                module=f.module,
                code=f.code,
                cwe_id=f.cwe_id,
                owasp_category=f.owasp_category,
                severity=Severity(f.severity),
                title=f.title,
                technical_detail=f.technical_detail,
                business_impact=f.business_impact,
                remediation=RemediationSnippets(**f.remediation),
            )
            for f in row.findings
        ]
        return ScanResponse(
            scan_id=row.id,
            domain=row.domain,
            normalized_url=row.normalized_url,
            resolved_ip=row.resolved_ip,
            score=row.score,
            grade=row.grade,
            duration_ms=row.duration_ms,
            scanned_at=_ensure_utc(row.scanned_at),
            module_summary={k: ModuleSummary(**v) for k, v in row.module_summary.items()},
            findings=findings,
            patch_bundle=PatchBundle(**row.patch_bundle),
        )


@app.get("/health", tags=["System"])
async def health_check():
    """Lightweight liveness probe used by Render and pre-demo warm-up checks."""
    return {"status": "ok", "service": "cyberguard-msme-api", "version": "0.2.0"}


@app.post("/api/v1/scan", response_model=ScanResponse, tags=["Audits"])
async def run_security_scan(payload: ScanRequest):
    """Execute a full 4-module passive security audit, calculate risk score, generate patches, and persist."""
    if not payload.authorized:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Explicit domain ownership or scanning authorization is required.",
        )

    # 1. SSRF Gatekeeper
    try:
        target = await asyncio.to_thread(validate_target_url, payload.url)
    except SSRFError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    # 2. Run all 4 passive scanners concurrently
    module_summary, raw_findings, duration_ms = await run_all_scanners(target)

    # 3. Deterministic risk scoring & severity sorting
    ordered_findings = sort_findings(raw_findings)
    score, grade = calculate_score(ordered_findings)

    # 4. Deterministic Jinja2 server/DNS remediation patches
    enriched_findings, patch_bundle = enrich_and_generate_patches(target.hostname, ordered_findings)

    response = ScanResponse(
        domain=target.hostname,
        normalized_url=target.normalized_url,
        resolved_ip=target.resolved_ip,
        score=score,
        grade=grade,
        duration_ms=duration_ms,
        scanned_at=datetime.now(timezone.utc),
        module_summary=module_summary,
        findings=enriched_findings,
        patch_bundle=patch_bundle,
    )

    # 5. Persist scan history off the event loop
    scan_id = await asyncio.to_thread(_save_scan_to_db, response)
    return response.model_copy(update={"scan_id": scan_id})


@app.get("/api/v1/scans", response_model=List[ScanListItem], tags=["Audits"])
async def list_scans(limit: int = Query(default=10, ge=1, le=50)):
    """Return recent saved scan summaries for the dashboard history sidebar."""
    return await asyncio.to_thread(_list_recent_scans, limit)


@app.get("/api/v1/scans/{scan_id}", response_model=ScanResponse, tags=["Audits"])
async def get_scan_detail(scan_id: int):
    """Retrieve a complete saved audit report including findings and generated patches."""
    result = await asyncio.to_thread(_get_scan_by_id, scan_id)
    if not result:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan #{scan_id} not found.",
        )
    return result