import asyncio
from fastapi import FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware

from app.schemas import ScanRequest
from app.security.ssrf_guard import SSRFError, validate_target_url

app = FastAPI(
    title="CyberGuard MSME API",
    description="Passive website security auditing and deterministic remediation engine for MSMEs.",
    version="0.1.0",
)

# Allow local Vite dev server and future Vercel frontend to call this API from the browser
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health", tags=["System"])
async def health_check():
    """Lightweight liveness probe used by Render and pre-demo warm-up checks."""
    return {"status": "ok", "service": "cyberguard-msme-api"}


@app.post("/api/v1/validate-target", tags=["Security"])
async def check_target(payload: ScanRequest):
    """Phase 1 verification endpoint: enforces consent and SSRF protection."""
    if not payload.authorized:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Explicit domain ownership or scanning authorization is required.",
        )

    try:
        # socket.getaddrinfo() is blocking DNS I/O, so offload it off the async event loop!
        target = await asyncio.to_thread(validate_target_url, payload.url)
    except SSRFError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    return {
        "status": "approved",
        "normalized_url": target.normalized_url,
        "hostname": target.hostname,
        "port": target.port,
        "resolved_ip": target.resolved_ip,
    }