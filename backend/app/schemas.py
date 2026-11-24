from datetime import datetime
from enum import Enum
from typing import Dict, List, Optional
from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class ScanRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048, examples=["https://example.com"])
    authorized: bool = Field(
        ...,
        description="User explicitly confirms ownership or permission to scan the target domain.",
    )


class RemediationSnippets(BaseModel):
    nginx: Optional[str] = None
    apache: Optional[str] = None
    dns: Optional[str] = None
    general: str


class FindingSchema(BaseModel):
    module: str              # "tls" | "headers" | "dns" | "surface"
    code: str                # Machine-readable ID, e.g. "MISSING_HSTS"
    cwe_id: str              # e.g. "CWE-693"
    owasp_category: str      # e.g. "A05:2021-Security Misconfiguration"
    severity: Severity
    title: str
    technical_detail: str    # Exact observed evidence
    business_impact: str     # Plain-English explanation for MSME owners
    remediation: RemediationSnippets


class ModuleSummary(BaseModel):
    status: str              # "ok" | "warning" | "error"
    checks_passed: int
    checks_failed: int
    error_message: Optional[str] = None


class PatchBundle(BaseModel):
    nginx: str
    apache: str
    dns: str


class ScanResponse(BaseModel):
    scan_id: Optional[int] = None
    domain: str
    normalized_url: str
    resolved_ip: str
    score: int = Field(..., ge=0, le=100)
    grade: str
    duration_ms: int
    scanned_at: datetime
    module_summary: Dict[str, ModuleSummary]
    findings: List[FindingSchema]
    patch_bundle: PatchBundle


class ScanListItem(BaseModel):
    scan_id: int
    domain: str
    score: int
    grade: str
    findings_count: int
    scanned_at: datetime