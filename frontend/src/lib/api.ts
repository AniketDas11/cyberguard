const API_BASE_URL = (import.meta.env["VITE_API_BASE_URL"] || "http://127.0.0.1:8000").replace(
  /\/+$/,
  "",
);

export type AuditSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type AuditGrade = "A" | "B" | "C" | "D" | "F";
export type AuditModule = "tls" | "headers" | "dns" | "surface";

export type ModuleSummary = {
  status: "ok" | "warning" | "error";
  checks_passed: number;
  checks_failed: number;
  error_message?: string | null;
};

export type AuditFinding = {
  module: string;
  code: string;
  cwe_id: string;
  owasp_category: string;
  severity: AuditSeverity;
  title: string;
  technical_detail: string;
  business_impact: string;
  remediation: {
    nginx?: string | null;
    apache?: string | null;
    dns?: string | null;
    general: string;
  };
};

export type ScanResponse = {
  scan_id: number | null;
  domain: string;
  normalized_url: string;
  resolved_ip: string;
  score: number;
  grade: AuditGrade;
  duration_ms: number;
  scanned_at: string;
  module_summary: Record<AuditModule, ModuleSummary>;
  findings: AuditFinding[];
  patch_bundle: {
    nginx: string;
    apache: string;
    dns: string;
  };
};

export type ScanListItem = {
  scan_id: number;
  domain: string;
  score: number;
  grade: string;
  findings_count: number;
  scanned_at: string;
};

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${API_BASE_URL}${path}`, init);
  } catch {
    throw new ApiError("Could not reach the audit service. Check the connection and try again.", 0);
  }

  const contentType = response.headers.get("content-type") ?? "";
  let body: unknown;
  if (contentType.includes("application/json")) {
    body = await response.json().catch(() => null);
  } else {
    body = await response.text().catch(() => "");
  }

  if (!response.ok) {
    let message = typeof body === "string" ? body : "";
    if (body && typeof body === "object") {
      const detail = (body as Record<string, unknown>)["detail"];
      if (typeof detail === "string") {
        message = detail;
      } else if (Array.isArray(detail)) {
        message = detail
          .map((item) => {
            if (item && typeof item === "object") {
              const text = (item as Record<string, unknown>)["msg"];
              return typeof text === "string" ? text : "";
            }
            return "";
          })
          .filter(Boolean)
          .join(" ");
      }
    }
    throw new ApiError(
      message || `The audit service returned an error (${response.status}).`,
      response.status,
    );
  }

  return body as T;
}

export async function checkApiHealth(): Promise<void> {
  await request<unknown>("/health");
}

export function createScan(url: string, authorized: boolean): Promise<ScanResponse> {
  return request<ScanResponse>("/api/v1/scan", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url, authorized }),
  });
}

export function getRecentScans(): Promise<ScanListItem[]> {
  return request<ScanListItem[]>("/api/v1/scans?limit=10");
}

export function getScan(scanId: number): Promise<ScanResponse> {
  return request<ScanResponse>(`/api/v1/scans/${scanId}`);
}
