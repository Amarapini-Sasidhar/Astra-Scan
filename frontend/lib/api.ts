export const API = process.env.NEXT_PUBLIC_API_URL || "";

declare global {
  interface Window {
    pywebview?: {
      api?: {
        download_report?: (path: string, fallbackName: string) => Promise<{ ok?: boolean; cancelled?: boolean; message?: string; path?: string }>;
      };
    };
  }
}

export function apiBase() {
  if (process.env.NEXT_PUBLIC_API_URL) return process.env.NEXT_PUBLIC_API_URL;
  if (typeof window === "undefined") return "";
  if (window.location.port === "3011" || window.location.port === "3001" || window.location.port === "3000") {
    return `${window.location.protocol}//${window.location.hostname}:8011`;
  }
  return "";
}

export type ScanMeta = {
  id: string;
  target: string;
  status: string;
  phase: string;
  progress: number;
  created_at: string;
  updated_at: string;
  findings_count: number;
};

export type ScanFinding = {
  title: string;
  severity: string;
  risk_score?: number;
  category: string;
  description: string;
  remediation: string;
  confidence: string;
  confidence_code?: number;
  cwe_id?: string | null;
  cve_ids?: string[];
  owasp_category?: string | null;
  alert_ref?: string;
  fingerprint?: string;
  url: string;
  references?: string[];
  classification?: {
    model?: string;
    predicted_severity?: string;
    predicted_confidence?: string;
    rationale?: string[];
  };
  evidence: {
    payload?: string;
    status_code?: number | null;
    response_time_ms?: number | null;
    request_parameters?: Record<string, string>;
    response_excerpt?: string | null;
    response_headers?: Record<string, string>;
    notes?: string[];
  };
  instance_count?: number;
  affected_urls?: string[];
};

export type ScanDetail = {
  id: string;
  target: string;
  status: string;
  phase: string;
  progress: number;
  created_at: string;
  updated_at: string;
  findings: ScanFinding[];
  endpoints: Array<Record<string, unknown>>;
  logs: Array<{ time?: string; ts?: string; level: string; message: string }>;
  summary: Record<string, any>;
  error?: string | null;
  reports: Record<string, string>;
};

export function reportTitleFromTarget(target: string) {
  const cleaned = String(target || "")
    .replace(/^https?:\/\//i, "")
    .replace(/\/.*$/, "")
    .trim();
  return cleaned ? `${cleaned} Astra-Scan` : "Astra-Scan Report";
}

export function sortFindingsByPriority<T extends { severity?: string; risk_score?: number; instance_count?: number; title?: string }>(findings: T[]) {
  const severityOrder: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  return [...findings].sort((left, right) => {
    const severityDelta =
      (severityOrder[String(left.severity || "info").toLowerCase()] ?? 5) -
      (severityOrder[String(right.severity || "info").toLowerCase()] ?? 5);
    if (severityDelta !== 0) return severityDelta;
    const riskDelta = Number(right.risk_score || 0) - Number(left.risk_score || 0);
    if (riskDelta !== 0) return riskDelta;
    const instanceDelta = Number(right.instance_count || 1) - Number(left.instance_count || 1);
    if (instanceDelta !== 0) return instanceDelta;
    return String(left.title || "").localeCompare(String(right.title || ""));
  });
}

export type DashboardData = {
  total_scans: number;
  latest_scan: ScanMeta | null;
  scans: ScanMeta[];
  health: Record<string, string>;
  queue: Record<string, string | number>;
};

export type AuthState = {
  authenticated: boolean;
  consent_required: boolean;
  legal_version: string;
  user: null | {
    id: string;
    email: string;
    accepted_legal_version: string;
    accepted_terms_at?: string | null;
    accepted_privacy_at?: string | null;
    created_at?: string | null;
    last_login_at?: string | null;
  };
};

export type ScheduleItem = {
  id: string;
  target: string;
  scheduled_at?: string;
  run_at?: string;
  status: string;
  job_id?: string | null;
};

async function apiFetch(path: string, init?: RequestInit) {
  const response = await fetch(`${apiBase()}${path}`, {
    cache: "no-store",
    credentials: "include",
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers || {}),
    },
  });
  if (response.status === 401 && typeof window !== "undefined") {
    window.sessionStorage.removeItem("authenticated");
    window.sessionStorage.removeItem("authenticated_email");
    window.location.href = "/auth/login";
  }
  return response;
}

export async function getJSON<T>(path: string): Promise<T> {
  const res = await apiFetch(path, { method: "GET" });
  if (!res.ok) throw new Error(await res.text());
  return res.json();
}

export async function postJSON<T>(path: string, body?: unknown): Promise<T> {
  const res = await apiFetch(path, {
    method: "POST",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!res.ok) throw new Error(await res.text());
  return res.json();
}

export async function deletePath(path: string): Promise<void> {
  const res = await apiFetch(path, { method: "DELETE" });
  if (!res.ok) throw new Error(await res.text());
}

export async function downloadApiFile(path: string, fallbackName: string): Promise<void> {
  if (typeof window !== "undefined" && window.pywebview?.api?.download_report) {
    const result = await window.pywebview.api.download_report(path, fallbackName);
    if (result?.ok || result?.cancelled) return;
    throw new Error(result?.message || "Failed to download report");
  }

  const url = `${apiBase()}${path}`;
  try {
    const response = await fetch(url, {
      credentials: "include",
    });
    if (!response.ok) throw new Error(await response.text());
    const blob = await response.blob();
    const disposition = response.headers.get("content-disposition") || "";
    const match = disposition.match(/filename="?([^"]+)"?/i);
    const filename = match?.[1] || fallbackName;
    const objectUrl = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = objectUrl;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(objectUrl);
    return;
  } catch {
    const link = document.createElement("a");
    link.href = url;
    link.download = fallbackName;
    link.target = "_blank";
    link.rel = "noopener";
    document.body.appendChild(link);
    link.click();
    link.remove();
  }
}
