export const API_URL = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";

export type Severity = "critical" | "high" | "medium" | "low";

export type Scan = {
  id: string;
  status: "queued" | "extracting" | "scanning" | "done" | "failed";
  error: string | null;
  sandbox_mode: string;
  original_filename: string | null;
  file_count: number | null;
  files_scanned: number | null;
  scanner_errors: number | null;
  duration_ms: number | null;
  tool_versions: { semgrep?: string; rules?: string };
  code_deleted: boolean;
  created_at: string;
  finished_at: string | null;
  counts: Record<Severity, number>;
};

export type Finding = {
  id: string;
  tool: string;
  category: string;
  cwe: string | null;
  severity: Severity;
  file_path: string;
  start_line: number;
  end_line: number;
  message: string;
  snippet: string;
  rule_ids: string[];
  fingerprint: string;
};

export const ACTIVE_STATUSES: Scan["status"][] = ["queued", "extracting", "scanning"];

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${API_URL}${path}`, { cache: "no-store", ...init });
  } catch {
    throw new Error(`Cannot reach the CodeRakshak API at ${API_URL}. Is the backend running?`);
  }
  if (!res.ok) {
    let detail = `${res.status} ${res.statusText}`;
    try {
      const body = await res.json();
      if (typeof body.detail === "string") detail = body.detail;
    } catch {
      /* not JSON */
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export function uploadZip(file: File, ownershipConfirmed: boolean) {
  const form = new FormData();
  form.append("file", file);
  form.append("ownership_confirmed", ownershipConfirmed ? "true" : "false");
  return request<{ scan_id: string; status: string }>("/api/v1/scans", { method: "POST", body: form });
}

export const listScans = () => request<Scan[]>("/api/v1/scans");
export const getScan = (id: string) => request<Scan>(`/api/v1/scans/${encodeURIComponent(id)}`);
export const getFindings = (id: string) =>
  request<Finding[]>(`/api/v1/scans/${encodeURIComponent(id)}/findings`);

export const CATEGORY_LABELS: Record<string, string> = {
  sql_injection: "SQL injection",
  xss: "Cross-site scripting (XSS)",
  hardcoded_secret: "Hardcoded secret",
  weak_password_hashing: "Weak password hashing",
  weak_crypto: "Weak cryptography / hash",
  unsafe_file_upload: "Unsafe file upload",
  path_traversal: "Path traversal / file inclusion",
  missing_csrf: "Missing CSRF protection",
  vulnerable_dependency: "Vulnerable dependency",
  command_injection: "Command injection",
  code_injection: "Code injection (eval)",
  ssrf: "Server-side request forgery",
  insecure_deserialization: "Insecure deserialization",
  open_redirect: "Open redirect",
  other: "Other",
};
