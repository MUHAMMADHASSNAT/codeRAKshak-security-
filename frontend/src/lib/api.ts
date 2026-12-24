// "same-origin": the browser calls /api/... on this site and next.config.ts forwards it to the
// backend (production). Otherwise the full backend URL (development).
const RAW_API_URL = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";
export const API_URL = RAW_API_URL === "same-origin" ? "" : RAW_API_URL.replace(/\/+$/, "");

export type Severity = "critical" | "high" | "medium" | "low";

export type Me = {
  id: string;
  email: string;
  name: string;
  preferred_lang: string;
  created_at: string;
  csrf_token: string;
};

export type Project = {
  id: string;
  name: string;
  keep_code: boolean;
  created_at: string;
  scan_count: number;
  last_scan_status: Scan["status"] | null;
  last_scan_at: string | null;
};

export type Scan = {
  id: string;
  project_id: string;
  project_name: string;
  status: "queued" | "downloading" | "extracting" | "scanning" | "done" | "failed";
  error: string | null;
  sandbox_mode: string;
  source_kind: "zip" | "github";
  original_filename: string | null;
  repo_url: string | null;
  repo_branch: string | null;
  commit_sha: string | null;
  file_count: number | null;
  files_scanned: number | null;
  scanner_errors: number | null;
  duration_ms: number | null;
  tool_versions: {
    semgrep?: string;
    rules?: string;
    gitleaks?: string;
    "osv-scanner"?: string;
    durations_ms?: Record<string, number>;
  };
  notes: string[];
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
  package: string | null;
  package_version: string | null;
  fixed_version: string | null;
  advisory_ids: string[];
};

export const ACTIVE_STATUSES: Scan["status"][] = ["queued", "downloading", "extracting", "scanning"];

export class ApiError extends Error {
  constructor(message: string, public status: number) {
    super(message);
  }
}

// The CSRF token of the current session. Sent with every POST/PATCH/DELETE.
let csrfToken: string | null = null;
export function setCsrfToken(token: string | null) {
  csrfToken = token;
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);
  if (method !== "GET" && csrfToken) headers.set("X-CSRF-Token", csrfToken);
  let res: Response;
  try {
    res = await fetch(`${API_URL}${path}`, { cache: "no-store", credentials: "include", ...init, headers });
  } catch {
    throw new ApiError(`Cannot reach the CodeRakshak API${API_URL ? ` at ${API_URL}` : ""}. Is the backend running?`, 0);
  }
  if (!res.ok) {
    let detail = `${res.status} ${res.statusText}`;
    try {
      const body = await res.json();
      if (typeof body.detail === "string") detail = body.detail;
      else if (Array.isArray(body.detail) && body.detail[0]?.msg) detail = body.detail[0].msg;
    } catch {
      /* not JSON */
    }
    throw new ApiError(detail, res.status);
  }
  if (res.status === 204) return undefined as T;
  return res.json() as Promise<T>;
}

const json = (method: string, body: unknown): RequestInit => ({
  method,
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(body),
});

// auth
export const getSession = () => request<{ logged_in: boolean; me: Me | null }>("/api/v1/auth/session");
export const register = (email: string, password: string, name: string) =>
  request<Me>("/api/v1/auth/register", json("POST", { email, password, name }));
export const login = (email: string, password: string) =>
  request<Me>("/api/v1/auth/login", json("POST", { email, password }));
export const logout = () => request<void>("/api/v1/auth/logout", { method: "POST" });

// projects
export const listProjects = () => request<Project[]>("/api/v1/projects");
export const getProject = (id: string) => request<Project>(`/api/v1/projects/${encodeURIComponent(id)}`);
export const createProject = (name: string, keepCode: boolean) =>
  request<Project>("/api/v1/projects", json("POST", { name, keep_code: keepCode }));
export const updateProject = (id: string, patch: Partial<Pick<Project, "name" | "keep_code">>) =>
  request<Project>(`/api/v1/projects/${encodeURIComponent(id)}`, json("PATCH", patch));
export const deleteProject = (id: string) =>
  request<void>(`/api/v1/projects/${encodeURIComponent(id)}`, { method: "DELETE" });

// scans
export function uploadZip(projectId: string, file: File, ownershipConfirmed: boolean) {
  const form = new FormData();
  form.append("file", file);
  form.append("ownership_confirmed", ownershipConfirmed ? "true" : "false");
  return request<{ scan_id: string; status: string }>(
    `/api/v1/projects/${encodeURIComponent(projectId)}/scans/zip`,
    { method: "POST", body: form },
  );
}
export const scanGithub = (projectId: string, url: string, branch: string, ownershipConfirmed: boolean) =>
  request<{ scan_id: string; status: string }>(
    `/api/v1/projects/${encodeURIComponent(projectId)}/scans/github`,
    json("POST", { url, branch: branch.trim() || null, ownership_confirmed: ownershipConfirmed }),
  );
export const listProjectScans = (projectId: string) =>
  request<Scan[]>(`/api/v1/projects/${encodeURIComponent(projectId)}/scans`);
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

export const STATUS_LABELS: Record<Scan["status"], string> = {
  queued: "Waiting in the queue…",
  downloading: "Downloading the repository from GitHub…",
  extracting: "Checking and unpacking the code safely…",
  scanning: "Scanning: code (Semgrep), secrets (Gitleaks), dependencies (OSV-Scanner)…",
  done: "Scan finished",
  failed: "Scan failed",
};
