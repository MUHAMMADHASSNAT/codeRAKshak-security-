"use client";

import Link from "next/link";
import { use, useEffect, useState } from "react";

import { SeverityBadge } from "@/components/severity-badge";
import {
  ACTIVE_STATUSES,
  CATEGORY_LABELS,
  getFindings,
  getScan,
  STATUS_LABELS,
  type Finding,
  type Scan,
  type Severity,
} from "@/lib/api";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

export function ScanView({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  const [scan, setScan] = useState<Scan | null>(null);
  const [findings, setFindings] = useState<Finding[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let stopped = false;
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      try {
        const s = await getScan(id);
        if (stopped) return;
        setScan(s);
        if (ACTIVE_STATUSES.includes(s.status)) {
          timer = setTimeout(poll, 2000);
        } else if (s.status === "done") {
          const f = await getFindings(id);
          if (!stopped) setFindings(f);
        }
      } catch (e) {
        if (!stopped) setError(e instanceof Error ? e.message : String(e));
      }
    }
    poll();
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }, [id]);

  if (error) return <p className="rounded bg-red-50 px-3 py-2 text-red-800">{error}</p>;
  if (!scan) return <p className="text-slate-500">Loading…</p>;

  return (
    <div className="space-y-6">
      <div>
        <Link href={`/projects/${scan.project_id}`} className="text-sm text-emerald-800 hover:underline">
          ← {scan.project_name}
        </Link>
        <h1 className="mt-1 text-2xl font-bold">{scan.original_filename ?? "Uploaded code"}</h1>
        {scan.source_kind === "github" && scan.repo_url && (
          <p data-testid="repo-info" className="mt-1 text-sm text-slate-600">
            {/* repo_url is built by the server from a checked owner/repo, always https://github.com/... */}
            <a href={scan.repo_url} target="_blank" rel="noopener noreferrer" className="text-emerald-800 hover:underline">
              {scan.repo_url}
            </a>
            {" · "}
            {scan.repo_branch ? `branch ${scan.repo_branch}` : "default branch"}
            {scan.commit_sha && (
              <>
                {" · commit "}
                <a
                  href={`${scan.repo_url}/tree/${scan.commit_sha}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="font-mono text-emerald-800 hover:underline"
                >
                  {scan.commit_sha.slice(0, 7)}
                </a>
              </>
            )}
          </p>
        )}
        <p className="mt-1 text-slate-600">{STATUS_LABELS[scan.status]}</p>
      </div>

      {scan.sandbox_mode === "hosted" && (
        <div role="alert" className="rounded border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-900">
          <strong>Hosted demo mode:</strong> this scan ran as limited processes (memory, CPU, time) inside the
          server&apos;s own container, not in a separate no-network Docker sandbox per scan. Your code was only
          read, never run. For full isolation, run CodeRakshak yourself with Docker (see the README).
        </div>
      )}
      {scan.sandbox_mode !== "docker" && scan.sandbox_mode !== "hosted" && (
        <div role="alert" className="rounded border border-red-300 bg-red-50 px-4 py-3 text-sm text-red-900">
          <strong>Development mode ({scan.sandbox_mode}):</strong> this scan ran directly on the server,
          not inside the isolated Docker sandbox. Do not use this mode for code you do not trust.
        </div>
      )}

      {scan.status === "failed" && (
        <p className="rounded bg-red-50 px-4 py-3 text-red-800">{scan.error}</p>
      )}

      {ACTIVE_STATUSES.includes(scan.status) && (
        <div className="h-2 w-full overflow-hidden rounded bg-slate-200">
          <div className="h-full w-1/3 animate-pulse rounded bg-emerald-600" />
        </div>
      )}

      {scan.status === "done" && (
        <>
          <Summary scan={scan} />
          <FindingList findings={findings} />
        </>
      )}
    </div>
  );
}

function Summary({ scan }: { scan: Scan }) {
  const v = scan.tool_versions;
  return (
    <section className="space-y-3">
      {scan.notes.length > 0 && (
        <ul data-testid="scan-notes" className="space-y-1 rounded border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-950">
          {scan.notes.map((n) => (
            <li key={n}>⚠ {n}</li>
          ))}
        </ul>
      )}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {SEVERITIES.map((s) => (
          <div key={s} className="rounded-lg border border-slate-200 bg-white p-4">
            <SeverityBadge severity={s} />
            <p className="mt-2 text-3xl font-bold">{scan.counts[s] ?? 0}</p>
          </div>
        ))}
      </div>
      <p className="text-sm text-slate-600">
        {scan.files_scanned ?? 0} {scan.files_scanned === 1 ? "file" : "files"} scanned
        {scan.duration_ms != null && ` in ${(scan.duration_ms / 1000).toFixed(1)} s`}
        {scan.scanner_errors ? ` · ${scan.scanner_errors} files could not be fully parsed` : ""}
        {scan.code_deleted && " · your code has been deleted from the server"}
      </p>
      <p className="text-xs text-slate-500">
        Tools: Semgrep {v.semgrep ?? "?"} (rules {v.rules?.slice(0, 7) ?? "?"})
        {v.gitleaks && ` · Gitleaks ${v.gitleaks}`}
        {v["osv-scanner"] && ` · OSV-Scanner ${v["osv-scanner"]} (offline database)`}
      </p>
    </section>
  );
}

const TOOL_LABELS: Record<string, string> = {
  semgrep: "code scan",
  gitleaks: "secret scan",
  "osv-scanner": "dependency scan",
};

function FindingList({ findings }: { findings: Finding[] | null }) {
  if (!findings) return <p className="text-slate-500">Loading findings…</p>;
  if (findings.length === 0)
    return (
      <p className="rounded bg-emerald-50 px-4 py-3 text-emerald-900">
        No problems were found by the scanner rules. This does not prove the code is secure: the
        rules cannot find every kind of problem.
      </p>
    );
  return (
    <section className="space-y-3">
      <h2 className="text-lg font-semibold">Findings ({findings.length})</h2>
      {findings.map((f) => (
        <article key={f.id} className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={f.severity} />
            <span className="font-semibold">{CATEGORY_LABELS[f.category] ?? f.category}</span>
            {f.cwe && <span className="text-xs text-slate-500">{f.cwe}</span>}
            <span className="ml-auto text-xs text-slate-500">
              found by {f.tool.split("+").map((t) => TOOL_LABELS[t] ?? t).join(" + ")}
            </span>
          </div>
          <p className="mt-1 font-mono text-sm text-slate-700">
            {f.file_path}:{f.start_line}
            {f.end_line !== f.start_line && `-${f.end_line}`}
          </p>
          {f.package && (
            <p className="mt-2 text-sm">
              Package <strong className="font-mono">{f.package}</strong> version{" "}
              <span className="font-mono">{f.package_version}</span>
              {f.fixed_version ? (
                <>
                  {" "}→ upgrade to <strong className="font-mono">{f.fixed_version}</strong> or later
                </>
              ) : (
                " (no fixed version listed yet)"
              )}
            </p>
          )}
          <p className="mt-2 text-sm">{f.message}</p>
          {f.snippet && (
            <pre className="mt-2 overflow-x-auto rounded bg-slate-900 p-3 text-xs text-slate-100">
              <code>{f.snippet}</code>
            </pre>
          )}
          {f.advisory_ids.length > 0 ? (
            <p className="mt-2 text-xs text-slate-500">
              Advisories:{" "}
              {f.advisory_ids.map((id, i) => (
                <span key={id}>
                  {i > 0 && ", "}
                  <a
                    href={`https://osv.dev/vulnerability/${encodeURIComponent(id)}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="underline"
                  >
                    {id}
                  </a>
                </span>
              ))}
            </p>
          ) : (
            <p className="mt-2 text-xs text-slate-500">Rules: {f.rule_ids.join(", ")}</p>
          )}
        </article>
      ))}
    </section>
  );
}
