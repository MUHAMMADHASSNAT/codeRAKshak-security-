"use client";

import { use, useEffect, useState } from "react";

import { SeverityBadge } from "@/components/severity-badge";
import {
  ACTIVE_STATUSES,
  CATEGORY_LABELS,
  getFindings,
  getScan,
  type Finding,
  type Scan,
  type Severity,
} from "@/lib/api";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
const STATUS_TEXT: Record<Scan["status"], string> = {
  queued: "Waiting in the queue…",
  extracting: "Checking and unpacking the ZIP safely…",
  scanning: "Scanning the code with Semgrep…",
  done: "Scan finished",
  failed: "Scan failed",
};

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
        <h1 className="text-2xl font-bold">{scan.original_filename ?? "Uploaded code"}</h1>
        <p className="mt-1 text-slate-600">{STATUS_TEXT[scan.status]}</p>
      </div>

      {scan.sandbox_mode !== "docker" && (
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
  return (
    <section className="space-y-3">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {SEVERITIES.map((s) => (
          <div key={s} className="rounded-lg border border-slate-200 bg-white p-4">
            <SeverityBadge severity={s} />
            <p className="mt-2 text-3xl font-bold">{scan.counts[s] ?? 0}</p>
          </div>
        ))}
      </div>
      <p className="text-sm text-slate-600">
        {scan.files_scanned ?? 0} files scanned
        {scan.duration_ms != null && ` in ${(scan.duration_ms / 1000).toFixed(1)} s`} · Semgrep{" "}
        {scan.tool_versions.semgrep ?? "?"} · rules {scan.tool_versions.rules?.slice(0, 7) ?? "?"}
        {scan.scanner_errors ? ` · ${scan.scanner_errors} files could not be fully parsed` : ""}
        {scan.code_deleted && " · your code has been deleted from the server"}
      </p>
    </section>
  );
}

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
          </div>
          <p className="mt-1 font-mono text-sm text-slate-700">
            {f.file_path}:{f.start_line}
            {f.end_line !== f.start_line && `-${f.end_line}`}
          </p>
          <p className="mt-2 text-sm">{f.message}</p>
          {f.snippet && (
            <pre className="mt-2 overflow-x-auto rounded bg-slate-900 p-3 text-xs text-slate-100">
              <code>{f.snippet}</code>
            </pre>
          )}
          <p className="mt-2 text-xs text-slate-500">Rules: {f.rule_ids.join(", ")}</p>
        </article>
      ))}
    </section>
  );
}
