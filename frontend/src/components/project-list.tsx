"use client";

import Link from "next/link";
import { useEffect, useState } from "react";

import { useAuth } from "./auth-provider";
import { formatTime, StatusText } from "./status-text";
import * as api from "@/lib/api";

export function Projects() {
  const { me, loading } = useAuth();
  if (loading) return <p className="text-slate-500">Loading…</p>;
  if (!me) return <Welcome />;
  return <ProjectList />;
}

function Welcome() {
  return (
    <section className="max-w-2xl space-y-4">
      <h1 className="text-3xl font-bold">Is your website&apos;s code safe?</h1>
      <p className="text-slate-700">
        CodeRakshak reads the source code of your PHP or Node.js website (it never runs it) and lists
        security problems such as SQL injection, cross-site scripting and hardcoded passwords.
      </p>
      <div className="flex gap-3">
        <Link href="/register" className="rounded bg-emerald-700 px-4 py-2 font-medium text-white hover:bg-emerald-800">
          Create a free account
        </Link>
        <Link href="/login" className="rounded border border-slate-300 px-4 py-2 hover:bg-white">
          Log in
        </Link>
      </div>
    </section>
  );
}

function ProjectList() {
  const [projects, setProjects] = useState<api.Project[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [keepCode, setKeepCode] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api.listProjects().then(setProjects).catch((e: Error) => setError(e.message));
  }, []);

  async function onCreate(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const p = await api.createProject(name.trim(), keepCode);
      setProjects((prev) => [p, ...(prev ?? [])]);
      setName("");
      setKeepCode(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-8">
      <section>
        <h1 className="text-2xl font-bold">Your projects</h1>
        <p className="mt-1 text-slate-600">One project per website. Each project keeps its scan history.</p>
      </section>

      <form onSubmit={onCreate} className="flex flex-wrap items-end gap-3 rounded-lg border border-slate-200 bg-white p-4">
        <label className="block flex-1 text-sm font-medium">
          New project name
          <input
            value={name}
            onChange={(e) => setName(e.target.value)}
            maxLength={100}
            placeholder="e.g. Ali Electronics website"
            className="mt-1 block w-full rounded border border-slate-300 px-3 py-2"
          />
        </label>
        <label className="flex items-center gap-2 pb-2 text-sm">
          <input type="checkbox" checked={keepCode} onChange={(e) => setKeepCode(e.target.checked)} />
          Keep uploaded code after scans
        </label>
        <button
          type="submit"
          disabled={busy || !name.trim()}
          className="rounded bg-emerald-700 px-4 py-2 font-medium text-white hover:bg-emerald-800 disabled:opacity-60"
        >
          Create project
        </button>
      </form>

      {error && <p className="rounded bg-red-50 px-3 py-2 text-sm text-red-800">{error}</p>}
      {!projects ? (
        <p className="text-slate-500">Loading…</p>
      ) : projects.length === 0 ? (
        <p className="text-slate-500">No projects yet. Create one above to start scanning.</p>
      ) : (
        <ul className="divide-y divide-slate-200 rounded-lg border border-slate-200 bg-white">
          {projects.map((p) => (
            <li key={p.id}>
              <Link href={`/projects/${p.id}`} className="flex items-center justify-between px-4 py-3 hover:bg-slate-50">
                <span className="font-medium">{p.name}</span>
                <span className="text-sm text-slate-500">
                  {p.scan_count} scan{p.scan_count === 1 ? "" : "s"}
                  {p.last_scan_status && (
                    <>
                      {" · last: "}
                      <StatusText status={p.last_scan_status} />
                      {p.last_scan_at && ` ${formatTime(p.last_scan_at)}`}
                    </>
                  )}
                </span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
