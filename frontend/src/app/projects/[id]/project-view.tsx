"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { use, useEffect, useRef, useState } from "react";

import { formatTime, StatusText } from "@/components/status-text";
import * as api from "@/lib/api";

const MAX_MB = 50;

export function ProjectView({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  const router = useRouter();
  const [project, setProject] = useState<api.Project | null>(null);
  const [scans, setScans] = useState<api.Scan[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    Promise.all([api.getProject(id), api.listProjectScans(id)])
      .then(([p, s]) => {
        setProject(p);
        setScans(s);
      })
      .catch((e: Error) => setError(e.message));
  }, [id]);

  if (error) return <p className="rounded bg-red-50 px-3 py-2 text-red-800">{error}</p>;
  if (!project || !scans) return <p className="text-slate-500">Loading…</p>;

  async function toggleKeep() {
    try {
      setProject(await api.updateProject(id, { keep_code: !project!.keep_code }));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  async function remove() {
    if (!confirm(`Delete project "${project!.name}" and all its scans? This cannot be undone.`)) return;
    try {
      await api.deleteProject(id);
      router.push("/");
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  return (
    <div className="space-y-8">
      <div>
        <Link href="/" className="text-sm text-emerald-800 hover:underline">
          ← All projects
        </Link>
        <h1 className="mt-1 text-2xl font-bold">{project.name}</h1>
      </div>

      <UploadForm projectId={id} />

      <section>
        <h2 className="text-lg font-semibold">Scan history</h2>
        {scans.length === 0 ? (
          <p className="mt-2 text-sm text-slate-500">No scans yet.</p>
        ) : (
          <table className="mt-3 w-full overflow-hidden rounded-lg border border-slate-200 bg-white text-sm">
            <thead className="bg-slate-100 text-left text-slate-600">
              <tr>
                <th className="px-3 py-2">Code</th>
                <th className="px-3 py-2">When</th>
                <th className="px-3 py-2">Status</th>
                <th className="px-3 py-2">Critical</th>
                <th className="px-3 py-2">High</th>
                <th className="px-3 py-2">Medium</th>
                <th className="px-3 py-2">Low</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {scans.map((s) => (
                <tr key={s.id} className="hover:bg-slate-50">
                  <td className="px-3 py-2">
                    <Link href={`/scans/${s.id}`} className="font-medium text-emerald-800 hover:underline">
                      {s.original_filename ?? "upload.zip"}
                    </Link>
                  </td>
                  <td className="px-3 py-2 text-slate-600">{formatTime(s.created_at)}</td>
                  <td className="px-3 py-2">
                    <StatusText status={s.status} />
                  </td>
                  {(["critical", "high", "medium", "low"] as const).map((sev) => (
                    <td key={sev} className="px-3 py-2">
                      {s.status === "done" ? s.counts[sev] : "–"}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section className="space-y-3 rounded-lg border border-slate-200 bg-white p-4 text-sm">
        <h2 className="font-semibold">Project settings</h2>
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={project.keep_code} onChange={toggleKeep} />
          Keep uploaded code after scans (off = code is deleted as soon as the scan ends)
        </label>
        <button type="button" onClick={remove} className="rounded border border-red-300 px-3 py-1 text-red-700 hover:bg-red-50">
          Delete project
        </button>
      </section>
    </div>
  );
}

function UploadForm({ projectId }: { projectId: string }) {
  const router = useRouter();
  const [kind, setKind] = useState<"zip" | "github">("zip");
  const [file, setFile] = useState<File | null>(null);
  const [repoUrl, setRepoUrl] = useState("");
  const [branch, setBranch] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (kind === "zip") {
      if (!file) return setError("Please choose a ZIP file.");
      if (!file.name.toLowerCase().endsWith(".zip")) return setError("Only .zip files are accepted.");
      if (file.size > MAX_MB * 1024 * 1024) return setError(`The ZIP must be ${MAX_MB} MB or smaller.`);
    } else if (!repoUrl.trim()) {
      return setError("Please paste the repository link, for example https://github.com/owner/repository");
    }
    if (!confirmed) return setError("Please confirm that you own this code or have permission to scan it.");
    setBusy(true);
    try {
      // The server checks the link again; the browser check above is only for quick feedback.
      const { scan_id } =
        kind === "zip"
          ? await api.uploadZip(projectId, file!, confirmed)
          : await api.scanGithub(projectId, repoUrl.trim(), branch, confirmed);
      // Next keeps this page's state when the user comes back, so reset the form now.
      setFile(null);
      setRepoUrl("");
      setBranch("");
      setConfirmed(false);
      if (fileInput.current) fileInput.current.value = "";
      router.push(`/scans/${scan_id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={onSubmit} className="max-w-xl space-y-4 rounded-lg border border-slate-200 bg-white p-5">
      <h2 className="font-semibold">New scan</h2>
      <fieldset className="flex gap-5 text-sm">
        <legend className="sr-only">Where is the code?</legend>
        <label className="flex items-center gap-2">
          <input type="radio" name="kind" checked={kind === "zip"} onChange={() => setKind("zip")} />
          Upload a ZIP file
        </label>
        <label className="flex items-center gap-2">
          <input type="radio" name="kind" checked={kind === "github"} onChange={() => setKind("github")} />
          Public GitHub link
        </label>
      </fieldset>
      <div hidden={kind !== "zip"}>
        <label htmlFor="zip" className="block text-sm font-medium">
          Website code (.zip, up to {MAX_MB} MB)
        </label>
        <input
          id="zip"
          ref={fileInput}
          type="file"
          accept=".zip,application/zip"
          onChange={(e) => setFile(e.target.files?.[0] ?? null)}
          className="mt-1 block w-full text-sm file:mr-3 file:rounded file:border-0 file:bg-slate-100 file:px-3 file:py-2"
        />
      </div>
      <div hidden={kind !== "github"} className="space-y-3">
        <div>
          <label htmlFor="repo-url" className="block text-sm font-medium">
            Repository link
          </label>
          <input
            id="repo-url"
            type="url"
            inputMode="url"
            placeholder="https://github.com/owner/repository"
            value={repoUrl}
            onChange={(e) => setRepoUrl(e.target.value)}
            className="mt-1 block w-full rounded border border-slate-300 px-3 py-2 text-sm"
          />
        </div>
        <div>
          <label htmlFor="repo-branch" className="block text-sm font-medium">
            Branch <span className="font-normal text-slate-500">(optional; empty = default branch)</span>
          </label>
          <input
            id="repo-branch"
            value={branch}
            onChange={(e) => setBranch(e.target.value)}
            className="mt-1 block w-full rounded border border-slate-300 px-3 py-2 text-sm"
          />
        </div>
        <p className="text-xs text-slate-500">
          Only public repositories on github.com (up to {MAX_MB} MB). For a private repository, download it as a
          ZIP and upload that.
        </p>
      </div>
      <label className="flex items-start gap-2 text-sm">
        <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} className="mt-0.5" />
        <span>I own this code or have the owner&apos;s permission to scan it.</span>
      </label>
      {error && (
        <p data-testid="form-error" className="rounded bg-red-50 px-3 py-2 text-sm text-red-800">
          {error}
        </p>
      )}
      <button
        type="submit"
        disabled={busy}
        className="rounded bg-emerald-700 px-4 py-2 font-medium text-white hover:bg-emerald-800 disabled:opacity-60"
      >
        {busy ? (kind === "zip" ? "Uploading…" : "Starting…") : "Scan code"}
      </button>
      <p className="text-xs text-slate-500">CodeRakshak reads your code but never runs it.</p>
    </form>
  );
}
