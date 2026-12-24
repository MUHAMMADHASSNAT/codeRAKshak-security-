"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

import { uploadZip } from "@/lib/api";

const MAX_MB = 50;

export function UploadForm() {
  const router = useRouter();
  const [file, setFile] = useState<File | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!file) return setError("Please choose a ZIP file.");
    if (!file.name.toLowerCase().endsWith(".zip")) return setError("Only .zip files are accepted.");
    if (file.size > MAX_MB * 1024 * 1024) return setError(`The ZIP must be ${MAX_MB} MB or smaller.`);
    if (!confirmed) return setError("Please confirm that you own this code or have permission to scan it.");
    setBusy(true);
    try {
      const { scan_id } = await uploadZip(file, confirmed);
      router.push(`/scans/${scan_id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  }

  return (
    <form onSubmit={onSubmit} className="max-w-xl space-y-4 rounded-lg border border-slate-200 bg-white p-5">
      <div>
        <label htmlFor="zip" className="block text-sm font-medium">
          Website code (.zip, up to {MAX_MB} MB)
        </label>
        <input
          id="zip"
          type="file"
          accept=".zip,application/zip"
          onChange={(e) => setFile(e.target.files?.[0] ?? null)}
          className="mt-1 block w-full text-sm file:mr-3 file:rounded file:border-0 file:bg-slate-100 file:px-3 file:py-2"
        />
      </div>
      <label className="flex items-start gap-2 text-sm">
        <input
          type="checkbox"
          checked={confirmed}
          onChange={(e) => setConfirmed(e.target.checked)}
          className="mt-0.5"
        />
        <span>I own this code or have the owner&apos;s permission to scan it.</span>
      </label>
      {error && (
        <p role="alert" className="rounded bg-red-50 px-3 py-2 text-sm text-red-800">
          {error}
        </p>
      )}
      <button
        type="submit"
        disabled={busy}
        className="rounded bg-emerald-700 px-4 py-2 font-medium text-white hover:bg-emerald-800 disabled:opacity-60"
      >
        {busy ? "Uploading…" : "Scan code"}
      </button>
      <p className="text-xs text-slate-500">
        Your code is deleted from the server after the scan.
      </p>
    </form>
  );
}
