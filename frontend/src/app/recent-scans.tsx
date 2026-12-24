"use client";

import Link from "next/link";
import { useEffect, useState } from "react";

import { listScans, type Scan } from "@/lib/api";

export function RecentScans() {
  const [scans, setScans] = useState<Scan[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    listScans()
      .then(setScans)
      .catch((e: Error) => setError(e.message));
  }, []);

  if (error) return <p className="text-sm text-red-700">{error}</p>;
  if (!scans) return <p className="text-sm text-slate-500">Loading…</p>;
  if (scans.length === 0) return <p className="text-sm text-slate-500">No scans yet.</p>;

  return (
    <ul className="divide-y divide-slate-200 rounded-lg border border-slate-200 bg-white">
      {scans.map((s) => {
        const total = Object.values(s.counts).reduce((a, b) => a + b, 0);
        return (
          <li key={s.id}>
            <Link href={`/scans/${s.id}`} className="flex items-center justify-between px-4 py-3 hover:bg-slate-50">
              <span className="font-medium">{s.original_filename ?? "upload.zip"}</span>
              <span className="text-sm text-slate-500">
                {s.status === "done" ? `${total} findings` : s.status} ·{" "}
                {new Date(s.created_at).toLocaleString()}
              </span>
            </Link>
          </li>
        );
      })}
    </ul>
  );
}
