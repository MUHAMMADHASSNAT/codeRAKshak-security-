import type { Scan } from "@/lib/api";

const STYLES: Record<Scan["status"], string> = {
  queued: "text-slate-600",
  downloading: "text-sky-700",
  extracting: "text-sky-700",
  scanning: "text-sky-700",
  done: "text-emerald-700",
  failed: "text-red-700",
};

export function StatusText({ status }: { status: Scan["status"] }) {
  return <span className={`font-medium ${STYLES[status]}`}>{status}</span>;
}

export function formatTime(iso: string) {
  return new Date(iso).toLocaleString();
}
