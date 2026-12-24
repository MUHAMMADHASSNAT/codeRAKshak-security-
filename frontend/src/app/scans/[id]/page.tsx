import { Suspense } from "react";

import { ScanView } from "./scan-view";

export default function ScanPage({ params }: PageProps<"/scans/[id]">) {
  return (
    <Suspense fallback={<p className="text-slate-500">Loading…</p>}>
      <ScanView params={params} />
    </Suspense>
  );
}
