import { Suspense } from "react";

import { RequireLogin } from "@/components/auth-provider";

import { ScanView } from "./scan-view";

export default function ScanPage({ params }: PageProps<"/scans/[id]">) {
  return (
    <Suspense fallback={<p className="text-slate-500">Loading…</p>}>
      <RequireLogin>
        <ScanView params={params} />
      </RequireLogin>
    </Suspense>
  );
}
