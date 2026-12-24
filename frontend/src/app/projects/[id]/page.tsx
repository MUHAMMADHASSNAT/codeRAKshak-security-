import { Suspense } from "react";

import { RequireLogin } from "@/components/auth-provider";

import { ProjectView } from "./project-view";

export default function ProjectPage({ params }: PageProps<"/projects/[id]">) {
  return (
    <Suspense fallback={<p className="text-slate-500">Loading…</p>}>
      <RequireLogin>
        <ProjectView params={params} />
      </RequireLogin>
    </Suspense>
  );
}
