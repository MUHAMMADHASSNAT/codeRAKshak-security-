import { RecentScans } from "./recent-scans";
import { UploadForm } from "./upload-form";

export default function Home() {
  return (
    <div className="space-y-10">
      <section>
        <h1 className="text-2xl font-bold">Scan your website&apos;s code</h1>
        <p className="mt-2 max-w-2xl text-slate-600">
          Upload a ZIP of your PHP or Node.js website. CodeRakshak reads the code (it never runs it)
          and lists security problems it finds.
        </p>
        <div className="mt-6">
          <UploadForm />
        </div>
      </section>
      <section>
        <h2 className="text-lg font-semibold">Recent scans</h2>
        <div className="mt-3">
          <RecentScans />
        </div>
      </section>
    </div>
  );
}
