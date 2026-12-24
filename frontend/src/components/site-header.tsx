"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";

import { useAuth } from "./auth-provider";

export function SiteHeader() {
  const { me, loading, signOut } = useAuth();
  const router = useRouter();

  return (
    <header className="border-b border-slate-200 bg-white">
      <div className="mx-auto flex max-w-5xl items-center justify-between px-4 py-3">
        <Link href="/" className="text-lg font-bold text-emerald-800">
          CodeRakshak
        </Link>
        <nav className="flex items-center gap-4 text-sm">
          {loading ? null : me ? (
            <>
              <span className="text-slate-600">{me.name}</span>
              <button
                type="button"
                onClick={async () => {
                  await signOut();
                  router.push("/login");
                }}
                className="rounded border border-slate-300 px-3 py-1 hover:bg-slate-50"
              >
                Log out
              </button>
            </>
          ) : (
            <>
              <Link href="/login" className="hover:underline">
                Log in
              </Link>
              <Link href="/register" className="rounded bg-emerald-700 px-3 py-1 text-white hover:bg-emerald-800">
                Create account
              </Link>
            </>
          )}
        </nav>
      </div>
    </header>
  );
}
