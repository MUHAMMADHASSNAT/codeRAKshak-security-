import type { Metadata } from "next";
import Link from "next/link";
import "./globals.css";

export const metadata: Metadata = {
  title: "CodeRakshak",
  description: "Source-code security audit for small business websites (PHP and Node.js)",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" className="h-full antialiased">
      <body className="min-h-full flex flex-col bg-slate-50 text-slate-900">
        <header className="border-b border-slate-200 bg-white">
          <div className="mx-auto flex max-w-5xl items-center justify-between px-4 py-3">
            <Link href="/" className="text-lg font-bold text-emerald-800">
              CodeRakshak
            </Link>
            <span className="text-sm text-slate-500">PHP &amp; Node.js code security audit</span>
          </div>
        </header>
        <main className="mx-auto w-full max-w-5xl flex-1 px-4 py-8">{children}</main>
        <footer className="border-t border-slate-200 py-4 text-center text-xs text-slate-500">
          Defensive source-code analysis only. A clean scan is not proof that code is secure.
        </footer>
      </body>
    </html>
  );
}
