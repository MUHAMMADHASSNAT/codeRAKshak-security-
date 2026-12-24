import type { Metadata } from "next";

import { AuthProvider } from "@/components/auth-provider";
import { SiteHeader } from "@/components/site-header";

import "./globals.css";

export const metadata: Metadata = {
  title: "CodeRakshak",
  description: "Source-code security audit for small business websites (PHP and Node.js)",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" className="h-full antialiased">
      <body className="min-h-full flex flex-col bg-slate-50 text-slate-900">
        <AuthProvider>
          <SiteHeader />
          <main className="mx-auto w-full max-w-5xl flex-1 px-4 py-8">{children}</main>
        </AuthProvider>
        <footer className="border-t border-slate-200 py-4 text-center text-xs text-slate-500">
          Defensive source-code analysis only. A clean scan is not proof that code is secure.
        </footer>
      </body>
    </html>
  );
}
