"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";

import * as api from "@/lib/api";

import { useAuth } from "./auth-provider";

export function AuthForm({ mode }: { mode: "login" | "register" }) {
  const router = useRouter();
  const { signIn } = useAuth();
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const isRegister = mode === "register";

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (isRegister && password.length < 10) return setError("Password must be at least 10 characters.");
    setBusy(true);
    try {
      const me = isRegister ? await api.register(email, password, name) : await api.login(email, password);
      signIn(me);
      router.push("/");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  }

  const input = "mt-1 block w-full rounded border border-slate-300 px-3 py-2";
  return (
    <form onSubmit={onSubmit} className="mx-auto max-w-sm space-y-4 rounded-lg border border-slate-200 bg-white p-6">
      <h1 className="text-xl font-bold">{isRegister ? "Create an account" : "Log in"}</h1>
      {isRegister && (
        <label className="block text-sm font-medium">
          Your name
          <input className={input} value={name} onChange={(e) => setName(e.target.value)} required maxLength={100} />
        </label>
      )}
      <label className="block text-sm font-medium">
        E-mail
        <input
          className={input}
          type="email"
          autoComplete="email"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          required
        />
      </label>
      <label className="block text-sm font-medium">
        Password
        <input
          className={input}
          type="password"
          autoComplete={isRegister ? "new-password" : "current-password"}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          required
          maxLength={128}
        />
        {isRegister && <span className="mt-1 block text-xs text-slate-500">At least 10 characters.</span>}
      </label>
      {error && (
        <p data-testid="form-error" className="rounded bg-red-50 px-3 py-2 text-sm text-red-800">
          {error}
        </p>
      )}
      <button
        type="submit"
        disabled={busy}
        className="w-full rounded bg-emerald-700 px-4 py-2 font-medium text-white hover:bg-emerald-800 disabled:opacity-60"
      >
        {busy ? "Please wait…" : isRegister ? "Create account" : "Log in"}
      </button>
      <p className="text-center text-sm text-slate-600">
        {isRegister ? (
          <>
            Already have an account? <Link href="/login" className="text-emerald-800 underline">Log in</Link>
          </>
        ) : (
          <>
            New here? <Link href="/register" className="text-emerald-800 underline">Create an account</Link>
          </>
        )}
      </p>
    </form>
  );
}
