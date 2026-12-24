"use client";

import Link from "next/link";
import { createContext, useCallback, useContext, useEffect, useState } from "react";

import * as api from "@/lib/api";

type AuthState = {
  me: api.Me | null;
  loading: boolean;
  error: string | null;
  signIn: (me: api.Me) => void;
  signOut: () => Promise<void>;
};

const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [me, setMe] = useState<api.Me | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .getSession()
      .then((s) => {
        setMe(s.me);
        api.setCsrfToken(s.me?.csrf_token ?? null);
      })
      .catch((e: Error) => setError(e.message))
      .finally(() => setLoading(false));
  }, []);

  const signIn = useCallback((m: api.Me) => {
    api.setCsrfToken(m.csrf_token);
    setMe(m);
  }, []);

  const signOut = useCallback(async () => {
    try {
      await api.logout();
    } finally {
      api.setCsrfToken(null);
      setMe(null);
    }
  }, []);

  return (
    <AuthContext.Provider value={{ me, loading, error, signIn, signOut }}>{children}</AuthContext.Provider>
  );
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}

/** Renders children only for a logged-in user; otherwise a prompt to log in. */
export function RequireLogin({ children }: { children: React.ReactNode }) {
  const { me, loading, error } = useAuth();
  if (loading) return <p className="text-slate-500">Loading…</p>;
  if (error) return <p className="rounded bg-red-50 px-3 py-2 text-red-800">{error}</p>;
  if (!me)
    return (
      <p className="text-slate-700">
        Please{" "}
        <Link href="/login" className="font-medium text-emerald-800 underline">
          log in
        </Link>{" "}
        to continue.
      </p>
    );
  return <>{children}</>;
}
