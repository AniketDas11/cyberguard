import React, { useState } from "react";
import { loginUser, registerUser, type AuthResponse, type UserRole } from "../lib/api";

interface AuthModalProps {
  onClose: () => void;
  onAuthSuccess: (auth: AuthResponse) => void;
}

type AuthTab = "signin" | "signup";

export const AuthModal: React.FC<AuthModalProps> = ({ onClose, onAuthSuccess }) => {
  const [tab, setTab] = useState<AuthTab>("signin");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [role, setRole] = useState<UserRole>("citizen");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const auth =
        tab === "signin"
          ? await loginUser({ email: email.trim(), password })
          : await registerUser({
              email: email.trim(),
              full_name: fullName.trim(),
              password,
              role,
            });
      onAuthSuccess(auth);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleDemoLogin = async (demoEmail: string, demoPassword: string) => {
    setSubmitting(true);
    setError(null);
    try {
      const auth = await loginUser({ email: demoEmail, password: demoPassword });
      onAuthSuccess(auth);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Demo login failed.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4">
      <div
        className="max-h-[90vh] w-full max-w-md overflow-y-auto rounded-xl bg-white p-6 shadow-xl"
        role="dialog"
        aria-modal="true"
        aria-labelledby="auth-modal-title"
      >
        <div className="flex items-start justify-between gap-4 border-b border-slate-200 pb-4">
          <div>
            <span className="inline-block rounded bg-slate-900 px-2.5 py-0.5 text-xs font-semibold text-white">
              CyberGuard Account
            </span>
            <h3 id="auth-modal-title" className="mt-1.5 text-lg font-bold text-slate-900">
              {tab === "signin" ? "Sign in to your workspace" : "Create a CyberGuard account"}
            </h3>
            <p className="mt-0.5 text-xs text-slate-600">
              Track your scans, link checks, and authorized remote patches.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md px-2.5 py-1 text-sm font-semibold text-slate-500 hover:bg-slate-100"
          >
            Close
          </button>
        </div>

        <div
          className="mt-4 grid grid-cols-2 rounded-lg border border-slate-200 bg-slate-100 p-1"
          role="tablist"
          aria-label="Authentication mode"
        >
          <button
            type="button"
            role="tab"
            aria-selected={tab === "signin"}
            onClick={() => {
              setTab("signin");
              setError(null);
            }}
            className={`rounded-md py-1.5 text-xs font-semibold transition ${
              tab === "signin"
                ? "bg-white text-slate-900 shadow-2xs"
                : "text-slate-600 hover:text-slate-900"
            }`}
          >
            Sign In
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "signup"}
            onClick={() => {
              setTab("signup");
              setError(null);
            }}
            className={`rounded-md py-1.5 text-xs font-semibold transition ${
              tab === "signup"
                ? "bg-white text-slate-900 shadow-2xs"
                : "text-slate-600 hover:text-slate-900"
            }`}
          >
            Sign Up
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-4 space-y-4">
          {tab === "signup" && (
            <div>
              <label className="block text-xs font-semibold text-slate-700" htmlFor="auth-full-name">
                Full Name
              </label>
              <input
                id="auth-full-name"
                type="text"
                required
                minLength={2}
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="e.g. Aarav Sharma"
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
              />
            </div>
          )}

          <div>
            <label className="block text-xs font-semibold text-slate-700" htmlFor="auth-email">
              Email Address
            </label>
            <input
              id="auth-email"
              type="email"
              required
              autoComplete="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="you@example.com"
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-700" htmlFor="auth-password">
              Password
            </label>
            <input
              id="auth-password"
              type="password"
              required
              minLength={tab === "signup" ? 6 : 1}
              autoComplete={tab === "signin" ? "current-password" : "new-password"}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder={tab === "signup" ? "Minimum 6 characters" : "Enter password"}
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
            />
          </div>

          {tab === "signup" && (
            <div>
              <span className="block text-xs font-semibold text-slate-700">Account Role</span>
              <div className="mt-1.5 grid grid-cols-2 gap-2.5">
                <button
                  type="button"
                  onClick={() => setRole("citizen")}
                  className={`rounded-lg border p-3 text-left transition ${
                    role === "citizen"
                      ? "border-blue-600 bg-blue-50 text-blue-950"
                      : "border-slate-200 bg-white text-slate-700 hover:bg-slate-50"
                  }`}
                >
                  <div className="text-xs font-bold">Citizen</div>
                  <div className="mt-0.5 text-[11px] opacity-80">Link Shield &amp; scam checks</div>
                </button>
                <button
                  type="button"
                  onClick={() => setRole("enterprise")}
                  className={`rounded-lg border p-3 text-left transition ${
                    role === "enterprise"
                      ? "border-emerald-700 bg-emerald-50 text-emerald-950"
                      : "border-slate-200 bg-white text-slate-700 hover:bg-slate-50"
                  }`}
                >
                  <div className="text-xs font-bold">Enterprise</div>
                  <div className="mt-0.5 text-[11px] opacity-80">Website audits &amp; auto-fix</div>
                </button>
              </div>
            </div>
          )}

          {error && (
            <div
              className="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs font-medium text-red-800"
              role="alert"
            >
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-slate-800 disabled:opacity-50"
          >
            {submitting
              ? tab === "signin"
                ? "Signing in..."
                : "Creating account..."
              : tab === "signin"
                ? "Sign In"
                : "Create Account"}
          </button>
        </form>

        <div className="mt-5 border-t border-slate-200 pt-4">
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">
            One-Click Demo Access
          </p>
          <div className="mt-2.5 grid grid-cols-1 gap-2 sm:grid-cols-2">
            <button
              type="button"
              disabled={submitting}
              onClick={() => void handleDemoLogin("citizen@cyberguard.in", "Citizen@2026")}
              className="rounded-lg border border-blue-200 bg-blue-50 px-3 py-2 text-left transition hover:bg-blue-100 disabled:opacity-50"
            >
              <div className="text-xs font-bold text-blue-900">Demo Citizen</div>
              <div className="truncate font-mono text-[10px] text-blue-700">
                citizen@cyberguard.in
              </div>
            </button>
            <button
              type="button"
              disabled={submitting}
              onClick={() => void handleDemoLogin("owner@sharmabakery.in", "Enterprise@2026")}
              className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-left transition hover:bg-emerald-100 disabled:opacity-50"
            >
              <div className="text-xs font-bold text-emerald-900">Demo Enterprise</div>
              <div className="truncate font-mono text-[10px] text-emerald-700">
                owner@sharmabakery.in
              </div>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
