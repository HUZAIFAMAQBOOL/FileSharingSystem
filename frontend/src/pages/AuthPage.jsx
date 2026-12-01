import { useState } from "react";
import { authApi } from "../api/client";
import ToastBanner from "../components/ToastBanner";

export default function AuthPage({ onAuthSuccess, initialNotice, onClearInitialNotice }) {
  const [mode, setMode] = useState("login");
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState(initialNotice || null);

  const switchMode = (nextMode) => {
    setMode(nextMode);
    setNotice(null);
    if (onClearInitialNotice) onClearInitialNotice();
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setNotice(null);

    if (mode === "register") {
      if (password !== confirmPassword) {
        setNotice({ type: "error", message: "Passwords do not match." });
        return;
      }
      setBusy(true);
      try {
        await authApi.register({ username, email, password });
        setMode("login");
        setPassword("");
        setConfirmPassword("");
        setNotice({
          type: "success",
          message:
            "Account created with an RSA-2048 key pair (private key encrypted with scrypt). You can now log in.",
        });
      } catch (err) {
        setNotice({ type: "error", message: err.message });
      } finally {
        setBusy(false);
      }
      return;
    }

    setBusy(true);
    try {
      const data = await authApi.login({ username, password });
      onAuthSuccess(data.user);
    } catch (err) {
      setNotice({ type: "error", message: err.message });
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="min-h-screen flex items-center justify-center px-4 py-12">
      <div className="w-full max-w-md">
        <div className="mb-6 text-center">
          <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-2xl border border-emerald-500/30 bg-emerald-500/15 text-emerald-300">
            <svg className="h-6 w-6" fill="none" stroke="currentColor" strokeWidth="2" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
            </svg>
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            Secure File Sharing System
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Encrypted file vault with RBAC and tamper-evident audit logging
          </p>
        </div>

        <section className="rounded-2xl border border-slate-800 bg-slate-900/80 p-6 shadow-2xl">
          <div className="mb-6 grid grid-cols-2 rounded-xl bg-slate-950 p-1 border border-slate-800">
            <button
              type="button"
              onClick={() => switchMode("login")}
              className={`rounded-lg py-2 text-sm font-medium transition ${
                mode === "login"
                  ? "bg-indigo-600 text-white shadow"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => switchMode("register")}
              className={`rounded-lg py-2 text-sm font-medium transition ${
                mode === "register"
                  ? "bg-indigo-600 text-white shadow"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              Register
            </button>
          </div>

          <ToastBanner notice={notice} onDismiss={() => setNotice(null)} />

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400">
                {mode === "login" ? "Username or Email" : "Username"}
              </label>
              <input
                type="text"
                required
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder={mode === "login" ? "alice or alice@local.test" : "alice (3-32 chars)"}
                className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
              />
            </div>

            {mode === "register" && (
              <div>
                <label className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400">
                  Email
                </label>
                <input
                  type="email"
                  required
                  autoComplete="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="alice@local.test"
                  className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
                />
              </div>
            )}

            <div>
              <label className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400">
                Password
              </label>
              <input
                type="password"
                required
                autoComplete={mode === "login" ? "current-password" : "new-password"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={mode === "register" ? "Min 8 chars, letters + digits" : "••••••••"}
                className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
              />
            </div>

            {mode === "register" && (
              <div>
                <label className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400">
                  Confirm Password
                </label>
                <input
                  type="password"
                  required
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Re-enter password"
                  className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
                />
              </div>
            )}

            {mode === "register" && (
              <p className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
                Your RSA-2048 private key is encrypted using your password (scrypt). There is{" "}
                <strong>no password recovery</strong> in this MVP—forgetting your password makes your
                encrypted files unrecoverable.
              </p>
            )}

            <button
              type="submit"
              disabled={busy}
              className="w-full rounded-xl bg-indigo-600 py-2.5 text-sm font-semibold text-white transition hover:bg-indigo-500 disabled:opacity-50"
            >
              {busy
                ? mode === "login"
                  ? "Unlocking Vault..."
                  : "Generating RSA-2048 Keys..."
                : mode === "login"
                ? "Sign In & Unlock Session"
                : "Create Secure Account"}
            </button>
          </form>
        </section>

        <p className="mt-5 text-center text-xs text-slate-500">
          AES-256-GCM • RSA-2048 OAEP/PSS • Argon2id • scrypt • Hash-Chained Audit Log
        </p>
      </div>
    </main>
  );
}
