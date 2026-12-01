import { useEffect, useState } from "react";
import { apiRequest } from "./api/client";

export default function App() {
  const [health, setHealth] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    apiRequest("/health")
      .then((data) => setHealth(data))
      .catch((err) => setError(err.message));
  }, []);

  return (
    <main className="min-h-screen flex items-center justify-center p-6">
      <section className="w-full max-w-xl rounded-2xl border border-slate-800 bg-slate-900/80 p-8 shadow-2xl">
        <div className="flex items-center justify-between gap-4">
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Secure File Sharing System
          </h1>
          <span className="rounded-full bg-emerald-500/15 px-3 py-1 text-xs font-medium text-emerald-300 border border-emerald-500/30">
            Step 1 Setup
          </span>
        </div>

        <p className="mt-3 text-sm text-slate-400">
          AES-256-GCM file encryption, RSA-2048 OAEP key wrapping, RSA-PSS
          signatures, RBAC, and hash-chained audit logging.
        </p>

        <div className="mt-6 rounded-xl border border-slate-800 bg-slate-950/70 p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
            Backend API Status
          </p>
          {health ? (
            <div className="mt-2 flex items-center gap-2 text-sm text-emerald-400">
              <span className="h-2.5 w-2.5 rounded-full bg-emerald-400" />
              <span>
                Connected to <strong>{health.service}</strong> (v{health.version})
              </span>
            </div>
          ) : error ? (
            <div className="mt-2 text-sm text-rose-400">
              Backend unreachable: {error}
            </div>
          ) : (
            <div className="mt-2 text-sm text-slate-400">
              Checking /api/health...
            </div>
          )}
        </div>
      </section>
    </main>
  );
}
