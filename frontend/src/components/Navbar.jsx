const ROLE_STYLES = {
  admin: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  user: "bg-indigo-500/15 text-indigo-300 border-indigo-500/30",
  viewer: "bg-cyan-500/15 text-cyan-300 border-cyan-500/30",
};

export default function Navbar({ user, onLogout, loggingOut }) {
  const roleClass = ROLE_STYLES[user.role] || "bg-slate-800 text-slate-300 border-slate-700";

  return (
    <header className="sticky top-0 z-30 border-b border-slate-800 bg-slate-950/90 backdrop-blur">
      <div className="mx-auto flex max-w-6xl items-center justify-between gap-4 px-4 py-3.5 sm:px-6">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-emerald-500/15 border border-emerald-500/30 text-emerald-300">
            <svg className="h-5 w-5" fill="none" stroke="currentColor" strokeWidth="2" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
            </svg>
          </div>
          <div>
            <h1 className="text-base font-semibold tracking-tight text-white">
              Secure File Sharing
            </h1>
            <p className="text-xs text-slate-400">
              AES-256-GCM • RSA-2048 OAEP/PSS • Local HTTPS
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3">
          <div className="hidden text-right sm:block">
            <p className="text-sm font-medium text-slate-100">{user.username}</p>
            <p className="text-xs text-slate-400">{user.email}</p>
          </div>
          <span className={`rounded-full border px-2.5 py-0.5 text-xs font-semibold uppercase tracking-wide ${roleClass}`}>
            {user.role}
          </span>
          <button
            type="button"
            onClick={onLogout}
            disabled={loggingOut}
            className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-slate-600 hover:bg-slate-800 disabled:opacity-50"
          >
            {loggingOut ? "Locking..." : "Logout"}
          </button>
        </div>
      </div>
    </header>
  );
}
