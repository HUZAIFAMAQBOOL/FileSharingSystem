import { useEffect, useState } from "react";
import { filesApi, formatDate } from "../api/client";
import ToastBanner from "./ToastBanner";

export default function ShareModal({ file, onClose, onSessionExpired }) {
  const [shares, setShares] = useState([]);
  const [candidates, setCandidates] = useState([]);
  const [recipientInput, setRecipientInput] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState(null);

  const loadData = async () => {
    setLoading(true);
    try {
      const [shareRows, userRows] = await Promise.all([
        filesApi.listShares(file.id),
        filesApi.listShareableUsers(),
      ]);
      setShares(shareRows);
      setCandidates(userRows);
    } catch (err) {
      if (err.status === 401) {
        onSessionExpired();
        return;
      }
      setNotice({ type: "error", message: err.message });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [file.id]);

  const sharedIds = new Set(shares.map((s) => s.user_id));
  const availableUsers = candidates.filter((u) => !sharedIds.has(u.id));

  const handleShare = async (e) => {
    e.preventDefault();
    if (!recipientInput.trim()) return;
    setBusy(true);
    setNotice(null);
    try {
      const added = await filesApi.shareFile(file.id, recipientInput.trim());
      setRecipientInput("");
      setNotice({
        type: "success",
        message: `Shared with ${added.username} (AES key re-wrapped with their RSA-2048 public key).`,
      });
      await loadData();
    } catch (err) {
      if (err.status === 401) {
        onSessionExpired();
        return;
      }
      setNotice({ type: "error", message: err.message });
    } finally {
      setBusy(false);
    }
  };

  const handleRevoke = async (recipient) => {
    setBusy(true);
    setNotice(null);
    try {
      await filesApi.revokeShare(file.id, recipient.user_id);
      setNotice({
        type: "info",
        message: `Revoked access for ${recipient.username} (wrapped AES key deleted).`,
      });
      await loadData();
    } catch (err) {
      if (err.status === 401) {
        onSessionExpired();
        return;
      }
      setNotice({ type: "error", message: err.message });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
      <div className="w-full max-w-lg rounded-2xl border border-slate-700 bg-slate-900 p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-4">
          <div className="min-w-0">
            <h2 className="text-lg font-semibold text-white">Share Encrypted File</h2>
            <p className="mt-0.5 truncate text-sm text-slate-400" title={file.original_filename}>
              {file.original_filename}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-slate-700 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-800"
          >
            Close
          </button>
        </div>

        <div className="mt-4">
          <ToastBanner notice={notice} onDismiss={() => setNotice(null)} />
        </div>

        <form onSubmit={handleShare} className="mt-2 space-y-3">
          <label className="block text-xs font-medium uppercase tracking-wider text-slate-400">
            Grant access to a User or Viewer
          </label>
          <div className="flex gap-2">
            {availableUsers.length > 0 ? (
              <select
                value={recipientInput}
                onChange={(e) => setRecipientInput(e.target.value)}
                className="flex-1 rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
              >
                <option value="">Select a user...</option>
                {availableUsers.map((u) => (
                  <option key={u.id} value={u.username}>
                    {u.username} ({u.role})
                  </option>
                ))}
              </select>
            ) : (
              <input
                type="text"
                value={recipientInput}
                onChange={(e) => setRecipientInput(e.target.value)}
                placeholder="Enter username or email"
                className="flex-1 rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
              />
            )}
            <button
              type="submit"
              disabled={busy || !recipientInput.trim()}
              className="rounded-xl bg-indigo-600 px-4 py-2 text-sm font-semibold text-white transition hover:bg-indigo-500 disabled:opacity-50"
            >
              Share
            </button>
          </div>
          <p className="text-xs text-slate-500">
            Your session unwraps the file&apos;s AES-256 key and re-wraps it with the recipient&apos;s
            RSA-2048 public key. Admin accounts cannot receive file keys.
          </p>
        </form>

        <div className="mt-6">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Active Recipients ({shares.length})
          </h3>
          {loading ? (
            <p className="mt-3 text-sm text-slate-400">Loading recipients...</p>
          ) : shares.length === 0 ? (
            <p className="mt-3 rounded-xl border border-slate-800 bg-slate-950/60 px-4 py-3 text-sm text-slate-400">
              Not shared with anyone yet.
            </p>
          ) : (
            <ul className="mt-3 divide-y divide-slate-800 rounded-xl border border-slate-800 bg-slate-950/60">
              {shares.map((s) => (
                <li key={s.user_id} className="flex items-center justify-between gap-3 px-4 py-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="truncate text-sm font-medium text-white">{s.username}</span>
                      <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-slate-300">
                        {s.role}
                      </span>
                    </div>
                    <p className="text-xs text-slate-500">Shared {formatDate(s.shared_at)}</p>
                  </div>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => handleRevoke(s)}
                    className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-1 text-xs font-medium text-rose-300 transition hover:bg-rose-500/20 disabled:opacity-50"
                  >
                    Revoke
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  );
}
