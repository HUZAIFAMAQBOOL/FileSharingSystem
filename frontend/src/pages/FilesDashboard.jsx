import { useEffect, useRef, useState } from "react";
import { filesApi, formatBytes, formatDate } from "../api/client";
import ShareModal from "../components/ShareModal";
import ToastBanner from "../components/ToastBanner";

const MAX_UPLOAD_BYTES = 50 * 1024 * 1024;

export default function FilesDashboard({ user, onSessionExpired }) {
  const isUser = user.role === "user";
  const [activeTab, setActiveTab] = useState(isUser ? "owned" : "shared");
  const [ownedFiles, setOwnedFiles] = useState([]);
  const [sharedFiles, setSharedFiles] = useState([]);
  const [loading, setLoading] = useState(true);
  const [uploading, setUploading] = useState(false);
  const [busyFileId, setBusyFileId] = useState(null);
  const [shareTarget, setShareTarget] = useState(null);
  const [notice, setNotice] = useState(null);
  const fileInputRef = useRef(null);

  const loadFiles = async () => {
    setLoading(true);
    try {
      const [owned, shared] = await Promise.all([
        isUser ? filesApi.listOwned() : Promise.resolve([]),
        filesApi.listSharedWithMe(),
      ]);
      setOwnedFiles(owned);
      setSharedFiles(shared);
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
    loadFiles();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [user.id, user.role]);

  const handleUploadChange = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    e.target.value = "";

    if (file.size > MAX_UPLOAD_BYTES) {
      setNotice({ type: "error", message: "File exceeds the 50 MB maximum upload limit." });
      return;
    }

    setUploading(true);
    setNotice(null);
    try {
      const created = await filesApi.upload(file);
      setNotice({
        type: "success",
        message: `Encrypted and uploaded '${created.original_filename}' (AES-256-GCM + RSA-PSS signed, SHA-256: ${created.plaintext_sha256.slice(0, 12)}...).`,
      });
      setActiveTab("owned");
      await loadFiles();
    } catch (err) {
      if (err.status === 401) {
        onSessionExpired();
        return;
      }
      setNotice({ type: "error", message: err.message });
    } finally {
      setUploading(false);
    }
  };

  const handleDownload = async (file) => {
    setBusyFileId(file.id);
    setNotice(null);
    try {
      const { sha256, sigVerified } = await filesApi.downloadFile(file.id, file.original_filename);
      setNotice({
        type: "success",
        message: `Decrypted '${file.original_filename}' — integrity & RSA-PSS signature verified (${
          sigVerified ? "VALID" : "UNVERIFIED"
        }, SHA-256: ${(sha256 || file.plaintext_sha256).slice(0, 12)}...).`,
      });
    } catch (err) {
      if (err.status === 401) {
        onSessionExpired();
        return;
      }
      setNotice({ type: "error", message: err.message });
    } finally {
      setBusyFileId(null);
    }
  };

  const handleDelete = async (file) => {
    if (!window.confirm(`Permanently delete '${file.original_filename}' and revoke all shares?`)) {
      return;
    }
    setBusyFileId(file.id);
    setNotice(null);
    try {
      await filesApi.deleteFile(file.id);
      setNotice({ type: "info", message: `Deleted '${file.original_filename}' and removed encrypted blob.` });
      await loadFiles();
    } catch (err) {
      if (err.status === 401) {
        onSessionExpired();
        return;
      }
      setNotice({ type: "error", message: err.message });
    } finally {
      setBusyFileId(null);
    }
  };

  const displayedFiles = activeTab === "owned" ? ownedFiles : sharedFiles;

  return (
    <main className="mx-auto max-w-6xl px-4 py-8 sm:px-6">
      <ToastBanner notice={notice} onDismiss={() => setNotice(null)} />

      {isUser ? (
        <section className="mb-8 rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
          <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
            <div>
              <h2 className="text-lg font-semibold text-white">Upload Encrypted File</h2>
              <p className="mt-1 text-sm text-slate-400">
                Encrypted in memory with a random 256-bit AES-GCM key, wrapped with your RSA-2048
                public key, and signed with RSA-PSS. Max size: 50 MB.
              </p>
            </div>
            <div>
              <input
                ref={fileInputRef}
                type="file"
                onChange={handleUploadChange}
                className="hidden"
              />
              <button
                type="button"
                disabled={uploading}
                onClick={() => fileInputRef.current?.click()}
                className="inline-flex items-center gap-2 rounded-xl bg-indigo-600 px-5 py-2.5 text-sm font-semibold text-white shadow transition hover:bg-indigo-500 disabled:opacity-50"
              >
                {uploading ? "Encrypting & Uploading..." : "Choose File to Upload"}
              </button>
            </div>
          </div>
        </section>
      ) : (
        <section className="mb-6 rounded-2xl border border-cyan-500/30 bg-cyan-500/10 p-4 text-sm text-cyan-200">
          <strong>Viewer Role:</strong> You can view and download files explicitly shared with your
          account. Uploading, sharing, and deleting files require the <code>User</code> role.
        </section>
      )}

      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex rounded-xl border border-slate-800 bg-slate-900 p-1">
          {isUser && (
            <button
              type="button"
              onClick={() => setActiveTab("owned")}
              className={`rounded-lg px-4 py-1.5 text-sm font-medium transition ${
                activeTab === "owned"
                  ? "bg-indigo-600 text-white"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              My Files ({ownedFiles.length})
            </button>
          )}
          <button
            type="button"
            onClick={() => setActiveTab("shared")}
            className={`rounded-lg px-4 py-1.5 text-sm font-medium transition ${
              activeTab === "shared"
                ? "bg-indigo-600 text-white"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            Shared with Me ({sharedFiles.length})
          </button>
        </div>

        <button
          type="button"
          onClick={loadFiles}
          disabled={loading}
          className="rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
        >
          Refresh
        </button>
      </div>

      <section className="overflow-hidden rounded-2xl border border-slate-800 bg-slate-900/70">
        {loading ? (
          <p className="p-8 text-center text-sm text-slate-400">Loading encrypted vault...</p>
        ) : displayedFiles.length === 0 ? (
          <p className="p-8 text-center text-sm text-slate-400">
            {activeTab === "owned"
              ? "No files uploaded yet. Upload your first encrypted file above."
              : "No files have been shared with you yet."}
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-800 bg-slate-950/60 text-xs uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-5 py-3">File Name</th>
                  {activeTab === "shared" && <th className="px-5 py-3">Shared By</th>}
                  <th className="px-5 py-3">Size</th>
                  <th className="px-5 py-3">SHA-256 Digest</th>
                  <th className="px-5 py-3">{activeTab === "owned" ? "Uploaded" : "Shared"}</th>
                  <th className="px-5 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {displayedFiles.map((file) => {
                  const isBusy = busyFileId === file.id;
                  return (
                    <tr key={file.id} className="hover:bg-slate-800/30">
                      <td className="px-5 py-3.5 font-medium text-white">
                        {file.original_filename}
                      </td>
                      {activeTab === "shared" && (
                        <td className="px-5 py-3.5 text-slate-300">
                          {file.shared_by_username || file.owner_username}
                        </td>
                      )}
                      <td className="px-5 py-3.5 text-slate-300">{formatBytes(file.size_bytes)}</td>
                      <td className="px-5 py-3.5 font-mono text-xs text-slate-400" title={file.plaintext_sha256}>
                        {file.plaintext_sha256.slice(0, 16)}...
                      </td>
                      <td className="px-5 py-3.5 text-xs text-slate-400">
                        {formatDate(activeTab === "owned" ? file.created_at : file.shared_at)}
                      </td>
                      <td className="px-5 py-3.5">
                        <div className="flex justify-end gap-2">
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => handleDownload(file)}
                            className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-300 transition hover:bg-emerald-500/20 disabled:opacity-50"
                          >
                            {isBusy ? "Working..." : "Download"}
                          </button>
                          {activeTab === "owned" && (
                            <>
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => setShareTarget(file)}
                                className="rounded-lg border border-indigo-500/40 bg-indigo-500/10 px-3 py-1 text-xs font-medium text-indigo-300 transition hover:bg-indigo-500/20 disabled:opacity-50"
                              >
                                Share
                              </button>
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => handleDelete(file)}
                                className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-1 text-xs font-medium text-rose-300 transition hover:bg-rose-500/20 disabled:opacity-50"
                              >
                                Delete
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {shareTarget && (
        <ShareModal
          file={shareTarget}
          onClose={() => setShareTarget(null)}
          onSessionExpired={onSessionExpired}
        />
      )}
    </main>
  );
}
