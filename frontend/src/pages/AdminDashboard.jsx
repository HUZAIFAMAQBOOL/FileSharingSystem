import { useEffect, useState } from "react";
import { adminApi, formatDate } from "../api/client";
import ToastBanner from "../components/ToastBanner";

const EVENT_TYPES = [
  "",
  "register",
  "login",
  "logout",
  "failed_login",
  "upload",
  "download",
  "delete",
  "share",
  "revoke",
  "integrity_failure",
  "admin_action",
  "admin_seed",
];

const EVENT_BADGE = {
  integrity_failure: "bg-rose-500/20 text-rose-300 border-rose-500/40",
  failed_login: "bg-amber-500/20 text-amber-300 border-amber-500/40",
  revoke: "bg-amber-500/20 text-amber-300 border-amber-500/40",
  delete: "bg-rose-500/15 text-rose-300 border-rose-500/30",
  admin_action: "bg-purple-500/20 text-purple-300 border-purple-500/40",
  login: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  upload: "bg-indigo-500/15 text-indigo-300 border-indigo-500/30",
  download: "bg-cyan-500/15 text-cyan-300 border-cyan-500/30",
  share: "bg-sky-500/15 text-sky-300 border-sky-500/30",
};

export default function AdminDashboard({ user, onSessionExpired }) {
  const [activeTab, setActiveTab] = useState("users");
  const [users, setUsers] = useState([]);
  const [logs, setLogs] = useState([]);
  const [chainStatus, setChainStatus] = useState(null);
  const [eventFilter, setEventFilter] = useState("");
  const [actorFilter, setActorFilter] = useState("");
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState(null);
  const [verifying, setVerifying] = useState(false);
  const [notice, setNotice] = useState(null);

  const handleAuthErr = (err) => {
    if (err.status === 401) {
      onSessionExpired();
      return true;
    }
    setNotice({ type: "error", message: err.message });
    return false;
  };

  const loadUsers = async () => {
    setLoading(true);
    try {
      const data = await adminApi.listUsers();
      setUsers(data);
    } catch (err) {
      handleAuthErr(err);
    } finally {
      setLoading(false);
    }
  };

  const loadLogs = async (eType = eventFilter, actor = actorFilter) => {
    setLoading(true);
    try {
      const [logRows, verification] = await Promise.all([
        adminApi.listAuditLogs({ eventType: eType, actorUsername: actor }),
        adminApi.verifyAuditChain(),
      ]);
      setLogs(logRows);
      setChainStatus(verification);
    } catch (err) {
      handleAuthErr(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (activeTab === "users") {
      loadUsers();
    } else {
      loadLogs();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeTab]);

  const handleRoleChange = async (target, newRole) => {
    setBusyId(target.id);
    setNotice(null);
    try {
      const updated = await adminApi.updateRole(target.id, newRole);
      setUsers((prev) => prev.map((u) => (u.id === updated.id ? updated : u)));
      setNotice({
        type: "success",
        message: `Updated '${updated.username}' role to '${updated.role}'.`,
      });
    } catch (err) {
      handleAuthErr(err);
    } finally {
      setBusyId(null);
    }
  };

  const handleToggleStatus = async (target) => {
    setBusyId(target.id);
    setNotice(null);
    try {
      const updated = await adminApi.updateStatus(target.id, !target.is_active);
      setUsers((prev) => prev.map((u) => (u.id === updated.id ? updated : u)));
      setNotice({
        type: "info",
        message: updated.is_active
          ? `Enabled account '${updated.username}'.`
          : `Disabled account '${updated.username}' and evicted active sessions.`,
      });
    } catch (err) {
      handleAuthErr(err);
    } finally {
      setBusyId(null);
    }
  };

  const handleUnlock = async (target) => {
    setBusyId(target.id);
    setNotice(null);
    try {
      const updated = await adminApi.unlockUser(target.id);
      setUsers((prev) => prev.map((u) => (u.id === updated.id ? updated : u)));
      setNotice({ type: "success", message: `Unlocked account '${updated.username}'.` });
    } catch (err) {
      handleAuthErr(err);
    } finally {
      setBusyId(null);
    }
  };

  const handleVerifyChain = async () => {
    setVerifying(true);
    setNotice(null);
    try {
      const result = await adminApi.verifyAuditChain();
      setChainStatus(result);
    } catch (err) {
      handleAuthErr(err);
    } finally {
      setVerifying(false);
    }
  };

  return (
    <main className="mx-auto max-w-6xl px-4 py-8 sm:px-6">
      <section className="mb-6 rounded-2xl border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-200">
        <strong>Admin Least-Privilege Boundary:</strong> Admins manage user roles, lockouts, and
        hash-chained audit logs. Admins cannot upload, receive, or decrypt user file contents.
      </section>

      <ToastBanner notice={notice} onDismiss={() => setNotice(null)} />

      <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex rounded-xl border border-slate-800 bg-slate-900 p-1">
          <button
            type="button"
            onClick={() => setActiveTab("users")}
            className={`rounded-lg px-4 py-1.5 text-sm font-medium transition ${
              activeTab === "users"
                ? "bg-indigo-600 text-white"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            User Management
          </button>
          <button
            type="button"
            onClick={() => setActiveTab("audit")}
            className={`rounded-lg px-4 py-1.5 text-sm font-medium transition ${
              activeTab === "audit"
                ? "bg-indigo-600 text-white"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            Hash-Chained Audit Log
          </button>
        </div>

        <button
          type="button"
          onClick={() => (activeTab === "users" ? loadUsers() : loadLogs())}
          className="rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
        >
          Refresh
        </button>
      </div>

      {activeTab === "users" ? (
        <section className="overflow-hidden rounded-2xl border border-slate-800 bg-slate-900/70">
          {loading ? (
            <p className="p-8 text-center text-sm text-slate-400">Loading users...</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-800 bg-slate-950/60 text-xs uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="px-5 py-3">User</th>
                    <th className="px-5 py-3">Role</th>
                    <th className="px-5 py-3">Status</th>
                    <th className="px-5 py-3">Lockout / Fails</th>
                    <th className="px-5 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {users.map((u) => {
                    const isSelf = u.id === user.id;
                    const isBusy = busyId === u.id;
                    const isLocked =
                      u.locked_until && new Date(u.locked_until).getTime() > Date.now();

                    return (
                      <tr key={u.id} className="hover:bg-slate-800/30">
                        <td className="px-5 py-3.5">
                          <div className="font-medium text-white">
                            {u.username}{" "}
                            {isSelf && (
                              <span className="ml-1 text-xs font-normal text-slate-400">(you)</span>
                            )}
                          </div>
                          <div className="text-xs text-slate-400">{u.email}</div>
                        </td>
                        <td className="px-5 py-3.5">
                          <select
                            disabled={isSelf || isBusy}
                            value={u.role}
                            onChange={(e) => handleRoleChange(u, e.target.value)}
                            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs font-medium text-white disabled:opacity-50"
                          >
                            <option value="admin">admin</option>
                            <option value="user">user</option>
                            <option value="viewer">viewer</option>
                          </select>
                        </td>
                        <td className="px-5 py-3.5">
                          <span
                            className={`rounded-full border px-2.5 py-0.5 text-xs font-medium ${
                              u.is_active
                                ? "border-emerald-500/30 bg-emerald-500/15 text-emerald-300"
                                : "border-rose-500/30 bg-rose-500/15 text-rose-300"
                            }`}
                          >
                            {u.is_active ? "Active" : "Disabled"}
                          </span>
                        </td>
                        <td className="px-5 py-3.5 text-xs text-slate-300">
                          {isLocked ? (
                            <span className="text-rose-300 font-medium">
                              Locked until {formatDate(u.locked_until)}
                            </span>
                          ) : (
                            <span>{u.failed_login_attempts} failed attempts</span>
                          )}
                        </td>
                        <td className="px-5 py-3.5">
                          <div className="flex justify-end gap-2">
                            {(isLocked || u.failed_login_attempts > 0) && (
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => handleUnlock(u)}
                                className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-1 text-xs font-medium text-amber-300 hover:bg-amber-500/20 disabled:opacity-50"
                              >
                                Unlock
                              </button>
                            )}
                            <button
                              type="button"
                              disabled={isSelf || isBusy}
                              onClick={() => handleToggleStatus(u)}
                              className={`rounded-lg border px-3 py-1 text-xs font-medium disabled:opacity-40 ${
                                u.is_active
                                  ? "border-rose-500/40 bg-rose-500/10 text-rose-300 hover:bg-rose-500/20"
                                  : "border-emerald-500/40 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20"
                              }`}
                            >
                              {u.is_active ? "Disable" : "Enable"}
                            </button>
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
      ) : (
        <div className="space-y-5">
          {chainStatus && (
            <section
              className={`flex flex-col justify-between gap-4 rounded-2xl border p-5 sm:flex-row sm:items-center ${
                chainStatus.valid
                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-200"
                  : "border-rose-500/50 bg-rose-500/15 text-rose-200"
              }`}
            >
              <div>
                <h3 className="text-sm font-semibold uppercase tracking-wider">
                  {chainStatus.valid ? "Hash Chain Verified Intact" : "Tampering Detected!"}
                </h3>
                <p className="mt-1 text-sm">
                  {chainStatus.message} ({chainStatus.total_entries} total entries)
                </p>
              </div>
              <button
                type="button"
                disabled={verifying}
                onClick={handleVerifyChain}
                className="shrink-0 rounded-xl border border-current/40 bg-slate-950/40 px-4 py-2 text-xs font-semibold hover:bg-slate-950/70 disabled:opacity-50"
              >
                {verifying ? "Verifying..." : "Re-Verify Chain"}
              </button>
            </section>
          )}

          <form
            onSubmit={(e) => {
              e.preventDefault();
              loadLogs(eventFilter, actorFilter);
            }}
            className="flex flex-wrap items-center gap-3 rounded-2xl border border-slate-800 bg-slate-900/70 p-4"
          >
            <select
              value={eventFilter}
              onChange={(e) => {
                setEventFilter(e.target.value);
                loadLogs(e.target.value, actorFilter);
              }}
              className="rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            >
              {EVENT_TYPES.map((t) => (
                <option key={t || "all"} value={t}>
                  {t ? `Event: ${t}` : "All Events"}
                </option>
              ))}
            </select>
            <input
              type="text"
              value={actorFilter}
              onChange={(e) => setActorFilter(e.target.value)}
              placeholder="Filter by username..."
              className="rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500"
            />
            <button
              type="submit"
              className="rounded-xl bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500"
            >
              Filter
            </button>
          </form>

          <section className="overflow-hidden rounded-2xl border border-slate-800 bg-slate-900/70">
            {loading ? (
              <p className="p-8 text-center text-sm text-slate-400">Loading audit logs...</p>
            ) : logs.length === 0 ? (
              <p className="p-8 text-center text-sm text-slate-400">No matching audit entries.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 bg-slate-950/60 uppercase tracking-wider text-slate-400">
                    <tr>
                      <th className="px-4 py-3">#</th>
                      <th className="px-4 py-3">Timestamp</th>
                      <th className="px-4 py-3">Event</th>
                      <th className="px-4 py-3">Actor</th>
                      <th className="px-4 py-3">IP</th>
                      <th className="px-4 py-3">Details</th>
                      <th className="px-4 py-3">Entry Hash</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80">
                    {logs.map((entry) => {
                      const badge =
                        EVENT_BADGE[entry.event_type] ||
                        "bg-slate-800 text-slate-300 border-slate-700";
                      return (
                        <tr key={entry.id} className="hover:bg-slate-800/30">
                          <td className="px-4 py-3 font-mono text-slate-400">{entry.id}</td>
                          <td className="px-4 py-3 whitespace-nowrap text-slate-400">
                            {formatDate(entry.timestamp)}
                          </td>
                          <td className="px-4 py-3">
                            <span
                              className={`rounded-full border px-2 py-0.5 font-semibold ${badge}`}
                            >
                              {entry.event_type}
                            </span>
                          </td>
                          <td className="px-4 py-3 font-medium text-white">
                            {entry.actor_username || "—"}
                          </td>
                          <td className="px-4 py-3 font-mono text-slate-400">
                            {entry.ip_address || "—"}
                          </td>
                          <td className="px-4 py-3 text-slate-300">{entry.details || "—"}</td>
                          <td
                            className="px-4 py-3 font-mono text-slate-500"
                            title={`prev: ${entry.prev_hash}\nhash: ${entry.entry_hash}`}
                          >
                            {entry.entry_hash.slice(0, 14)}...
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}
    </main>
  );
}
