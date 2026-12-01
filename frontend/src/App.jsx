import { useEffect, useState } from "react";
import { authApi } from "./api/client";
import Navbar from "./components/Navbar";
import AdminDashboard from "./pages/AdminDashboard";
import AuthPage from "./pages/AuthPage";
import FilesDashboard from "./pages/FilesDashboard";

export default function App() {
  const [user, setUser] = useState(null);
  const [checkingSession, setCheckingSession] = useState(true);
  const [loggingOut, setLoggingOut] = useState(false);
  const [authNotice, setAuthNotice] = useState(null);

  useEffect(() => {
    authApi
      .me()
      .then((profile) => setUser(profile))
      .catch(() => setUser(null))
      .finally(() => setCheckingSession(false));
  }, []);

  const handleLogout = async () => {
    setLoggingOut(true);
    try {
      await authApi.logout();
      setAuthNotice({
        type: "info",
        message: "Signed out. Your unlocked RSA private key has been evicted from server memory.",
      });
    } catch {
      setAuthNotice({ type: "info", message: "Session closed." });
    } finally {
      setUser(null);
      setLoggingOut(false);
    }
  };

  const handleSessionExpired = () => {
    setUser(null);
    setAuthNotice({
      type: "error",
      message: "Your session expired or was locked. Please sign in again.",
    });
  };

  if (checkingSession) {
    return (
      <main className="min-h-screen flex items-center justify-center">
        <p className="text-sm text-slate-400">Checking secure session...</p>
      </main>
    );
  }

  if (!user) {
    return (
      <AuthPage
        onAuthSuccess={(profile) => {
          setAuthNotice(null);
          setUser(profile);
        }}
        initialNotice={authNotice}
        onClearInitialNotice={() => setAuthNotice(null)}
      />
    );
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <Navbar user={user} onLogout={handleLogout} loggingOut={loggingOut} />
      {user.role === "admin" ? (
        <AdminDashboard user={user} onSessionExpired={handleSessionExpired} />
      ) : (
        <FilesDashboard user={user} onSessionExpired={handleSessionExpired} />
      )}
    </div>
  );
}
