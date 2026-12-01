/**
 * API client routed through Vite's /api proxy so both localhost and LAN HTTPS
 * clients share a single origin with Secure + HttpOnly cookies and CSRF tokens.
 */

const CSRF_COOKIE_NAME = "sfs_csrf_token";
const CSRF_HEADER_NAME = "X-CSRF-Token";
const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

let memoryCsrfToken = null;

export function setCsrfToken(token) {
  memoryCsrfToken = token || null;
}

export function getCsrfToken() {
  if (typeof document !== "undefined") {
    const match = document.cookie
      .split("; ")
      .find((part) => part.startsWith(`${CSRF_COOKIE_NAME}=`));
    if (match) {
      return decodeURIComponent(match.split("=").slice(1).join("="));
    }
  }
  return memoryCsrfToken;
}

export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

async function parseErrorMessage(response) {
  try {
    const data = await response.json();
    if (typeof data?.detail === "string") {
      return data.detail;
    }
    if (Array.isArray(data?.detail)) {
      return data.detail.map((d) => d.msg || JSON.stringify(d)).join("; ");
    }
    if (typeof data?.error === "string") {
      return data.error;
    }
  } catch {
    // Fallback to text below
  }
  const text = await response.text().catch(() => "");
  return text || `Request failed (${response.status})`;
}

export async function apiRequest(path, options = {}) {
  const method = (options.method || "GET").toUpperCase();
  const isFormData = options.body instanceof FormData;
  const headers = { ...(options.headers || {}) };

  if (!isFormData && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }

  if (MUTATING_METHODS.has(method)) {
    const csrf = getCsrfToken();
    if (csrf) {
      headers[CSRF_HEADER_NAME] = csrf;
    }
  }

  const response = await fetch(`/api${path}`, {
    credentials: "include",
    ...options,
    method,
    headers,
  });

  if (!response.ok) {
    const message = await parseErrorMessage(response);
    throw new ApiError(message, response.status);
  }

  if (response.status === 204) {
    return null;
  }
  return response.json();
}

export const authApi = {
  register: (payload) =>
    apiRequest("/auth/register", { method: "POST", body: JSON.stringify(payload) }),
  login: async (payload) => {
    const data = await apiRequest("/auth/login", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    setCsrfToken(data.csrf_token);
    return data;
  },
  logout: async () => {
    const data = await apiRequest("/auth/logout", { method: "POST" });
    setCsrfToken(null);
    return data;
  },
  me: () => apiRequest("/auth/me"),
  permissions: () => apiRequest("/auth/permissions"),
};

export const filesApi = {
  listOwned: () => apiRequest("/files"),
  listSharedWithMe: () => apiRequest("/files/shared-with-me"),
  listShareableUsers: () => apiRequest("/files/shareable-users"),
  upload: (file) => {
    const formData = new FormData();
    formData.append("file", file);
    return apiRequest("/files/upload", { method: "POST", body: formData });
  },
  deleteFile: (fileId) => apiRequest(`/files/${fileId}`, { method: "DELETE" }),
  listShares: (fileId) => apiRequest(`/files/${fileId}/shares`),
  shareFile: (fileId, recipientUsername) =>
    apiRequest(`/files/${fileId}/share`, {
      method: "POST",
      body: JSON.stringify({ recipient_username: recipientUsername }),
    }),
  revokeShare: (fileId, recipientUserId) =>
    apiRequest(`/files/${fileId}/shares/${recipientUserId}`, { method: "DELETE" }),
  downloadFile: async (fileId, fallbackFilename) => {
    const response = await fetch(`/api/files/${fileId}/download`, {
      credentials: "include",
    });
    if (!response.ok) {
      const message = await parseErrorMessage(response);
      throw new ApiError(message, response.status);
    }

    const blob = await response.blob();
    const sha256 = response.headers.get("X-File-SHA256");
    const sigVerified = response.headers.get("X-Signature-Verified") === "true";

    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = fallbackFilename || "download";
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);

    return { sha256, sigVerified };
  },
};

export const adminApi = {
  listUsers: () => apiRequest("/admin/users"),
  updateRole: (userId, role) =>
    apiRequest(`/admin/users/${userId}/role`, {
      method: "PATCH",
      body: JSON.stringify({ role }),
    }),
  updateStatus: (userId, isActive) =>
    apiRequest(`/admin/users/${userId}/status`, {
      method: "PATCH",
      body: JSON.stringify({ is_active: isActive }),
    }),
  unlockUser: (userId) => apiRequest(`/admin/users/${userId}/unlock`, { method: "POST" }),
  listAuditLogs: ({ eventType = "", actorUsername = "", limit = 150 } = {}) => {
    const params = new URLSearchParams();
    if (eventType) params.set("event_type", eventType);
    if (actorUsername) params.set("actor_username", actorUsername);
    params.set("limit", String(limit));
    return apiRequest(`/admin/audit-logs?${params.toString()}`);
  },
  verifyAuditChain: () => apiRequest("/admin/audit-logs/verify"),
};

export function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}
