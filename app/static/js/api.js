/**
 * API client, JWT storage, 401 session handling, and Bootstrap 5 UI helpers.
 */

const TOKEN_KEY = "sentinel_siem_token";
const USER_KEY = "sentinel_siem_user";

let unauthorizedHandler = null;

export function setUnauthorizedHandler(fn) {
  unauthorizedHandler = fn;
}

export function getToken() {
  return localStorage.getItem(TOKEN_KEY);
}

export function getStoredUser() {
  const raw = localStorage.getItem(USER_KEY);
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

export function saveAuthSession(token, user) {
  localStorage.setItem(TOKEN_KEY, token);
  localStorage.setItem(USER_KEY, JSON.stringify(user));
}

export function clearAuthSession() {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(USER_KEY);
}

export function escapeHtml(value) {
  if (value === null || value === undefined) return "";
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function formatUtcDate(isoString) {
  if (!isoString) return "—";
  const dt = new Date(isoString);
  if (Number.isNaN(dt.getTime())) return String(isoString);
  return dt.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

export function severityBadge(severity) {
  const sev = (severity || "INFO").toUpperCase();
  const styles = {
    INFO: "badge-sev-info",
    LOW: "badge-sev-low",
    MEDIUM: "badge-sev-medium",
    HIGH: "badge-sev-high",
    CRITICAL: "badge-sev-critical",
  };
  const cls = styles[sev] || styles.INFO;
  return `<span class="badge rounded-pill ${cls}">${escapeHtml(sev)}</span>`;
}

export function statusBadge(status) {
  const st = (status || "OPEN").toUpperCase();
  const styles = {
    OPEN: "badge-sev-critical",
    INVESTIGATING: "badge-sev-medium",
    CONTAINED: "bg-info-subtle text-info border border-info-subtle",
    RESOLVED: "badge-sev-low",
    FALSE_POSITIVE: "bg-secondary-subtle text-secondary border border-secondary-subtle",
    NEW: "badge-sev-high",
    LINKED: "bg-info-subtle text-info border border-info-subtle",
    DISMISSED: "bg-secondary-subtle text-secondary border border-secondary-subtle",
  };
  const cls = styles[st] || "bg-secondary-subtle text-light border border-secondary";
  return `<span class="badge rounded-pill ${cls}">${escapeHtml(st)}</span>`;
}

export function showToast(message, type = "info") {
  const container = document.getElementById("toast-container");
  if (!container) return;

  const borders = {
    success: "border-success text-success-emphasis",
    error: "border-danger text-danger-emphasis",
    warning: "border-warning text-warning-emphasis",
    info: "border-info text-info-emphasis",
  };
  const icons = {
    success: "bi-check-circle-fill text-success",
    error: "bi-exclamation-triangle-fill text-danger",
    warning: "bi-exclamation-circle-fill text-warning",
    info: "bi-info-circle-fill text-info",
  };

  const el = document.createElement("div");
  el.className = `toast show align-items-center bg-dark border ${borders[type] || borders.info} shadow-lg`;
  el.setAttribute("role", "alert");
  el.innerHTML = `
    <div class="d-flex align-items-center p-3 gap-2">
      <i class="bi ${icons[type] || icons.info}"></i>
      <div class="small text-light flex-grow-1">${escapeHtml(message)}</div>
      <button type="button" class="btn-close btn-close-white btn-sm ms-2" aria-label="Close"></button>
    </div>
  `;
  el.querySelector(".btn-close")?.addEventListener("click", () => el.remove());
  container.appendChild(el);

  setTimeout(() => {
    el.classList.remove("show");
    setTimeout(() => el.remove(), 250);
  }, 4200);
}

export async function apiRequest(path, options = {}) {
  const { method = "GET", body = undefined, isFormData = false, skipAuthRedirect = false } = options;
  const headers = {};
  const token = getToken();
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }
  if (!isFormData && body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  const response = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : isFormData ? body : JSON.stringify(body),
  });

  if (response.status === 401 && !skipAuthRedirect) {
    clearAuthSession();
    if (typeof unauthorizedHandler === "function") {
      unauthorizedHandler("Your session has expired. Please sign in again.");
    }
    throw new Error("Unauthorized (401)");
  }

  const contentType = response.headers.get("content-type") || "";
  const isJson = contentType.includes("application/json");
  const data = isJson ? await response.json() : await response.text();

  if (!response.ok) {
    const detail =
      isJson && data && data.detail
        ? typeof data.detail === "string"
          ? data.detail
          : JSON.stringify(data.detail)
        : `Request failed with status ${response.status}`;
    throw new Error(detail);
  }

  return data;
}

export async function downloadAuthenticatedFile(path, fallbackFilename) {
  const token = getToken();
  const headers = token ? { Authorization: `Bearer ${token}` } : {};
  const response = await fetch(path, { headers });

  if (response.status === 401) {
    clearAuthSession();
    if (typeof unauthorizedHandler === "function") {
      unauthorizedHandler("Your session has expired. Please sign in again.");
    }
    throw new Error("Unauthorized (401)");
  }
  if (!response.ok) {
    throw new Error(`Failed to download report (${response.status})`);
  }

  const blob = await response.blob();
  const disposition = response.headers.get("content-disposition") || "";
  const match = disposition.match(/filename="?([^"]+)"?/i);
  const filename = match ? match[1] : fallbackFilename;

  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

export const api = {
  login: (username, password) =>
    apiRequest("/api/auth/login", {
      method: "POST",
      body: { username, password },
      skipAuthRedirect: true,
    }),
  me: () => apiRequest("/api/auth/me"),
  listUsers: () => apiRequest("/api/auth/users"),

  getOverview: (hours = 24) => apiRequest(`/api/analytics/overview?hours=${hours}`),
  getAnomalies: (bucketMinutes = 5, hours = 24) =>
    apiRequest(`/api/analytics/anomalies?bucket_minutes=${bucketMinutes}&hours=${hours}`),
  getAuditLogs: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).trim() !== "") qs.set(k, String(v));
    });
    return apiRequest(`/api/audit-logs?${qs.toString()}`);
  },

  getEvents: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).trim() !== "") qs.set(k, String(v));
    });
    return apiRequest(`/api/events?${qs.toString()}`);
  },
  uploadEventsFile: (file) => {
    const formData = new FormData();
    formData.append("file", file);
    return apiRequest("/api/events/upload", {
      method: "POST",
      body: formData,
      isFormData: true,
    });
  },

  getIncidents: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).trim() !== "") qs.set(k, String(v));
    });
    return apiRequest(`/api/incidents?${qs.toString()}`);
  },
  getIncidentDetail: (id) => apiRequest(`/api/incidents/${id}`),
  updateIncident: (id, payload) =>
    apiRequest(`/api/incidents/${id}`, { method: "PATCH", body: payload }),
  addIncidentNote: (id, content) =>
    apiRequest(`/api/incidents/${id}/notes`, { method: "POST", body: { content } }),
  downloadIncidentReport: (id, format = "markdown") =>
    downloadAuthenticatedFile(
      `/api/incidents/${id}/report?format=${format}`,
      `incident-${id}-report.${format === "json" ? "json" : "md"}`
    ),
  updateAlertStatus: (id, status) =>
    apiRequest(`/api/alerts/${id}`, { method: "PATCH", body: { status } }),

  getRules: () => apiRequest("/api/rules"),
  createRule: (payload) => apiRequest("/api/rules", { method: "POST", body: payload }),
  updateRule: (id, payload) =>
    apiRequest(`/api/rules/${id}`, { method: "PATCH", body: payload }),
  deleteRule: (id) => apiRequest(`/api/rules/${id}`, { method: "DELETE" }),

  runSimulator: (scenario) =>
    apiRequest(`/api/simulator/run/${encodeURIComponent(scenario)}`, { method: "POST" }),

  checkUrl: (url, comment) =>
    apiRequest("/api/triage/check-url", {
      method: "POST",
      body: { url, comment: comment || null },
    }),
  getMySubmissions: () => apiRequest("/api/triage/my-submissions"),

  getPortalGuide: () => apiRequest("/api/portal-guide"),
  updatePortalGuide: (title, content) =>
    apiRequest("/api/portal-guide", {
      method: "PUT",
      body: { title, content },
    }),
};
