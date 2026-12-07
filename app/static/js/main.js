/**
 * Main frontend entrypoint: authentication lifecycle, role routing, and shell wiring.
 */

import {
  api,
  clearAuthSession,
  getStoredUser,
  getToken,
  saveAuthSession,
  setUnauthorizedHandler,
  showToast,
} from "./api.js";
import {
  destroyCharts,
  renderAdminTriageView,
  renderAuditView,
  renderEventsView,
  renderGuideEditorView,
  renderIncidentsView,
  renderOverviewView,
  renderRulesView,
  renderSimulatorView,
} from "./admin_views.js";
import { renderUrlTriagePortal } from "./employee_view.js";

const VIEW_META = {
  overview: {
    title: "SOC Overview",
    subtitle: "Real-time security posture, correlation alerts, and ML anomaly detection",
  },
  incidents: {
    title: "Incident Workbench",
    subtitle: "Investigate correlated incidents, manage workflow status, notes, and reports",
  },
  events: {
    title: "Event & Log Explorer",
    subtitle: "Search normalized security telemetry, inspect raw payloads, and upload logs",
  },
  rules: {
    title: "Detection Rules Engine",
    subtitle: "Configure MITRE ATT&CK rules, thresholds, and live active toggles",
  },
  simulator: {
    title: "Dummy Attack Simulator",
    subtitle: "Live Demo Lab — generate realistic attack bursts and baseline traffic",
  },
  audit: {
    title: "Audit Trail",
    subtitle: "Immutable record of authentication, rule edits, and incident response actions",
  },
  triage: {
    title: "URL Triage Tool",
    subtitle: "Check suspicious URLs with defensive phishing heuristics and SIEM escalation",
  },
  guide: {
    title: "Portal Usage Guide",
    subtitle: "Customize the informational guide displayed to employees and users",
  },
};

const state = {
  user: null,
  activeAdminView: "overview",
  overviewBucketMinutes: 5,
  incidentFilters: { status: "", severity: "", source_ip: "", page: 1 },
  eventFilters: { search: "", source: "", severity: "", event_type: "", source_ip: "", page: 1 },
  lastSimResult: null,
};

const loginView = document.getElementById("login-view");
const adminShell = document.getElementById("admin-shell");
const employeeShell = document.getElementById("employee-shell");
const loginError = document.getElementById("login-error");
const loginForm = document.getElementById("login-form");
const usernameInput = document.getElementById("login-username");
const passwordInput = document.getElementById("login-password");

function hideOverlays() {
  if (typeof window.bootstrap === "undefined") return;
  const drawerEl = document.getElementById("incident-drawer-backdrop");
  const modalEl = document.getElementById("rule-modal-backdrop");
  const sidebarEl = document.getElementById("admin-sidebar-offcanvas");
  window.bootstrap.Offcanvas.getInstance(drawerEl)?.hide();
  window.bootstrap.Modal.getInstance(modalEl)?.hide();
  window.bootstrap.Offcanvas.getInstance(sidebarEl)?.hide();
}

function showLoginScreen(errorMessage = "") {
  destroyCharts();
  hideOverlays();

  adminShell.classList.add("d-none");
  employeeShell.classList.add("d-none");
  loginView.classList.remove("d-none");

  if (errorMessage) {
    loginError.textContent = errorMessage;
    loginError.classList.remove("d-none");
  } else {
    loginError.classList.add("d-none");
    loginError.textContent = "";
  }
}

function updateOpenIncidentsBadge(count) {
  const badge = document.getElementById("nav-open-incidents-badge");
  if (!badge) return;
  if (count > 0) {
    badge.textContent = String(count);
    badge.classList.remove("d-none");
  } else {
    badge.classList.add("d-none");
  }
}

const adminContext = {
  get overviewBucketMinutes() {
    return state.overviewBucketMinutes;
  },
  set overviewBucketMinutes(val) {
    state.overviewBucketMinutes = val;
  },
  get incidentFilters() {
    return state.incidentFilters;
  },
  set incidentFilters(val) {
    state.incidentFilters = val;
  },
  get eventFilters() {
    return state.eventFilters;
  },
  set eventFilters(val) {
    state.eventFilters = val;
  },
  get lastSimResult() {
    return state.lastSimResult;
  },
  set lastSimResult(val) {
    state.lastSimResult = val;
  },
  updateOpenIncidentsBadge,
  navigate: (viewName, afterRenderCallback = null) =>
    navigateAdminView(viewName, afterRenderCallback),
};

async function navigateAdminView(viewName, afterRenderCallback = null) {
  state.activeAdminView = VIEW_META[viewName] ? viewName : "overview";

  document.querySelectorAll(".admin-nav-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === state.activeAdminView);
  });

  // Close responsive offcanvas sidebar on mobile after selecting a route
  if (typeof window.bootstrap !== "undefined") {
    const sidebarEl = document.getElementById("admin-sidebar-offcanvas");
    window.bootstrap.Offcanvas.getInstance(sidebarEl)?.hide();
  }

  const meta = VIEW_META[state.activeAdminView];
  document.getElementById("admin-view-title").textContent = meta.title;
  document.getElementById("admin-view-subtitle").textContent = meta.subtitle;

  const container = document.getElementById("admin-content");
  destroyCharts();

  switch (state.activeAdminView) {
    case "overview":
      await renderOverviewView(container, adminContext);
      break;
    case "incidents":
      await renderIncidentsView(container, adminContext);
      break;
    case "events":
      await renderEventsView(container, adminContext);
      break;
    case "rules":
      await renderRulesView(container);
      break;
    case "simulator":
      await renderSimulatorView(container, adminContext);
      break;
    case "audit":
      await renderAuditView(container);
      break;
    case "triage":
      await renderAdminTriageView(container, adminContext);
      break;
    case "guide":
      await renderGuideEditorView(container);
      break;
  }

  if (typeof afterRenderCallback === "function") {
    await afterRenderCallback();
  }
}

async function enterAuthenticatedShell(user) {
  state.user = user;
  loginView.classList.add("d-none");
  loginError.classList.add("d-none");

  if (user.role === "admin") {
    employeeShell.classList.add("d-none");
    adminShell.classList.remove("d-none");
    document.getElementById("admin-sidebar-user").textContent = user.username;
    const initials = (user.username || "AD").slice(0, 2).toUpperCase();
    document.getElementById("admin-avatar-initials").textContent = initials;
    await navigateAdminView(state.activeAdminView || "overview");
  } else {
    adminShell.classList.add("d-none");
    employeeShell.classList.remove("d-none");
    document.getElementById("employee-user-badge").textContent = `${user.username} (${user.role})`;
    const empContainer = document.getElementById("employee-content");
    await renderUrlTriagePortal(empContainer, { isAdminMode: false });
  }
}

async function performLogin(username, password) {
  const submitBtn = document.getElementById("login-submit-btn");
  submitBtn.disabled = true;
  submitBtn.textContent = "Signing in...";
  loginError.classList.add("d-none");

  try {
    const res = await api.login(username, password);
    saveAuthSession(res.access_token, res.user);
    showToast(`Signed in as ${res.user.username} (${res.role})`, "success");
    await enterAuthenticatedShell(res.user);
  } catch (err) {
    loginError.textContent = err.message || "Authentication failed";
    loginError.classList.remove("d-none");
  } finally {
    submitBtn.disabled = false;
    submitBtn.innerHTML = `<i class="bi bi-box-arrow-in-right me-1"></i> Sign In`;
  }
}

function handleLogout(reason = "") {
  clearAuthSession();
  state.user = null;
  state.activeAdminView = "overview";
  showLoginScreen(reason);
}

function wireStaticListeners() {
  setUnauthorizedHandler((msg) => handleLogout(msg));

  loginForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    await performLogin(usernameInput.value.trim(), passwordInput.value);
  });

  document.getElementById("quick-login-admin")?.addEventListener("click", async () => {
    usernameInput.value = "admin";
    passwordInput.value = "admin123";
    await performLogin("admin", "admin123");
  });

  document.getElementById("quick-login-employee")?.addEventListener("click", async () => {
    usernameInput.value = "employee";
    passwordInput.value = "employee123";
    await performLogin("employee", "employee123");
  });

  document.getElementById("admin-logout-btn")?.addEventListener("click", () => handleLogout());
  document.getElementById("admin-mobile-logout-btn")?.addEventListener("click", () => handleLogout());
  document.getElementById("employee-logout-btn")?.addEventListener("click", () => handleLogout());

  document.getElementById("admin-refresh-btn")?.addEventListener("click", () => {
    if (state.user?.role === "admin") {
      navigateAdminView(state.activeAdminView);
    }
  });

  document.querySelectorAll(".admin-nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      navigateAdminView(btn.dataset.view);
    });
  });
}

async function bootstrap() {
  wireStaticListeners();
  const token = getToken();
  if (!token) {
    showLoginScreen();
    return;
  }

  try {
    const verifiedUser = await api.me();
    saveAuthSession(token, verifiedUser);
    await enterAuthenticatedShell(verifiedUser);
  } catch {
    const cached = getStoredUser();
    if (cached) clearAuthSession();
    showLoginScreen();
  }
}

bootstrap();
