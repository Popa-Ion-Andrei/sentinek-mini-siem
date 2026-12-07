/**
 * Employee Security Triage Portal, shared Usage Guide panel, and URL Triage tool.
 */

import { api, escapeHtml, formatUtcDate, severityBadge, showToast } from "./api.js";

function mapVerdictPresentation(verdict) {
  const v = (verdict || "").toUpperCase();
  if (v === "MALICIOUS") {
    return {
      label: "Dangerous",
      cardStyle: "background: rgba(136, 19, 55, 0.25); border: 1.5px solid rgba(244, 63, 94, 0.55);",
      badgeClass: "badge-sev-critical",
      barClass: "bg-danger",
      textClass: "text-danger",
    };
  }
  if (v === "SUSPICIOUS") {
    return {
      label: "Suspicious",
      cardStyle: "background: rgba(120, 53, 15, 0.24); border: 1.5px solid rgba(245, 158, 11, 0.55);",
      badgeClass: "badge-sev-medium",
      barClass: "bg-warning",
      textClass: "text-warning",
    };
  }
  return {
    label: "Safe",
    cardStyle: "background: rgba(6, 78, 59, 0.24); border: 1.5px solid rgba(16, 185, 129, 0.5);",
    badgeClass: "badge-sev-low",
    barClass: "bg-success",
    textClass: "text-success",
  };
}

export function formatGuideContentHtml(content) {
  const lines = String(content || "").split(/\r?\n/);
  const blocks = [];
  let inList = false;

  const closeList = () => {
    if (inList) {
      blocks.push("</ul>");
      inList = false;
    }
  };

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) {
      closeList();
      continue;
    }

    if (/^\d+\.\s+/.test(trimmed)) {
      closeList();
      blocks.push(
        `<div class="fw-bold text-info mt-3 mb-1 small d-flex align-items-center gap-2">
          <i class="bi bi-check2-square"></i><span>${escapeHtml(trimmed)}</span>
        </div>`
      );
      continue;
    }

    if (trimmed.startsWith("- ") || trimmed.startsWith("* ")) {
      if (!inList) {
        blocks.push('<ul class="list-unstyled vstack gap-1 mb-2 ps-2">');
        inList = true;
      }
      blocks.push(
        `<li class="small text-light d-flex align-items-start gap-2">
          <i class="bi bi-dot text-info fs-5 lh-1"></i>
          <span>${escapeHtml(trimmed.slice(2))}</span>
        </li>`
      );
      continue;
    }

    closeList();
    blocks.push(`<p class="small text-secondary mb-2 lh-base">${escapeHtml(trimmed)}</p>`);
  }

  closeList();
  return blocks.join("") || `<p class="small text-secondary mb-0">No instructions configured.</p>`;
}

export function renderPortalGuideCard(guide, { showEditButton = false } = {}) {
  const title = guide?.title || "How to Use Sentinel Mini-SIEM";
  const bodyHtml = formatGuideContentHtml(guide?.content || "");
  const updatedMeta = guide?.updated_at
    ? `Updated by ${escapeHtml(guide.updated_by || "admin")} &middot; ${escapeHtml(formatUtcDate(guide.updated_at))}`
    : "Admin-managed user guide";

  return `
    <div class="siem-card h-100 d-flex flex-column">
      <div class="siem-card-header d-flex align-items-center justify-content-between gap-2">
        <div class="d-flex align-items-center gap-2 min-w-0">
          <i class="bi bi-info-circle-fill text-info"></i>
          <h3 class="h6 fw-bold text-white mb-0 text-truncate">${escapeHtml(title)}</h3>
        </div>
        ${
          showEditButton
            ? `<button type="button" id="triage-edit-guide-btn" class="btn btn-sm btn-outline-info py-0 px-2" style="font-size: 0.74rem;">
                 <i class="bi bi-pencil-square me-1"></i>Edit Guide
               </button>`
            : `<span class="badge bg-info-subtle text-info border border-info-subtle">Guide</span>`
        }
      </div>
      <div class="p-4 flex-grow-1 overflow-y-auto">${bodyHtml}</div>
      <div class="px-4 py-2 siem-divider text-secondary d-flex align-items-center justify-content-between" style="font-size: 0.72rem;">
        <span><i class="bi bi-person-badge me-1"></i>${updatedMeta}</span>
      </div>
    </div>
  `;
}

function renderVerdictCard(result) {
  if (!result) return "";
  const ui = mapVerdictPresentation(result.verdict);
  const rulesHtml =
    result.triggered_rules && result.triggered_rules.length
      ? result.triggered_rules
          .map(
            (r) =>
              `<span class="badge bg-dark border border-secondary text-light mono fw-normal">${escapeHtml(r)}</span>`
          )
          .join(" ")
      : `<span class="small text-secondary">No suspicious indicators triggered.</span>`;

  const escalationNote =
    result.alerts_triggered > 0
      ? `<div class="alert alert-danger py-2 px-3 mt-3 mb-0 small d-flex align-items-center gap-2">
           <i class="bi bi-exclamation-octagon-fill"></i>
           <span><strong>SOC Escalation Triggered:</strong> ${escapeHtml(result.alerts_triggered)} alert(s) and ${escapeHtml(result.incidents_affected)} incident(s) created/updated for SOC Admins.</span>
         </div>`
      : "";

  return `
    <div class="rounded-4 p-4 shadow" style="${ui.cardStyle}">
      <div class="d-flex flex-wrap align-items-start justify-content-between gap-3">
        <div class="min-w-0 flex-grow-1">
          <div class="d-flex align-items-center gap-2 flex-wrap">
            <span class="badge rounded-pill ${ui.badgeClass} px-3 py-2 text-uppercase">${escapeHtml(ui.label)} (${escapeHtml(result.verdict)})</span>
            <span class="small text-secondary mono">Event #${escapeHtml(result.event_id)}</span>
          </div>
          <div class="mt-2 small mono text-light text-break">${escapeHtml(result.url)}</div>
        </div>
        <div class="text-end">
          <div class="text-uppercase text-secondary fw-semibold" style="font-size: 0.7rem;">Risk Score</div>
          <div class="fs-3 fw-bold ${ui.textClass}">${escapeHtml(result.risk_score)}<span class="fs-6 text-secondary fw-normal">/100</span></div>
        </div>
      </div>

      <div class="progress mt-3 bg-dark border border-secondary-subtle" style="height: 10px;">
        <div class="progress-bar ${ui.barClass}" role="progressbar" style="width: ${Math.min(100, Math.max(0, Number(result.risk_score) || 0))}%"></div>
      </div>

      <p class="mt-3 mb-2 small text-light lh-base">${escapeHtml(result.advice)}</p>

      <div>
        <div class="text-uppercase fw-semibold text-secondary mb-2" style="font-size: 0.7rem;">Triggered Indicators</div>
        <div class="d-flex flex-wrap gap-1">${rulesHtml}</div>
      </div>
      ${escalationNote}
    </div>
  `;
}

function renderSubmissionsTable(submissions) {
  if (!submissions || !submissions.length) {
    return `
      <div class="p-4 text-center small text-secondary">
        No URL checks submitted yet. Use the form above to analyze a suspicious link.
      </div>
    `;
  }

  const rows = submissions
    .map((item) => {
      const ui = mapVerdictPresentation(item.verdict);
      const indicators = (item.triggered_rules || [])
        .map(
          (r) =>
            `<span class="badge bg-dark border border-secondary text-light mono fw-normal">${escapeHtml(r)}</span>`
        )
        .join(" ");

      return `
        <tr>
          <td class="small text-secondary text-nowrap">${escapeHtml(formatUtcDate(item.timestamp))}</td>
          <td class="small mono text-light text-truncate" style="max-width: 240px;" title="${escapeHtml(item.url)}">${escapeHtml(item.url)}</td>
          <td class="text-nowrap"><span class="badge rounded-pill ${ui.badgeClass}">${escapeHtml(ui.label)}</span></td>
          <td class="small fw-bold ${ui.textClass} text-nowrap">${escapeHtml(item.risk_score)}/100</td>
          <td class="text-nowrap">${severityBadge(item.severity)}</td>
          <td class="small text-secondary text-truncate" style="max-width: 190px;" title="${escapeHtml(item.comment || "")}">${escapeHtml(item.comment || "—")}</td>
          <td><div class="d-flex flex-wrap gap-1">${indicators || '<span class="small text-secondary">—</span>'}</div></td>
        </tr>
      `;
    })
    .join("");

  return `
    <div class="table-responsive">
      <table class="table table-hover siem-table align-middle">
        <thead>
          <tr>
            <th>Submitted</th>
            <th>URL</th>
            <th>Verdict</th>
            <th>Score</th>
            <th>Severity</th>
            <th>Comment</th>
            <th>Indicators</th>
          </tr>
        </thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
  `;
}

export async function renderUrlTriagePortal(
  container,
  { isAdminMode = false, onEditGuide = null } = {}
) {
  let latestResult = null;
  let submissions = [];
  let portalGuide = null;

  try {
    [submissions, portalGuide] = await Promise.all([
      api.getMySubmissions(),
      api.getPortalGuide().catch(() => null),
    ]);
  } catch (err) {
    showToast(`Failed to load triage portal data: ${err.message}`, "error");
  }

  function render() {
    container.innerHTML = `
      <div class="vstack gap-4">
        <!-- Escalation Banner -->
        <div class="siem-card px-4 py-3 d-flex align-items-center gap-3" style="border-color: rgba(34, 211, 238, 0.55); background: rgba(8, 51, 68, 0.35);">
          <i class="bi bi-broadcast-pin text-info fs-5 flex-shrink-0"></i>
          <div class="small text-light">
            ${
              isAdminMode
                ? "Manual URL Triage Tool: Inspect suspicious links with phishing heuristics. High-risk reports create SIEM events and correlate into incidents."
                : "High-risk findings are automatically escalated to the SOC Admin console."
            }
          </div>
        </div>

        <!-- Responsive Two-Zone Grid: Checker Form (Left) + Admin-Editable Usage Guide (Right) -->
        <div class="row g-4 align-items-stretch">
          <div class="col-12 col-xl-7 vstack gap-4">
            <div class="siem-card">
              <div class="siem-card-header d-flex flex-wrap align-items-center justify-content-between gap-2">
                <div>
                  <h2 class="h6 fw-bold text-white mb-0">Submit a Suspicious URL for Safety Check</h2>
                  <div class="small text-secondary">Analyze links from emails, chats, or documents before opening them.</div>
                </div>
                <div class="d-flex gap-2">
                  <button type="button" id="triage-sample-phish" class="btn btn-sm btn-outline-danger py-1 px-2" style="font-size: 0.75rem;">
                    Fill Phishing Sample
                  </button>
                  <button type="button" id="triage-sample-safe" class="btn btn-sm btn-outline-success py-1 px-2" style="font-size: 0.75rem;">
                    Fill Safe Sample
                  </button>
                </div>
              </div>

              <form id="triage-submit-form" class="p-4 vstack gap-3">
                <div>
                  <label for="triage-url-input" class="form-label small text-uppercase fw-semibold text-secondary">Suspicious URL</label>
                  <input
                    id="triage-url-input"
                    type="text"
                    required
                    placeholder="https://example-verify-login.xyz/auth"
                    class="form-control mono"
                  />
                </div>
                <div>
                  <label for="triage-comment-input" class="form-label small text-uppercase fw-semibold text-secondary">Optional Context</label>
                  <input
                    id="triage-comment-input"
                    type="text"
                    placeholder="Where did you receive this link? (e.g., HR email, Teams DM, invoice PDF)"
                    class="form-control"
                  />
                </div>
                <div class="d-flex justify-content-end pt-1">
                  <button id="triage-submit-btn" type="submit" class="btn btn-info text-dark fw-bold px-4">
                    <i class="bi bi-search me-1"></i> Analyze &amp; Report URL
                  </button>
                </div>
              </form>
            </div>

            <div id="triage-verdict-slot">${renderVerdictCard(latestResult)}</div>
          </div>

          <div class="col-12 col-xl-5">
            ${renderPortalGuideCard(portalGuide, { showEditButton: isAdminMode && typeof onEditGuide === "function" })}
          </div>
        </div>

        <!-- Submission History -->
        <div class="siem-card overflow-hidden">
          <div class="siem-card-header d-flex flex-wrap align-items-center justify-content-between gap-2">
            <div>
              <h3 class="h6 fw-bold text-white mb-0">Your Previous URL Submissions</h3>
              <div class="small text-secondary">Showing ${submissions.length} submitted check(s)</div>
            </div>
            <button id="triage-refresh-btn" type="button" class="btn btn-sm btn-outline-secondary">
              <i class="bi bi-arrow-clockwise me-1"></i>Refresh List
            </button>
          </div>
          ${renderSubmissionsTable(submissions)}
        </div>
      </div>
    `;

    const form = document.getElementById("triage-submit-form");
    const urlInput = document.getElementById("triage-url-input");
    const commentInput = document.getElementById("triage-comment-input");
    const submitBtn = document.getElementById("triage-submit-btn");

    document.getElementById("triage-edit-guide-btn")?.addEventListener("click", () => {
      if (typeof onEditGuide === "function") onEditGuide();
    });

    document.getElementById("triage-sample-phish")?.addEventListener("click", () => {
      urlInput.value = "http://micros0ft-login-verify.xyz/oauth2/authorize";
      commentInput.value = "Received in urgent payroll verification email";
    });

    document.getElementById("triage-sample-safe")?.addEventListener("click", () => {
      urlInput.value = "https://docs.python.org/3/library/hashlib.html";
      commentInput.value = "Documentation link from engineering wiki";
    });

    document.getElementById("triage-refresh-btn")?.addEventListener("click", async () => {
      try {
        [submissions, portalGuide] = await Promise.all([
          api.getMySubmissions(),
          api.getPortalGuide().catch(() => portalGuide),
        ]);
        render();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    form?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const rawUrl = urlInput.value.trim();
      const comment = commentInput.value.trim();
      if (!rawUrl) return;

      submitBtn.disabled = true;
      submitBtn.textContent = "Analyzing...";
      try {
        latestResult = await api.checkUrl(rawUrl, comment);
        submissions = await api.getMySubmissions();
        showToast(
          `URL evaluated: ${latestResult.verdict} (Score ${latestResult.risk_score}/100)`,
          latestResult.risk_score >= 70 ? "warning" : "success"
        );
        render();
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        submitBtn.disabled = false;
        submitBtn.innerHTML = `<i class="bi bi-search me-1"></i> Analyze &amp; Report URL`;
      }
    });
  }

  render();
}
