/**
 * SOC Admin Console views (Bootstrap 5.3.9 responsive dark theme):
 * Overview, Incident Workbench, Event Explorer, Detection Rules,
 * Attack Simulator, Audit Trail, URL Triage Tool, and Portal Usage Guide Editor.
 */

import {
  api,
  escapeHtml,
  formatUtcDate,
  severityBadge,
  showToast,
  statusBadge,
} from "./api.js";
import { renderPortalGuideCard, renderUrlTriagePortal } from "./employee_view.js";

const chartInstances = {};

export function destroyCharts() {
  Object.keys(chartInstances).forEach((key) => {
    try {
      chartInstances[key]?.destroy();
    } catch {
      // Ignore already destroyed canvas instances
    }
    delete chartInstances[key];
  });
}

function formatRuleConditionSummary(cond) {
  if (!cond || typeof cond !== "object") return "Custom condition";
  const type = cond.type || "";
  if (type === "threshold") {
    return `Count >= ${cond.threshold ?? "?"} within ${cond.window_seconds ?? "?"}s (${cond.group_by || "global"})`;
  }
  if (type === "sequence") {
    return `After >= ${cond.prior_threshold ?? "?"} '${cond.prior_event_type || "?"}' within ${cond.window_seconds ?? "?"}s`;
  }
  if (type === "composite_or") {
    return `Count >= ${cond.threshold ?? "?"} in ${cond.window_seconds ?? "?"}s OR entropy >= ${cond.entropy_threshold ?? "?"}`;
  }
  if (type === "field_threshold") {
    return `${cond.field || "field"} ${cond.operator || ">="} ${cond.threshold ?? "?"}`;
  }
  if (type === "off_hours_privileged") {
    return `${String(cond.start_hour_utc ?? 0).padStart(2, "0")}:00-${String(cond.end_hour_utc ?? 5).padStart(2, "0")}:00 UTC (privileged)`;
  }
  return JSON.stringify(cond);
}

// =========================================================================
// 1. SOC OVERVIEW (DASHBOARD)
// =========================================================================

export async function renderOverviewView(container, ctx) {
  let bucketMinutes = ctx.overviewBucketMinutes || 5;

  async function loadAndRender() {
    destroyCharts();
    container.innerHTML = `<div class="p-5 text-center small text-secondary">Loading SOC telemetry overview...</div>`;

    let overview;
    let anomalies;
    try {
      [overview, anomalies] = await Promise.all([
        api.getOverview(24),
        api.getAnomalies(bucketMinutes, 24),
      ]);
      ctx.updateOpenIncidentsBadge(overview.open_incidents);
    } catch (err) {
      container.innerHTML = `<div class="alert alert-danger small">Failed to load overview: ${escapeHtml(err.message)}</div>`;
      return;
    }

    const mlLabel =
      anomalies.method === "isolation_forest"
        ? "Isolation Forest (ML)"
        : "Z-Score Fallback (<15 buckets)";

    const topIpRows =
      overview.top_attacker_ips && overview.top_attacker_ips.length
        ? overview.top_attacker_ips
            .map(
              (row) => `
              <tr>
                <td class="small mono text-info fw-semibold">${escapeHtml(row.source_ip)}</td>
                <td class="small text-light">${escapeHtml(row.event_count)}</td>
                <td class="small ${row.high_severity_count > 0 ? "text-danger fw-semibold" : "text-secondary"}">${escapeHtml(row.high_severity_count)}</td>
                <td class="text-end">
                  <button type="button" data-inspect-ip="${escapeHtml(row.source_ip)}" class="inspect-ip-btn btn btn-sm btn-outline-info py-0 px-2" style="font-size: 0.75rem;">
                    Inspect Events
                  </button>
                </td>
              </tr>`
            )
            .join("")
        : `<tr><td colspan="4" class="text-center py-4 small text-secondary">No IP telemetry ingested yet. Run the Attack Simulator to populate demo data.</td></tr>`;

    container.innerHTML = `
      <div class="vstack gap-4">
        <!-- 4 KPI Cards -->
        <div class="row g-3">
          <div class="col-12 col-sm-6 col-xl-3">
            <div class="siem-kpi-card p-3 h-100" style="border-left-color: #06b6d4 !important;">
              <div class="text-uppercase fw-semibold text-secondary" style="font-size: 0.72rem; letter-spacing: 0.06em;">Total Events</div>
              <div class="d-flex align-items-baseline justify-content-between mt-2">
                <span class="fs-2 fw-bold text-white">${escapeHtml(overview.total_events)}</span>
                <span class="badge bg-info-subtle text-info border border-info-subtle">${escapeHtml(overview.events_24h)} in 24h</span>
              </div>
            </div>
          </div>

          <div class="col-12 col-sm-6 col-xl-3">
            <div class="siem-kpi-card p-3 h-100" style="border-left-color: #f43f5e !important;">
              <div class="text-uppercase fw-semibold text-secondary" style="font-size: 0.72rem; letter-spacing: 0.06em;">Open Incidents</div>
              <div class="d-flex align-items-baseline justify-content-between mt-2">
                <span class="fs-2 fw-bold ${overview.open_incidents > 0 ? "text-danger" : "text-success"}">${escapeHtml(overview.open_incidents)}</span>
                <span class="small text-secondary">${escapeHtml(overview.active_incidents)} total active</span>
              </div>
            </div>
          </div>

          <div class="col-12 col-sm-6 col-xl-3">
            <div class="siem-kpi-card p-3 h-100" style="border-left-color: #f97316 !important;">
              <div class="text-uppercase fw-semibold text-secondary" style="font-size: 0.72rem; letter-spacing: 0.06em;">Critical / High Alerts</div>
              <div class="d-flex align-items-baseline justify-content-between mt-2">
                <span class="fs-2 fw-bold text-warning">${escapeHtml(overview.critical_high_alerts)}</span>
                <span class="small text-danger">${escapeHtml(overview.critical_alerts)} critical / ${escapeHtml(overview.total_alerts)} total</span>
              </div>
            </div>
          </div>

          <div class="col-12 col-sm-6 col-xl-3">
            <div class="siem-kpi-card p-3 h-100" style="border-left-color: #10b981 !important;">
              <div class="text-uppercase fw-semibold text-secondary" style="font-size: 0.72rem; letter-spacing: 0.06em;">Active Detection Rules</div>
              <div class="d-flex align-items-baseline justify-content-between mt-2">
                <span class="fs-2 fw-bold text-success">${escapeHtml(overview.active_rules)}</span>
                <span class="small text-secondary">of ${escapeHtml(overview.total_rules)} configured</span>
              </div>
            </div>
          </div>
        </div>

        <!-- Primary Timeline Chart -->
        <div class="siem-card">
          <div class="siem-card-header d-flex flex-wrap align-items-center justify-content-between gap-2">
            <div>
              <h3 class="h6 fw-bold text-white mb-0">Events &amp; ML Anomaly Timeline</h3>
              <div class="small text-secondary mt-1">
                Detector: <span class="text-info fw-semibold">${escapeHtml(mlLabel)}</span>
                &middot; Flagged spikes: <span class="${anomalies.anomaly_count > 0 ? "text-danger fw-bold" : "text-success fw-semibold"}">${escapeHtml(anomalies.anomaly_count)}</span>
                <span id="timeline-zoom-range" class="ms-2 badge bg-dark border border-secondary text-light fw-normal">${escapeHtml(anomalies.total_buckets)} buckets</span>
              </div>
            </div>
            <div class="d-flex flex-wrap align-items-center gap-2">
              <div class="btn-group btn-group-sm" role="group" aria-label="Timeline Zoom and Pan">
                <button type="button" id="tl-pan-left" class="btn btn-outline-secondary" title="Pan Left"><i class="bi bi-chevron-left"></i></button>
                <button type="button" id="tl-zoom-in" class="btn btn-outline-secondary" title="Zoom In"><i class="bi bi-zoom-in"></i></button>
                <button type="button" id="tl-zoom-out" class="btn btn-outline-secondary" title="Zoom Out"><i class="bi bi-zoom-out"></i></button>
                <button type="button" id="tl-pan-right" class="btn btn-outline-secondary" title="Pan Right"><i class="bi bi-chevron-right"></i></button>
                <button type="button" id="tl-focus-anomaly" class="btn btn-outline-danger" title="Zoom to Anomaly Spikes"><i class="bi bi-bullseye me-1"></i>Focus Spike</button>
                <button type="button" id="tl-zoom-reset" class="btn btn-outline-secondary" title="Reset Zoom">Reset</button>
              </div>
              <div class="btn-group btn-group-sm" role="group">
                <button type="button" data-bucket="1" class="bucket-btn btn ${bucketMinutes === 1 ? "btn-info text-dark fw-bold" : "btn-outline-secondary"}">1m</button>
                <button type="button" data-bucket="5" class="bucket-btn btn ${bucketMinutes === 5 ? "btn-info text-dark fw-bold" : "btn-outline-secondary"}">5m</button>
              </div>
            </div>
          </div>
          <div class="p-4">
            <div style="height: 290px; position: relative;">
              ${
                anomalies.buckets.length
                  ? `<canvas id="chart-anomaly-timeline" style="cursor: grab; touch-action: none;"></canvas>`
                  : `<div class="h-100 d-flex align-items-center justify-content-center small text-secondary">No telemetry buckets available yet. Launch a scenario in Attack Simulator.</div>`
              }
            </div>
            ${
              anomalies.buckets.length
                ? `<div class="mt-2 small text-secondary d-flex flex-wrap justify-content-between gap-2" style="font-size: 0.74rem;">
                     <span><i class="bi bi-mouse me-1"></i>Scroll wheel to zoom &middot; Drag horizontally to pan across time buckets</span>
                     <span><i class="bi bi-caret-up-fill text-danger me-1"></i>Red triangles indicate ML-flagged anomaly spikes</span>
                   </div>`
                : ""
            }
          </div>
        </div>

        <!-- Secondary Charts Row -->
        <div class="row g-4">
          <div class="col-12 col-lg-6">
            <div class="siem-card h-100">
              <div class="siem-card-header">
                <h3 class="h6 fw-bold text-white mb-0">Severity Distribution</h3>
                <div class="small text-secondary">Normalized SecurityEvents grouped by severity</div>
              </div>
              <div class="p-4 d-flex align-items-center justify-content-center" style="height: 270px; position: relative;">
                ${
                  overview.total_events > 0
                    ? `<canvas id="chart-severity-dist"></canvas>`
                    : `<div class="small text-secondary">No events recorded yet.</div>`
                }
              </div>
            </div>
          </div>

          <div class="col-12 col-lg-6">
            <div class="siem-card h-100">
              <div class="siem-card-header">
                <h3 class="h6 fw-bold text-white mb-0">MITRE ATT&amp;CK Tactics Breakdown</h3>
                <div class="small text-secondary">Triggered alert counts mapped to ATT&amp;CK tactics</div>
              </div>
              <div class="p-4 d-flex align-items-center justify-content-center" style="height: 270px; position: relative;">
                ${
                  Object.keys(overview.mitre_tactic_counts || {}).length > 0
                    ? `<canvas id="chart-mitre-tactics"></canvas>`
                    : `<div class="small text-secondary">No MITRE alerts triggered yet.</div>`
                }
              </div>
            </div>
          </div>
        </div>

        <!-- Top Source IPs Table -->
        <div class="siem-card overflow-hidden">
          <div class="siem-card-header">
            <h3 class="h6 fw-bold text-white mb-0">Top Source IPs</h3>
            <div class="small text-secondary">Highest-volume source addresses across ingested telemetry</div>
          </div>
          <div class="table-responsive">
            <table class="table table-hover siem-table align-middle">
              <thead>
                <tr>
                  <th>Source IP</th>
                  <th>Total Events</th>
                  <th>High / Critical</th>
                  <th class="text-end">Action</th>
                </tr>
              </thead>
              <tbody>${topIpRows}</tbody>
            </table>
          </div>
        </div>
      </div>
    `;

    container.querySelectorAll(".bucket-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        bucketMinutes = Number(btn.dataset.bucket);
        ctx.overviewBucketMinutes = bucketMinutes;
        loadAndRender();
      });
    });

    container.querySelectorAll(".inspect-ip-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        ctx.eventFilters = { source_ip: btn.dataset.inspectIp, page: 1 };
        ctx.navigate("events");
      });
    });

    if (typeof Chart !== "undefined") {
      if (anomalies.buckets.length) {
        const timelineCanvas = document.getElementById("chart-anomaly-timeline");
        const labels = anomalies.buckets.map((b) =>
          new Date(b.bucket_start).toISOString().slice(11, 16)
        );
        const totals = anomalies.buckets.map((b) => b.total_events);
        const highs = anomalies.buckets.map((b) => b.high_severity_events);
        const anomalyPoints = anomalies.buckets.map((b) =>
          b.is_anomaly ? b.total_events : null
        );

        chartInstances.timeline = new Chart(timelineCanvas, {
          type: "bar",
          data: {
            labels,
            datasets: [
              {
                label: "Anomaly Spike (ML)",
                type: "line",
                data: anomalyPoints,
                borderColor: "#f43f5e",
                backgroundColor: "#f43f5e",
                pointRadius: 7,
                pointHoverRadius: 9,
                pointStyle: "triangle",
                showLine: false,
                order: 0,
              },
              {
                label: "High / Critical Events",
                data: highs,
                backgroundColor: "rgba(249, 115, 22, 0.78)",
                borderColor: "#f97316",
                borderWidth: 1,
                borderRadius: 4,
                order: 1,
              },
              {
                label: "Total Events",
                data: totals,
                backgroundColor: "rgba(6, 182, 212, 0.35)",
                borderColor: "#06b6d4",
                borderWidth: 1,
                borderRadius: 4,
                order: 2,
              },
            ],
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            interaction: { mode: "index", intersect: false },
            plugins: {
              legend: { labels: { color: "#cbd5e1", font: { size: 11 } } },
              tooltip: {
                callbacks: {
                  afterBody: (items) => {
                    const idx = items[0]?.dataIndex;
                    if (idx === undefined) return "";
                    const b = anomalies.buckets[idx];
                    return [
                      `Failed logins: ${b.failed_logins}`,
                      `Unique IPs: ${b.unique_ips}`,
                      `Anomaly score: ${b.anomaly_score}`,
                      `Flagged: ${b.is_anomaly ? "YES" : "No"}`,
                    ];
                  },
                },
              },
            },
            scales: {
              x: {
                min: 0,
                max: Math.max(0, labels.length - 1),
                ticks: { color: "#94a3b8", maxRotation: 0, autoSkip: true },
                grid: { color: "rgba(38,57,92,0.45)" },
              },
              y: { beginAtZero: true, ticks: { color: "#94a3b8", precision: 0 }, grid: { color: "rgba(38,57,92,0.45)" } },
            },
          },
        });

        // Interactive Timeline Zoom, Pan & Focus Spike Controls
        const totalBuckets = anomalies.buckets.length;
        const minSpan = Math.min(totalBuckets, 6);
        let viewStart = 0;
        let viewEnd = totalBuckets - 1;
        let anomalyCursor = -1;
        const anomalyIndices = anomalies.buckets
          .map((b, idx) => (b.is_anomaly ? idx : -1))
          .filter((idx) => idx !== -1);

        const rangeBadge = document.getElementById("timeline-zoom-range");
        const applyTimelineWindow = (nextStart, nextEnd) => {
          const chart = chartInstances.timeline;
          if (!chart || totalBuckets <= 1) return;
          const span = Math.max(minSpan, Math.min(totalBuckets, Math.round(nextEnd - nextStart + 1)));
          let clampedStart = Math.round(nextStart);
          if (clampedStart < 0) clampedStart = 0;
          if (clampedStart + span > totalBuckets) clampedStart = totalBuckets - span;
          viewStart = clampedStart;
          viewEnd = clampedStart + span - 1;

          chart.options.scales.x.min = viewStart;
          chart.options.scales.x.max = viewEnd;
          chart.update("none");

          if (rangeBadge) {
            const isFull = viewStart === 0 && viewEnd === totalBuckets - 1;
            rangeBadge.textContent = isFull
              ? `${totalBuckets} buckets (Full)`
              : `${labels[viewStart]}–${labels[viewEnd]} (${span}/${totalBuckets})`;
          }
        };

        const zoomAroundIndex = (factor, anchorRatio = 0.5) => {
          const currentSpan = viewEnd - viewStart + 1;
          const nextSpan = Math.max(minSpan, Math.min(totalBuckets, Math.round(currentSpan * factor)));
          if (nextSpan === currentSpan) return;
          const anchor = viewStart + currentSpan * anchorRatio;
          const nextStart = anchor - nextSpan * anchorRatio;
          applyTimelineWindow(nextStart, nextStart + nextSpan - 1);
        };

        document.getElementById("tl-zoom-in")?.addEventListener("click", () => {
          if (viewStart === 0 && viewEnd === totalBuckets - 1 && anomalyIndices.length) {
            const target = anomalyIndices[anomalyIndices.length - 1];
            const half = Math.max(3, Math.floor((viewEnd - viewStart + 1) * 0.25));
            applyTimelineWindow(target - half, target + half);
          } else {
            zoomAroundIndex(0.6, 0.5);
          }
        });

        document.getElementById("tl-zoom-out")?.addEventListener("click", () => {
          zoomAroundIndex(1.65, 0.5);
        });

        document.getElementById("tl-pan-left")?.addEventListener("click", () => {
          const step = Math.max(1, Math.round((viewEnd - viewStart + 1) * 0.35));
          applyTimelineWindow(viewStart - step, viewEnd - step);
        });

        document.getElementById("tl-pan-right")?.addEventListener("click", () => {
          const step = Math.max(1, Math.round((viewEnd - viewStart + 1) * 0.35));
          applyTimelineWindow(viewStart + step, viewEnd + step);
        });

        document.getElementById("tl-zoom-reset")?.addEventListener("click", () => {
          anomalyCursor = -1;
          applyTimelineWindow(0, totalBuckets - 1);
        });

        document.getElementById("tl-focus-anomaly")?.addEventListener("click", () => {
          let targetIdx = 0;
          if (anomalyIndices.length) {
            anomalyCursor = (anomalyCursor + 1) % anomalyIndices.length;
            targetIdx = anomalyIndices[anomalyCursor];
          } else {
            let maxVal = -1;
            anomalies.buckets.forEach((b, i) => {
              if (b.total_events > maxVal) {
                maxVal = b.total_events;
                targetIdx = i;
              }
            });
          }
          const focusSpan = Math.min(totalBuckets, Math.max(minSpan, 12));
          const half = Math.floor(focusSpan / 2);
          applyTimelineWindow(targetIdx - half, targetIdx - half + focusSpan - 1);
        });

        timelineCanvas.addEventListener(
          "wheel",
          (e) => {
            e.preventDefault();
            const chart = chartInstances.timeline;
            const area = chart?.chartArea;
            let ratio = 0.5;
            if (area && area.right > area.left) {
              const rect = timelineCanvas.getBoundingClientRect();
              const x = e.clientX - rect.left;
              ratio = Math.max(0, Math.min(1, (x - area.left) / (area.right - area.left)));
            }
            zoomAroundIndex(e.deltaY < 0 ? 0.72 : 1.38, ratio);
          },
          { passive: false }
        );

        let dragState = null;
        timelineCanvas.addEventListener("pointerdown", (e) => {
          dragState = {
            pointerId: e.pointerId,
            startX: e.clientX,
            origStart: viewStart,
            origEnd: viewEnd,
          };
          timelineCanvas.style.cursor = "grabbing";
          timelineCanvas.setPointerCapture?.(e.pointerId);
        });

        timelineCanvas.addEventListener("pointermove", (e) => {
          if (!dragState) return;
          const chart = chartInstances.timeline;
          const area = chart?.chartArea;
          const width = area ? Math.max(50, area.right - area.left) : timelineCanvas.clientWidth || 300;
          const span = dragState.origEnd - dragState.origStart + 1;
          const deltaPx = e.clientX - dragState.startX;
          const deltaBuckets = Math.round((-deltaPx / width) * span);
          applyTimelineWindow(dragState.origStart + deltaBuckets, dragState.origEnd + deltaBuckets);
        });

        const endDrag = (e) => {
          if (!dragState) return;
          timelineCanvas.style.cursor = "grab";
          try {
            timelineCanvas.releasePointerCapture?.(e.pointerId);
          } catch {
            // Ignore if not captured
          }
          dragState = null;
        };
        timelineCanvas.addEventListener("pointerup", endDrag);
        timelineCanvas.addEventListener("pointercancel", endDrag);
      }

      if (overview.total_events > 0) {
        const sevCanvas = document.getElementById("chart-severity-dist");
        const sevKeys = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
        const sevValues = sevKeys.map((k) => overview.severity_distribution[k] || 0);
        chartInstances.severity = new Chart(sevCanvas, {
          type: "doughnut",
          data: {
            labels: sevKeys,
            datasets: [
              {
                data: sevValues,
                backgroundColor: ["#10b981", "#34d399", "#f59e0b", "#f97316", "#f43f5e"],
                borderColor: "#0b1322",
                borderWidth: 2,
              },
            ],
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
              legend: { position: "right", labels: { color: "#cbd5e1", font: { size: 12 } } },
            },
          },
        });
      }

      const tacticsObj = overview.mitre_tactic_counts || {};
      const tacticLabels = Object.keys(tacticsObj);
      if (tacticLabels.length > 0) {
        const mitreCanvas = document.getElementById("chart-mitre-tactics");
        chartInstances.mitre = new Chart(mitreCanvas, {
          type: "bar",
          data: {
            labels: tacticLabels,
            datasets: [
              {
                label: "Alerts",
                data: tacticLabels.map((k) => tacticsObj[k]),
                backgroundColor: "rgba(6, 182, 212, 0.78)",
                borderColor: "#22d3ee",
                borderWidth: 1,
                borderRadius: 4,
              },
            ],
          },
          options: {
            indexAxis: "y",
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
              x: { beginAtZero: true, ticks: { color: "#94a3b8", precision: 0 }, grid: { color: "rgba(38,57,92,0.45)" } },
              y: { ticks: { color: "#e2e8f0", font: { size: 11 } }, grid: { display: false } },
            },
          },
        });
      }
    }
  }

  await loadAndRender();
}

// =========================================================================
// 2. INCIDENT WORKBENCH & DETAIL DRAWER
// =========================================================================

export async function openIncidentDrawer(incidentId, onIncidentChanged = null) {
  const drawerEl = document.getElementById("incident-drawer-backdrop");
  const titleEl = document.getElementById("drawer-incident-title");
  const sevEl = document.getElementById("drawer-incident-severity");
  const bodyEl = document.getElementById("incident-drawer-body");

  if (typeof window.bootstrap !== "undefined") {
    window.bootstrap.Offcanvas.getOrCreateInstance(drawerEl).show();
  }
  titleEl.textContent = `Incident #${incidentId}`;
  bodyEl.innerHTML = `<div class="small text-secondary">Loading incident dossier...</div>`;

  let detail;
  let users = [];
  try {
    [detail, users] = await Promise.all([
      api.getIncidentDetail(incidentId),
      api.listUsers().catch(() => []),
    ]);
  } catch (err) {
    bodyEl.innerHTML = `<div class="alert alert-danger small">${escapeHtml(err.message)}</div>`;
    return;
  }

  titleEl.textContent = `#${detail.id} — ${detail.title}`;
  sevEl.innerHTML = severityBadge(detail.severity);

  const mitreChips = (detail.mitre_techniques || [])
    .map(
      (t) =>
        `<span class="badge bg-info-subtle text-info border border-info-subtle mono">${escapeHtml(t)}</span>`
    )
    .join(" ");

  const statusOptions = ["OPEN", "INVESTIGATING", "CONTAINED", "RESOLVED", "FALSE_POSITIVE"]
    .map(
      (st) =>
        `<option value="${st}" ${detail.status === st ? "selected" : ""}>${st}</option>`
    )
    .join("");

  const userOptions = [
    `<option value="">Unassigned</option>`,
    ...users.map(
      (u) =>
        `<option value="${u.id}" ${detail.assigned_to === u.id ? "selected" : ""}>${escapeHtml(u.username)} (${escapeHtml(u.role)})</option>`
    ),
  ].join("");

  const alertsHtml = detail.alerts.length
    ? detail.alerts
        .map(
          (a) => `
          <div class="siem-panel-inset p-3 d-flex flex-wrap align-items-center justify-content-between gap-2">
            <div>
              <div class="d-flex align-items-center gap-2 flex-wrap">
                ${severityBadge(a.severity)}
                ${statusBadge(a.status)}
                <span class="badge bg-dark border border-secondary text-info mono">${escapeHtml(a.mitre_technique)}</span>
                <span class="small fw-semibold text-white">${escapeHtml(a.title)}</span>
              </div>
              <div class="text-secondary mt-1" style="font-size: 0.74rem;">
                ${escapeHtml(a.mitre_tactic)} &middot; Triggered ${escapeHtml(formatUtcDate(a.triggered_at))} &middot; ${escapeHtml((a.event_ids || []).length)} linked event(s)
              </div>
            </div>
            <button type="button" data-alert-id="${a.id}" data-next-status="${a.status === "DISMISSED" ? "LINKED" : "DISMISSED"}" class="toggle-alert-btn btn btn-sm btn-outline-secondary py-1 px-2" style="font-size: 0.74rem;">
              ${a.status === "DISMISSED" ? "Re-link" : "Dismiss"}
            </button>
          </div>`
        )
        .join("")
    : `<div class="small text-secondary">No linked alerts.</div>`;

  const eventsHtml = detail.events.length
    ? detail.events
        .map(
          (ev) => `
          <div class="siem-timeline-item">
            <span class="siem-timeline-dot"></span>
            <div class="d-flex flex-wrap align-items-center gap-1 small">
              <span class="mono text-secondary" style="font-size: 0.75rem;">${escapeHtml(formatUtcDate(ev.timestamp))}</span>
              ${severityBadge(ev.severity)}
              <span class="badge bg-dark border border-secondary text-light mono">${escapeHtml(ev.source)}</span>
              <span class="badge bg-dark border border-info-subtle text-info mono">${escapeHtml(ev.event_type)}</span>
            </div>
            <div class="mt-1 small text-light">${escapeHtml(ev.summary)}</div>
            <div class="mt-1 text-secondary mono" style="font-size: 0.73rem;">
              IP: ${escapeHtml(ev.source_ip || "—")} | Actor: ${escapeHtml(ev.username_actor || "—")} | Target: ${escapeHtml(ev.target_resource || "—")}
            </div>
          </div>`
        )
        .join("")
    : `<div class="small text-secondary">No timeline events linked.</div>`;

  const notesHtml = detail.notes.length
    ? detail.notes
        .map(
          (n) => `
          <div class="siem-panel-inset p-3">
            <div class="d-flex align-items-center justify-content-between text-secondary mb-1" style="font-size: 0.74rem;">
              <span class="fw-semibold text-info">${escapeHtml(n.author_username || "analyst")}</span>
              <span>${escapeHtml(formatUtcDate(n.created_at))}</span>
            </div>
            <p class="small text-light mb-0" style="white-space: pre-wrap;">${escapeHtml(n.content)}</p>
          </div>`
        )
        .join("")
    : `<div class="small text-secondary">No investigation notes recorded yet.</div>`;

  bodyEl.innerHTML = `
    <div class="siem-panel-inset p-3 d-flex flex-wrap align-items-center justify-content-between gap-3">
      <div class="vstack gap-2">
        <div class="d-flex align-items-center gap-2 flex-wrap">
          ${statusBadge(detail.status)}
          <span class="small text-secondary mono">Source IP: ${escapeHtml(detail.source_ip || "N/A")}</span>
        </div>
        <div class="d-flex flex-wrap gap-1">${mitreChips || '<span class="small text-secondary">No MITRE tags</span>'}</div>
      </div>
      <div class="d-flex gap-2">
        <button id="drawer-download-md" type="button" class="btn btn-sm btn-info text-dark fw-bold">
          <i class="bi bi-download me-1"></i>Download Incident Report (.md)
        </button>
        <button id="drawer-download-json" type="button" class="btn btn-sm btn-outline-secondary">
          JSON
        </button>
      </div>
    </div>

    <div class="siem-panel-inset p-3 small text-light lh-base">
      ${escapeHtml(detail.description)}
    </div>

    <!-- Workflow & Analyst Assignment -->
    <form id="drawer-workflow-form" class="siem-panel-inset p-3 row g-2 align-items-end m-0">
      <div class="col-12 col-sm-4">
        <label class="form-label text-uppercase text-secondary fw-semibold mb-1" style="font-size: 0.7rem;">Incident Status</label>
        <select id="drawer-status-select" class="form-select form-select-sm">${statusOptions}</select>
      </div>
      <div class="col-12 col-sm-4">
        <label class="form-label text-uppercase text-secondary fw-semibold mb-1" style="font-size: 0.7rem;">Assigned Analyst</label>
        <select id="drawer-assignee-select" class="form-select form-select-sm">${userOptions}</select>
      </div>
      <div class="col-12 col-sm-4">
        <button type="submit" class="btn btn-sm btn-success fw-semibold w-100">Update Incident</button>
      </div>
    </form>

    <!-- Linked Alerts -->
    <div>
      <h6 class="text-uppercase fw-bold text-secondary mb-2" style="font-size: 0.74rem; letter-spacing: 0.06em;">Linked Alerts (${detail.alerts.length})</h6>
      <div class="vstack gap-2">${alertsHtml}</div>
    </div>

    <!-- Chronological Event Timeline -->
    <div>
      <h6 class="text-uppercase fw-bold text-secondary mb-2" style="font-size: 0.74rem; letter-spacing: 0.06em;">Chronological Event Timeline (${detail.events.length})</h6>
      <div class="siem-panel-inset p-3">${eventsHtml}</div>
    </div>

    <!-- Investigation Notes -->
    <div>
      <h6 class="text-uppercase fw-bold text-secondary mb-2" style="font-size: 0.74rem; letter-spacing: 0.06em;">Analyst Investigation Notes (${detail.notes.length})</h6>
      <div class="vstack gap-2 mb-3">${notesHtml}</div>
      <form id="drawer-note-form" class="d-flex gap-2">
        <input id="drawer-note-input" type="text" required placeholder="Document triage findings, containment actions, or evidence..." class="form-control form-control-sm" />
        <button type="submit" class="btn btn-sm btn-outline-info text-nowrap">Add Note</button>
      </form>
    </div>
  `;

  document.getElementById("drawer-download-md")?.addEventListener("click", async () => {
    try {
      await api.downloadIncidentReport(incidentId, "markdown");
      showToast(`Downloaded incident-${incidentId}-report.md`, "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  document.getElementById("drawer-download-json")?.addEventListener("click", async () => {
    try {
      await api.downloadIncidentReport(incidentId, "json");
      showToast(`Downloaded incident-${incidentId}-report.json`, "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  document.getElementById("drawer-workflow-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const nextStatus = document.getElementById("drawer-status-select").value;
    const rawAssignee = document.getElementById("drawer-assignee-select").value;
    try {
      await api.updateIncident(incidentId, {
        status: nextStatus,
        assigned_to: rawAssignee ? Number(rawAssignee) : null,
      });
      showToast(`Incident #${incidentId} updated (${nextStatus})`, "success");
      await openIncidentDrawer(incidentId, onIncidentChanged);
      if (typeof onIncidentChanged === "function") onIncidentChanged();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  document.getElementById("drawer-note-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const input = document.getElementById("drawer-note-input");
    const content = input.value.trim();
    if (!content) return;
    try {
      await api.addIncidentNote(incidentId, content);
      showToast("Investigation note added", "success");
      await openIncidentDrawer(incidentId, onIncidentChanged);
      if (typeof onIncidentChanged === "function") onIncidentChanged();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  bodyEl.querySelectorAll(".toggle-alert-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await api.updateAlertStatus(Number(btn.dataset.alertId), btn.dataset.nextStatus);
        showToast("Alert status updated", "success");
        await openIncidentDrawer(incidentId, onIncidentChanged);
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  });
}

export async function renderIncidentsView(container, ctx) {
  const filters = ctx.incidentFilters || { status: "", severity: "", source_ip: "", page: 1 };
  ctx.incidentFilters = filters;

  container.innerHTML = `
    <div class="vstack gap-4">
      <div class="siem-card p-3">
        <form id="incidents-filter-form" class="row g-2 align-items-end">
          <div class="col-12 col-sm-6 col-lg-3">
            <label class="form-label text-uppercase text-secondary fw-semibold mb-1" style="font-size: 0.7rem;">Status</label>
            <select id="inc-filter-status" class="form-select form-select-sm">
              <option value="">All Statuses</option>
              ${["OPEN", "INVESTIGATING", "CONTAINED", "RESOLVED", "FALSE_POSITIVE"]
                .map((s) => `<option value="${s}" ${filters.status === s ? "selected" : ""}>${s}</option>`)
                .join("")}
            </select>
          </div>
          <div class="col-12 col-sm-6 col-lg-3">
            <label class="form-label text-uppercase text-secondary fw-semibold mb-1" style="font-size: 0.7rem;">Severity</label>
            <select id="inc-filter-severity" class="form-select form-select-sm">
              <option value="">All Severities</option>
              ${["CRITICAL", "HIGH", "MEDIUM", "LOW"]
                .map((s) => `<option value="${s}" ${filters.severity === s ? "selected" : ""}>${s}</option>`)
                .join("")}
            </select>
          </div>
          <div class="col-12 col-sm-6 col-lg-3">
            <label class="form-label text-uppercase text-secondary fw-semibold mb-1" style="font-size: 0.7rem;">Source IP (Live Match)</label>
            <input id="inc-filter-ip" type="text" value="${escapeHtml(filters.source_ip)}" placeholder="Type partial IP e.g. 194" class="form-control form-control-sm mono" />
          </div>
          <div class="col-12 col-sm-6 col-lg-3 d-flex gap-2">
            <button type="submit" class="btn btn-sm btn-info text-dark fw-bold flex-grow-1">Apply</button>
            <button id="inc-filter-reset" type="button" class="btn btn-sm btn-outline-secondary">Reset</button>
          </div>
        </form>
      </div>

      <div class="siem-card overflow-hidden">
        <div class="siem-card-header d-flex flex-wrap align-items-center justify-content-between gap-2">
          <span class="small text-secondary">Click any incident to open full investigation drawer, notes &amp; report export</span>
          <span id="incidents-total-badge" class="badge bg-secondary-subtle text-light border border-secondary">Loading...</span>
        </div>
        <div class="table-responsive">
          <table class="table table-hover siem-table align-middle">
            <thead>
              <tr>
                <th>Incident</th>
                <th>Severity</th>
                <th>Status</th>
                <th>MITRE</th>
                <th>Source IP</th>
                <th>Updated (UTC)</th>
              </tr>
            </thead>
            <tbody id="incidents-tbody">
              <tr><td colspan="6" class="text-center py-4 small text-secondary">Loading incidents...</td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>
  `;

  async function refreshRows() {
    const tbody = document.getElementById("incidents-tbody");
    const totalBadge = document.getElementById("incidents-total-badge");
    if (!tbody || !totalBadge) return;

    let data;
    try {
      const [incData, openData] = await Promise.all([
        api.getIncidents({
          page: filters.page || 1,
          page_size: 25,
          status: filters.status,
          severity: filters.severity,
          source_ip: filters.source_ip,
        }),
        api.getIncidents({ status: "OPEN,INVESTIGATING", page_size: 1 }),
      ]);
      data = incData;
      ctx.updateOpenIncidentsBadge(openData.total);
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="6" class="text-center py-4 small text-danger">${escapeHtml(err.message)}</td></tr>`;
      return;
    }

    totalBadge.textContent = `${data.total} incident(s)`;
    tbody.innerHTML = data.items.length
      ? data.items
          .map((inc) => {
            const mitres = (inc.mitre_techniques || [])
              .slice(0, 3)
              .map(
                (t) =>
                  `<span class="badge bg-info-subtle text-info border border-info-subtle mono">${escapeHtml(t)}</span>`
              )
              .join(" ");
            return `
              <tr data-incident-id="${inc.id}" class="incident-row" style="cursor: pointer;">
                <td>
                  <div class="d-flex align-items-center gap-2">
                    <span class="small mono text-secondary">#${inc.id}</span>
                    <span class="small fw-semibold text-white text-truncate" style="max-width: 340px;" title="${escapeHtml(inc.title)}">${escapeHtml(inc.title)}</span>
                  </div>
                </td>
                <td class="text-nowrap">${severityBadge(inc.severity)}</td>
                <td class="text-nowrap">${statusBadge(inc.status)}</td>
                <td><div class="d-flex flex-wrap gap-1">${mitres || "—"}</div></td>
                <td class="small mono text-light text-nowrap">${escapeHtml(inc.source_ip || "—")}</td>
                <td class="small text-secondary text-nowrap">${escapeHtml(formatUtcDate(inc.updated_at).slice(0, 16))}</td>
              </tr>
            `;
          })
          .join("")
      : `<tr><td colspan="6" class="text-center py-5 small text-secondary">No correlated incidents match these filters. Run an attack simulation to generate incidents.</td></tr>`;

    tbody.querySelectorAll(".incident-row").forEach((row) => {
      row.addEventListener("click", () => {
        openIncidentDrawer(Number(row.dataset.incidentId), refreshRows);
      });
    });
  }

  let ipDebounceTimer = null;
  const ipInput = document.getElementById("inc-filter-ip");
  const statusSelect = document.getElementById("inc-filter-status");
  const sevSelect = document.getElementById("inc-filter-severity");

  ipInput?.addEventListener("input", () => {
    clearTimeout(ipDebounceTimer);
    ipDebounceTimer = setTimeout(() => {
      filters.source_ip = ipInput.value.trim();
      filters.page = 1;
      ctx.incidentFilters = filters;
      refreshRows();
    }, 180);
  });

  statusSelect?.addEventListener("change", () => {
    filters.status = statusSelect.value;
    filters.page = 1;
    ctx.incidentFilters = filters;
    refreshRows();
  });

  sevSelect?.addEventListener("change", () => {
    filters.severity = sevSelect.value;
    filters.page = 1;
    ctx.incidentFilters = filters;
    refreshRows();
  });

  document.getElementById("incidents-filter-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    clearTimeout(ipDebounceTimer);
    filters.status = statusSelect.value;
    filters.severity = sevSelect.value;
    filters.source_ip = ipInput.value.trim();
    filters.page = 1;
    ctx.incidentFilters = filters;
    refreshRows();
  });

  document.getElementById("inc-filter-reset")?.addEventListener("click", () => {
    clearTimeout(ipDebounceTimer);
    filters.status = "";
    filters.severity = "";
    filters.source_ip = "";
    filters.page = 1;
    statusSelect.value = "";
    sevSelect.value = "";
    ipInput.value = "";
    ctx.incidentFilters = filters;
    refreshRows();
  });

  await refreshRows();
}

// =========================================================================
// 3. EVENT & LOG EXPLORER
// =========================================================================

export async function renderEventsView(container, ctx) {
  const filters = ctx.eventFilters || {
    search: "",
    source: "",
    severity: "",
    event_type: "",
    source_ip: "",
    page: 1,
  };
  ctx.eventFilters = filters;
  const expandedIds = new Set();
  let lastTotalPages = 0;

  container.innerHTML = `
    <div class="vstack gap-4">
      <div class="siem-card">
        <div class="siem-card-header d-flex flex-wrap align-items-center justify-content-between gap-2">
          <h3 class="h6 fw-bold text-white mb-0">Filter Telemetry &amp; Ingest Logs</h3>
          <div>
            <input id="event-upload-input" type="file" accept=".json,.csv" class="d-none" />
            <button id="event-upload-btn" type="button" class="btn btn-sm btn-success fw-semibold">
              <i class="bi bi-upload me-1"></i>Upload Log File (.json/.csv)
            </button>
          </div>
        </div>

        <form id="events-filter-form" class="p-3 row g-2 align-items-end">
          <div class="col-12 col-lg-4">
            <label class="form-label text-uppercase text-secondary fw-semibold mb-1" style="font-size: 0.7rem;">Search</label>
            <input id="ev-filter-search" type="text" value="${escapeHtml(filters.search)}" placeholder="Keyword in summary, path, payload..." class="form-control form-control-sm" />
          </div>
          <div class="col-6 col-lg-2">
            <label class="form-label text-uppercase text-secondary fw-semibold mb-1" style="font-size: 0.7rem;">Source</label>
            <select id="ev-filter-source" class="form-select form-select-sm">
              <option value="">All Sources</option>
              ${["auth_system", "file_monitor", "web_analyzer", "firewall"]
                .map((s) => `<option value="${s}" ${filters.source === s ? "selected" : ""}>${s}</option>`)
                .join("")}
            </select>
          </div>
          <div class="col-6 col-lg-2">
            <label class="form-label text-uppercase text-secondary fw-semibold mb-1" style="font-size: 0.7rem;">Severity</label>
            <select id="ev-filter-severity" class="form-select form-select-sm">
              <option value="">All Severities</option>
              ${["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
                .map((s) => `<option value="${s}" ${filters.severity === s ? "selected" : ""}>${s}</option>`)
                .join("")}
            </select>
          </div>
          <div class="col-6 col-lg-1">
            <label class="form-label text-uppercase text-secondary fw-semibold mb-1" style="font-size: 0.7rem;">Event</label>
            <input id="ev-filter-type" type="text" value="${escapeHtml(filters.event_type)}" placeholder="type" class="form-control form-control-sm mono" />
          </div>
          <div class="col-6 col-lg-1">
            <label class="form-label text-uppercase text-secondary fw-semibold mb-1" style="font-size: 0.7rem;">IP</label>
            <input id="ev-filter-ip" type="text" value="${escapeHtml(filters.source_ip)}" placeholder="ip" class="form-control form-control-sm mono" />
          </div>
          <div class="col-12 col-lg-2 d-flex gap-2">
            <button type="submit" class="btn btn-sm btn-info text-dark fw-bold flex-grow-1">Filter</button>
            <button id="ev-filter-reset" type="button" class="btn btn-sm btn-outline-secondary">Reset</button>
          </div>
        </form>
      </div>

      <div class="siem-card overflow-hidden">
        <div class="siem-card-header d-flex flex-wrap align-items-center justify-content-between gap-2">
          <span class="small text-secondary">Click any event row to expand normalized tags &amp; raw JSON payload</span>
          <span id="events-page-badge" class="badge bg-secondary-subtle text-light border border-secondary">Loading...</span>
        </div>
        <div class="table-responsive">
          <table class="table table-hover siem-table align-middle">
            <thead>
              <tr>
                <th>Time (UTC)</th>
                <th>Severity</th>
                <th>Event / Source</th>
                <th>IP / Actor</th>
                <th>Summary</th>
              </tr>
            </thead>
            <tbody id="events-tbody">
              <tr><td colspan="5" class="text-center py-4 small text-secondary">Loading events...</td></tr>
            </tbody>
          </table>
        </div>
        <div class="px-4 py-3 siem-divider d-flex align-items-center justify-content-between">
          <button id="ev-prev-page" type="button" disabled class="btn btn-sm btn-outline-secondary">Previous</button>
          <span id="events-footer-page" class="small text-secondary">Page 1 / 1</span>
          <button id="ev-next-page" type="button" disabled class="btn btn-sm btn-outline-secondary">Next</button>
        </div>
      </div>
    </div>
  `;

  async function refreshRows() {
    const tbody = document.getElementById("events-tbody");
    const pageBadge = document.getElementById("events-page-badge");
    const footerPage = document.getElementById("events-footer-page");
    const prevBtn = document.getElementById("ev-prev-page");
    const nextBtn = document.getElementById("ev-next-page");
    if (!tbody) return;

    let data;
    try {
      data = await api.getEvents({
        page: filters.page || 1,
        page_size: 25,
        search: filters.search,
        source: filters.source,
        severity: filters.severity,
        event_type: filters.event_type,
        source_ip: filters.source_ip,
      });
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="5" class="text-center py-4 small text-danger">${escapeHtml(err.message)}</td></tr>`;
      return;
    }

    lastTotalPages = data.total_pages;
    if (pageBadge) {
      pageBadge.textContent = `Page ${data.page} of ${Math.max(1, data.total_pages)} (${data.total} events)`;
    }
    if (footerPage) {
      footerPage.textContent = `Page ${data.page} / ${Math.max(1, data.total_pages)}`;
    }
    if (prevBtn) prevBtn.disabled = data.page <= 1;
    if (nextBtn) nextBtn.disabled = data.page >= data.total_pages;

    tbody.innerHTML = data.items.length
      ? data.items
          .map((ev) => {
            const isExpanded = expandedIds.has(ev.id);
            const tagsHtml = (ev.normalized_tags || [])
              .map(
                (tag) =>
                  `<span class="badge bg-dark border border-secondary text-info mono fw-normal">${escapeHtml(tag)}</span>`
              )
              .join(" ");

            return `
              <tr data-event-id="${ev.id}" class="event-row" style="cursor: pointer;">
                <td class="small mono text-secondary text-nowrap">${escapeHtml(formatUtcDate(ev.timestamp).slice(0, 19))}</td>
                <td class="text-nowrap">${severityBadge(ev.severity)}</td>
                <td class="text-nowrap">
                  <div class="small mono text-info fw-semibold">${escapeHtml(ev.event_type)}</div>
                  <div class="text-secondary mono" style="font-size: 0.72rem;">${escapeHtml(ev.source)}</div>
                </td>
                <td class="text-nowrap">
                  <div class="small mono text-light">${escapeHtml(ev.source_ip || "—")}</div>
                  <div class="text-secondary" style="font-size: 0.72rem;">${escapeHtml(ev.username_actor || "—")}</div>
                </td>
                <td class="small text-light text-truncate" style="max-width: 380px;" title="${escapeHtml(ev.summary)}">${escapeHtml(ev.summary)}</td>
              </tr>
              <tr id="event-detail-${ev.id}" class="${isExpanded ? "" : "d-none"}">
                <td colspan="5" class="p-3" style="background: #060b14;">
                  <div class="vstack gap-2">
                    <div class="small">
                      <span class="text-uppercase text-secondary fw-semibold me-2" style="font-size: 0.7rem;">Target Resource:</span>
                      <span class="mono text-light">${escapeHtml(ev.target_resource || "N/A")}</span>
                    </div>
                    <div class="d-flex flex-wrap gap-1">${tagsHtml}</div>
                    <div>
                      <div class="text-uppercase text-secondary fw-semibold mb-1" style="font-size: 0.7rem;">Raw JSON Payload</div>
                      <pre class="p-3 mb-0 rounded-3 border small mono text-success overflow-x-auto" style="background: #0b1322; border-color: var(--siem-border) !important;">${escapeHtml(JSON.stringify(ev.raw_payload, null, 2))}</pre>
                    </div>
                  </div>
                </td>
              </tr>
            `;
          })
          .join("")
      : `<tr><td colspan="5" class="text-center py-5 small text-secondary">No security events match your query. Upload a log file or run the simulator.</td></tr>`;

    tbody.querySelectorAll(".event-row").forEach((row) => {
      row.addEventListener("click", () => {
        const id = Number(row.dataset.eventId);
        const detailRow = document.getElementById(`event-detail-${id}`);
        if (!detailRow) return;
        const hidden = detailRow.classList.toggle("d-none");
        if (hidden) expandedIds.delete(id);
        else expandedIds.add(id);
      });
    });
  }

  const uploadInput = document.getElementById("event-upload-input");
  document.getElementById("event-upload-btn")?.addEventListener("click", () => uploadInput?.click());
  uploadInput?.addEventListener("change", async () => {
    const file = uploadInput.files?.[0];
    if (!file) return;
    try {
      const res = await api.uploadEventsFile(file);
      showToast(
        `Uploaded ${res.ingested_count} event(s) from ${res.filename} (${res.alerts_triggered} alert(s) triggered)`,
        "success"
      );
      filters.page = 1;
      refreshRows();
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      uploadInput.value = "";
    }
  });

  let evDebounce = null;
  const searchInput = document.getElementById("ev-filter-search");
  const sourceSelect = document.getElementById("ev-filter-source");
  const sevSelect = document.getElementById("ev-filter-severity");
  const typeInput = document.getElementById("ev-filter-type");
  const ipInput = document.getElementById("ev-filter-ip");

  const scheduleLiveFilter = () => {
    clearTimeout(evDebounce);
    evDebounce = setTimeout(() => {
      filters.search = searchInput.value.trim();
      filters.event_type = typeInput.value.trim();
      filters.source_ip = ipInput.value.trim();
      filters.page = 1;
      refreshRows();
    }, 180);
  };

  searchInput?.addEventListener("input", scheduleLiveFilter);
  typeInput?.addEventListener("input", scheduleLiveFilter);
  ipInput?.addEventListener("input", scheduleLiveFilter);
  sourceSelect?.addEventListener("change", () => {
    filters.source = sourceSelect.value;
    filters.page = 1;
    refreshRows();
  });
  sevSelect?.addEventListener("change", () => {
    filters.severity = sevSelect.value;
    filters.page = 1;
    refreshRows();
  });

  document.getElementById("events-filter-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    clearTimeout(evDebounce);
    filters.search = searchInput.value.trim();
    filters.source = sourceSelect.value;
    filters.severity = sevSelect.value;
    filters.event_type = typeInput.value.trim();
    filters.source_ip = ipInput.value.trim();
    filters.page = 1;
    refreshRows();
  });

  document.getElementById("ev-filter-reset")?.addEventListener("click", () => {
    clearTimeout(evDebounce);
    Object.assign(filters, {
      search: "",
      source: "",
      severity: "",
      event_type: "",
      source_ip: "",
      page: 1,
    });
    searchInput.value = "";
    sourceSelect.value = "";
    sevSelect.value = "";
    typeInput.value = "";
    ipInput.value = "";
    refreshRows();
  });

  document.getElementById("ev-prev-page")?.addEventListener("click", () => {
    if (filters.page > 1) {
      filters.page -= 1;
      refreshRows();
    }
  });
  document.getElementById("ev-next-page")?.addEventListener("click", () => {
    if (filters.page < lastTotalPages) {
      filters.page += 1;
      refreshRows();
    }
  });

  await refreshRows();
}

// =========================================================================
// 4. DETECTION RULES ENGINE
// =========================================================================

function openRuleModal(existingRule, onSaved) {
  const modalEl = document.getElementById("rule-modal-backdrop");
  const titleEl = document.getElementById("rule-modal-title");
  const formEl = document.getElementById("rule-modal-form");

  const isEdit = Boolean(existingRule);
  titleEl.textContent = isEdit ? `Edit Rule #${existingRule.id}` : "Create Detection Rule";

  const cond = existingRule?.condition_json || {
    type: "threshold",
    threshold: 5,
    window_seconds: 60,
    group_by: "source_ip",
  };

  formEl.innerHTML = `
    <div class="row g-3">
      <div class="col-12">
        <label class="form-label small text-uppercase text-secondary fw-semibold">Rule Name</label>
        <input id="rm-name" type="text" required value="${escapeHtml(existingRule?.name || "")}" placeholder="e.g. Custom SSH Sweep" class="form-control" />
      </div>
      <div class="col-12">
        <label class="form-label small text-uppercase text-secondary fw-semibold">Description</label>
        <textarea id="rm-desc" rows="2" required class="form-control">${escapeHtml(existingRule?.description || "")}</textarea>
      </div>
      <div class="col-12 col-sm-6">
        <label class="form-label small text-uppercase text-secondary fw-semibold">Event Type Match</label>
        <input id="rm-event-type" type="text" required value="${escapeHtml(existingRule?.event_type_match || "login_failed")}" placeholder="login_failed or a,b" class="form-control mono" />
      </div>
      <div class="col-12 col-sm-6">
        <label class="form-label small text-uppercase text-secondary fw-semibold">Severity</label>
        <select id="rm-severity" class="form-select">
          ${["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
            .map((s) => `<option value="${s}" ${(existingRule?.severity || "HIGH") === s ? "selected" : ""}>${s}</option>`)
            .join("")}
        </select>
      </div>
      <div class="col-12 col-sm-6">
        <label class="form-label small text-uppercase text-secondary fw-semibold">MITRE Tactic</label>
        <input id="rm-tactic" type="text" required value="${escapeHtml(existingRule?.mitre_tactic || "Credential Access")}" class="form-control" />
      </div>
      <div class="col-12 col-sm-6">
        <label class="form-label small text-uppercase text-secondary fw-semibold">MITRE Technique ID</label>
        <input id="rm-technique" type="text" required value="${escapeHtml(existingRule?.mitre_technique || "T1110")}" class="form-control mono" />
      </div>
      <div class="col-12 col-sm-6">
        <label class="form-label small text-uppercase text-secondary fw-semibold">Quick Threshold Edit</label>
        <input id="rm-threshold" type="number" step="any" value="${escapeHtml(cond.threshold ?? "")}" placeholder="e.g. 5" class="form-control mono" />
      </div>
      <div class="col-12 col-sm-6">
        <label class="form-label small text-uppercase text-secondary fw-semibold">Quick Window Seconds</label>
        <input id="rm-window" type="number" value="${escapeHtml(cond.window_seconds ?? "")}" placeholder="e.g. 60" class="form-control mono" />
      </div>
      <div class="col-12">
        <label class="form-label small text-uppercase text-secondary fw-semibold">Condition JSON</label>
        <textarea id="rm-condition" rows="5" required class="form-control mono small text-success">${escapeHtml(JSON.stringify(cond, null, 2))}</textarea>
      </div>
      <div class="col-12">
        <div class="form-check form-switch">
          <input id="rm-active" class="form-check-input" type="checkbox" ${existingRule ? (existingRule.is_active ? "checked" : "") : "checked"} />
          <label class="form-check-label small text-light" for="rm-active">Rule is active</label>
        </div>
      </div>
    </div>
    <div class="pt-3 siem-divider d-flex justify-content-end gap-2">
      <button id="rm-cancel" type="button" class="btn btn-sm btn-outline-secondary" data-bs-dismiss="modal">Cancel</button>
      <button type="submit" class="btn btn-sm btn-info text-dark fw-bold">${isEdit ? "Save Rule Changes" : "Create Rule"}</button>
    </div>
  `;

  const thresholdInput = document.getElementById("rm-threshold");
  const windowInput = document.getElementById("rm-window");
  const condTextarea = document.getElementById("rm-condition");

  const syncQuickInputsToJson = () => {
    try {
      const parsed = JSON.parse(condTextarea.value);
      if (thresholdInput.value !== "") parsed.threshold = Number(thresholdInput.value);
      if (windowInput.value !== "") parsed.window_seconds = Number(windowInput.value);
      condTextarea.value = JSON.stringify(parsed, null, 2);
    } catch {
      // Keep user's manual JSON intact
    }
  };
  thresholdInput?.addEventListener("input", syncQuickInputsToJson);
  windowInput?.addEventListener("input", syncQuickInputsToJson);

  const modalInstance =
    typeof window.bootstrap !== "undefined"
      ? window.bootstrap.Modal.getOrCreateInstance(modalEl)
      : null;
  modalInstance?.show();

  formEl.onsubmit = async (e) => {
    e.preventDefault();
    let parsedCond;
    try {
      parsedCond = JSON.parse(condTextarea.value);
    } catch {
      showToast("Condition JSON is not valid JSON", "error");
      return;
    }

    const payload = {
      name: document.getElementById("rm-name").value.trim(),
      description: document.getElementById("rm-desc").value.trim(),
      event_type_match: document.getElementById("rm-event-type").value.trim(),
      condition_json: parsedCond,
      severity: document.getElementById("rm-severity").value,
      mitre_tactic: document.getElementById("rm-tactic").value.trim(),
      mitre_technique: document.getElementById("rm-technique").value.trim(),
      is_active: document.getElementById("rm-active").checked,
    };

    try {
      if (isEdit) {
        await api.updateRule(existingRule.id, payload);
        showToast(`Updated rule '${payload.name}'`, "success");
      } else {
        await api.createRule(payload);
        showToast(`Created rule '${payload.name}'`, "success");
      }
      modalInstance?.hide();
      onSaved();
    } catch (err) {
      showToast(err.message, "error");
    }
  };
}

export async function renderRulesView(container) {
  async function loadAndRender() {
    let rules;
    try {
      rules = await api.getRules();
    } catch (err) {
      container.innerHTML = `<div class="alert alert-danger small">${escapeHtml(err.message)}</div>`;
      return;
    }

    const rowsHtml = rules
      .map(
        (rule) => `
        <tr>
          <td>
            <div class="small fw-semibold text-white">${escapeHtml(rule.name)}</div>
            <div class="small text-secondary text-truncate" style="max-width: 310px;" title="${escapeHtml(rule.description)}">${escapeHtml(rule.description)}</div>
          </td>
          <td class="small mono text-info text-nowrap">${escapeHtml(rule.event_type_match)}</td>
          <td class="text-nowrap">
            <span class="badge bg-info-subtle text-info border border-info-subtle mono">${escapeHtml(rule.mitre_technique)}</span>
            <span class="small text-secondary ms-1">${escapeHtml(rule.mitre_tactic)}</span>
          </td>
          <td class="small mono text-light">${escapeHtml(formatRuleConditionSummary(rule.condition_json))}</td>
          <td class="text-nowrap">${severityBadge(rule.severity)}</td>
          <td class="text-end text-nowrap">
            <div class="d-inline-flex align-items-center gap-2">
              <div class="form-check form-switch mb-0">
                <input class="form-check-input toggle-rule-btn" type="checkbox" role="switch" data-rule-id="${rule.id}" ${rule.is_active ? "checked" : ""} style="cursor: pointer;" title="Enable / Disable" />
              </div>
              <button type="button" data-rule-id="${rule.id}" class="edit-rule-btn btn btn-sm btn-outline-secondary py-0 px-2" title="Edit Rule">
                <i class="bi bi-pencil"></i>
              </button>
              <button type="button" data-rule-id="${rule.id}" class="delete-rule-btn btn btn-sm btn-outline-danger py-0 px-2" title="Delete Rule">
                <i class="bi bi-trash"></i>
              </button>
            </div>
          </td>
        </tr>
      `
      )
      .join("");

    container.innerHTML = `
      <div class="vstack gap-4">
        <div class="siem-card p-3 d-flex flex-wrap align-items-center justify-content-between gap-3">
          <div>
            <h3 class="h6 fw-bold text-white mb-0">Correlation &amp; Threshold Rules (${rules.length})</h3>
            <div class="small text-secondary">Rules are evaluated automatically against all incoming telemetry.</div>
          </div>
          <button id="create-rule-btn" type="button" class="btn btn-sm btn-info text-dark fw-bold">
            <i class="bi bi-plus-lg me-1"></i>New Detection Rule
          </button>
        </div>

        <div class="siem-card overflow-hidden">
          <div class="table-responsive">
            <table class="table table-hover siem-table align-middle">
              <thead>
                <tr>
                  <th>Rule</th>
                  <th>Trigger Event</th>
                  <th>MITRE</th>
                  <th>Condition</th>
                  <th>Severity</th>
                  <th class="text-end">Status &amp; Actions</th>
                </tr>
              </thead>
              <tbody>${rowsHtml}</tbody>
            </table>
          </div>
        </div>
      </div>
    `;

    document.getElementById("create-rule-btn")?.addEventListener("click", () => {
      openRuleModal(null, loadAndRender);
    });

    container.querySelectorAll(".toggle-rule-btn").forEach((input) => {
      input.addEventListener("change", async () => {
        const id = Number(input.dataset.ruleId);
        const nextState = input.checked;
        try {
          await api.updateRule(id, { is_active: nextState });
          showToast(`Rule #${id} ${nextState ? "enabled" : "disabled"}`, "info");
        } catch (err) {
          input.checked = !nextState;
          showToast(err.message, "error");
        }
      });
    });

    container.querySelectorAll(".edit-rule-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const rule = rules.find((r) => r.id === Number(btn.dataset.ruleId));
        if (rule) openRuleModal(rule, loadAndRender);
      });
    });

    container.querySelectorAll(".delete-rule-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = Number(btn.dataset.ruleId);
        try {
          await api.deleteRule(id);
          showToast(`Rule #${id} deleted`, "success");
          loadAndRender();
        } catch (err) {
          showToast(err.message, "error");
        }
      });
    });
  }

  await loadAndRender();
}

// =========================================================================
// 5. DUMMY ATTACK SIMULATOR (LIVE DEMO LAB)
// =========================================================================

const SIMULATOR_SCENARIOS = [
  {
    id: "full_demo_dataset",
    title: "Populate Full Demo Dataset",
    badge: "RECOMMENDED",
    badgeClass: "bg-info-subtle text-info border border-info-subtle",
    description:
      "Generates baseline corporate traffic plus brute force, ransomware encryption, phishing wave, and off-hours privileged access.",
  },
  {
    id: "brute_force",
    title: "Simulate Brute-Force + Account Takeover",
    badge: "T1046 / T1110 / T1078",
    badgeClass: "badge-sev-critical",
    description:
      "Simulates reconnaissance port sweeps, rapid SSH/web failed logins, and successful post-brute-force account compromise.",
  },
  {
    id: "ransomware_burst",
    title: "Simulate Ransomware File Encryption Burst",
    badge: "T1486 CRITICAL",
    badgeClass: "badge-sev-critical",
    description:
      "Simulates high-entropy file writes (.locked/.enc), mass directory modifications, ransom note creation, and C2 egress block.",
  },
  {
    id: "phishing_wave",
    title: "Simulate Phishing Campaign",
    badge: "T1566 HIGH",
    badgeClass: "badge-sev-high",
    description:
      "Simulates employee-reported lookalike domains, IP-literal payload URLs, and blocked outbound connections to phishing hosts.",
  },
  {
    id: "baseline_traffic",
    title: "Generate Normal Baseline Traffic",
    badge: "BENIGN",
    badgeClass: "badge-sev-low",
    description:
      "Generates normal daytime employee logins, low-entropy office document edits, clean URL checks, and allowed firewall traffic.",
  },
];

export async function renderSimulatorView(container, ctx) {
  let lastRun = ctx.lastSimResult || null;

  function render() {
    const cardsHtml = SIMULATOR_SCENARIOS.map(
      (sc) => `
      <div class="col-12 col-md-6 col-xl-4">
        <div class="siem-card siem-card-interactive p-4 h-100 d-flex flex-column justify-content-between gap-3">
          <div>
            <span class="badge rounded-pill ${sc.badgeClass} mono mb-2">${escapeHtml(sc.badge)}</span>
            <h3 class="h6 fw-bold text-white">${escapeHtml(sc.title)}</h3>
            <p class="small text-secondary mb-0 lh-base">${escapeHtml(sc.description)}</p>
          </div>
          <button type="button" data-scenario="${sc.id}" class="sim-run-btn btn btn-info text-dark fw-bold btn-sm w-100 py-2">
            <i class="bi bi-play-fill me-1"></i>Run ${escapeHtml(sc.title)}
          </button>
        </div>
      </div>
    `
    ).join("");

    let resultBanner = "";
    if (lastRun) {
      const breakdownPills = Object.entries(lastRun.sources_breakdown || {})
        .map(
          ([src, cnt]) =>
            `<span class="badge bg-dark border border-secondary text-light mono fw-normal">${escapeHtml(src)}: ${escapeHtml(cnt)}</span>`
        )
        .join(" ");

      const incidentLinks =
        lastRun.incident_ids && lastRun.incident_ids.length
          ? lastRun.incident_ids
              .map(
                (incId) =>
                  `<button type="button" data-open-incident="${incId}" class="sim-open-incident btn btn-sm btn-danger fw-semibold">
                    Open Incident #${incId} &rarr;
                  </button>`
              )
              .join(" ")
          : `<span class="small text-success">No alerts/incidents triggered (expected for benign baseline traffic).</span>`;

      resultBanner = `
        <div class="siem-card p-4" style="border-color: rgba(34, 211, 238, 0.55);">
          <div class="d-flex flex-wrap align-items-center justify-content-between gap-3 pb-3 siem-divider border-top-0 border-bottom" style="border-color: var(--siem-border) !important;">
            <div>
              <div class="text-uppercase text-info fw-bold" style="font-size: 0.72rem;">Simulation Complete</div>
              <h4 class="h6 fw-bold text-white mb-0 mt-1">Scenario: <span class="mono">${escapeHtml(lastRun.scenario)}</span></h4>
            </div>
            <div class="d-flex gap-4 text-end">
              <div>
                <div class="small text-secondary">Events</div>
                <div class="fs-4 fw-bold text-white">${escapeHtml(lastRun.generated_count)}</div>
              </div>
              <div>
                <div class="small text-secondary">Alerts</div>
                <div class="fs-4 fw-bold text-warning">${escapeHtml(lastRun.alerts_triggered)}</div>
              </div>
              <div>
                <div class="small text-secondary">Incidents</div>
                <div class="fs-4 fw-bold text-danger">${escapeHtml(lastRun.incidents_affected)}</div>
              </div>
            </div>
          </div>
          <div class="d-flex flex-wrap gap-2 py-3">${breakdownPills}</div>
          <div class="pt-3 siem-divider d-flex flex-wrap align-items-center gap-2">
            <span class="small text-secondary me-1">Correlated Incidents:</span>
            ${incidentLinks}
          </div>
        </div>
      `;
    }

    container.innerHTML = `
      <div class="vstack gap-4">
        ${resultBanner}
        <div class="row g-3">${cardsHtml}</div>
      </div>
    `;

    container.querySelectorAll(".sim-run-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const scenario = btn.dataset.scenario;
        btn.disabled = true;
        const originalHtml = btn.innerHTML;
        btn.textContent = "Running Simulation...";
        try {
          lastRun = await api.runSimulator(scenario);
          ctx.lastSimResult = lastRun;
          const openData = await api.getIncidents({ status: "OPEN,INVESTIGATING", page_size: 1 });
          ctx.updateOpenIncidentsBadge(openData.total);
          showToast(
            `Generated ${lastRun.generated_count} events (${lastRun.alerts_triggered} alerts triggered)`,
            "success"
          );
          render();
        } catch (err) {
          showToast(err.message, "error");
          btn.disabled = false;
          btn.innerHTML = originalHtml;
        }
      });
    });

    container.querySelectorAll(".sim-open-incident").forEach((btn) => {
      btn.addEventListener("click", () => {
        const incId = Number(btn.dataset.openIncident);
        ctx.navigate("incidents", () => openIncidentDrawer(incId));
      });
    });
  }

  render();
}

// =========================================================================
// 6. AUDIT TRAIL
// =========================================================================

export async function renderAuditView(container) {
  const filters = { actor_username: "", action: "", page: 1 };

  async function loadAndRender() {
    let data;
    try {
      data = await api.getAuditLogs({
        page: filters.page,
        page_size: 25,
        actor_username: filters.actor_username,
        action: filters.action,
      });
    } catch (err) {
      container.innerHTML = `<div class="alert alert-danger small">${escapeHtml(err.message)}</div>`;
      return;
    }

    const rowsHtml = data.items.length
      ? data.items
          .map(
            (row) => `
            <tr>
              <td class="small mono text-secondary text-nowrap">${escapeHtml(formatUtcDate(row.timestamp).slice(0, 19))}</td>
              <td class="small fw-semibold text-info text-nowrap">${escapeHtml(row.actor_username)}</td>
              <td class="text-nowrap">
                <span class="badge bg-dark border border-secondary text-light mono fw-normal">${escapeHtml(row.action)}</span>
                <span class="small mono text-secondary ms-1">${escapeHtml(row.target_type)}${row.target_id ? ` #${escapeHtml(row.target_id)}` : ""}</span>
              </td>
              <td class="small text-light">${escapeHtml(row.details || "—")}</td>
            </tr>
          `
          )
          .join("")
      : `<tr><td colspan="4" class="text-center py-5 small text-secondary">No audit entries found.</td></tr>`;

    container.innerHTML = `
      <div class="vstack gap-4">
        <div class="siem-card p-3">
          <form id="audit-filter-form" class="row g-2 align-items-end">
            <div class="col-12 col-sm-4">
              <label class="form-label text-uppercase text-secondary fw-semibold mb-1" style="font-size: 0.7rem;">Actor Username</label>
              <input id="audit-actor" type="text" value="${escapeHtml(filters.actor_username)}" placeholder="admin, employee, detection_engine" class="form-control form-control-sm" />
            </div>
            <div class="col-12 col-sm-5">
              <label class="form-label text-uppercase text-secondary fw-semibold mb-1" style="font-size: 0.7rem;">Action</label>
              <input id="audit-action" type="text" value="${escapeHtml(filters.action)}" placeholder="e.g. INCIDENT_UPDATED, PORTAL_GUIDE_UPDATED" class="form-control form-control-sm mono" />
            </div>
            <div class="col-12 col-sm-3 d-flex gap-2">
              <button type="submit" class="btn btn-sm btn-info text-dark fw-bold flex-grow-1">Filter</button>
              <button id="audit-reset" type="button" class="btn btn-sm btn-outline-secondary">Reset</button>
            </div>
          </form>
        </div>

        <div class="siem-card overflow-hidden">
          <div class="siem-card-header d-flex align-items-center justify-content-between">
            <span class="small text-secondary">Immutable SOC Action &amp; Authentication Log</span>
            <span class="badge bg-secondary-subtle text-light border border-secondary">${data.total} record(s)</span>
          </div>
          <div class="table-responsive">
            <table class="table table-hover siem-table align-middle">
              <thead>
                <tr>
                  <th>Time (UTC)</th>
                  <th>Actor</th>
                  <th>Action &amp; Target</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>${rowsHtml}</tbody>
            </table>
          </div>
          <div class="px-4 py-3 siem-divider d-flex align-items-center justify-content-between">
            <button id="audit-prev" type="button" ${data.page <= 1 ? "disabled" : ""} class="btn btn-sm btn-outline-secondary">Previous</button>
            <span class="small text-secondary">Page ${data.page} / ${Math.max(1, data.total_pages)}</span>
            <button id="audit-next" type="button" ${data.page >= data.total_pages ? "disabled" : ""} class="btn btn-sm btn-outline-secondary">Next</button>
          </div>
        </div>
      </div>
    `;

    document.getElementById("audit-filter-form")?.addEventListener("submit", (e) => {
      e.preventDefault();
      filters.actor_username = document.getElementById("audit-actor").value.trim();
      filters.action = document.getElementById("audit-action").value.trim().toUpperCase();
      filters.page = 1;
      loadAndRender();
    });

    document.getElementById("audit-reset")?.addEventListener("click", () => {
      filters.actor_username = "";
      filters.action = "";
      filters.page = 1;
      loadAndRender();
    });

    document.getElementById("audit-prev")?.addEventListener("click", () => {
      if (filters.page > 1) {
        filters.page -= 1;
        loadAndRender();
      }
    });
    document.getElementById("audit-next")?.addEventListener("click", () => {
      if (filters.page < data.total_pages) {
        filters.page += 1;
        loadAndRender();
      }
    });
  }

  await loadAndRender();
}

// =========================================================================
// 7. ADMIN URL TRIAGE TOOL
// =========================================================================

export async function renderAdminTriageView(container, ctx) {
  await renderUrlTriagePortal(container, {
    isAdminMode: true,
    onEditGuide: () => ctx.navigate("guide"),
  });
}

// =========================================================================
// 8. PORTAL USAGE GUIDE EDITOR (ADMIN)
// =========================================================================

export async function renderGuideEditorView(container) {
  let guide;
  try {
    guide = await api.getPortalGuide();
  } catch (err) {
    container.innerHTML = `<div class="alert alert-danger small">${escapeHtml(err.message)}</div>`;
    return;
  }

  container.innerHTML = `
    <div class="row g-4 align-items-stretch">
      <div class="col-12 col-lg-6">
        <div class="siem-card h-100 d-flex flex-column">
          <div class="siem-card-header">
            <h3 class="h6 fw-bold text-white mb-0">Edit Employee &amp; User Portal Guide</h3>
            <div class="small text-secondary">Changes appear immediately inside the Employee Security Triage Portal.</div>
          </div>
          <form id="guide-editor-form" class="p-4 vstack gap-3 flex-grow-1">
            <div>
              <label for="guide-title-input" class="form-label small text-uppercase text-secondary fw-semibold">Panel Title</label>
              <input id="guide-title-input" type="text" required minlength="2" maxlength="200" value="${escapeHtml(guide.title)}" class="form-control" />
            </div>
            <div class="flex-grow-1 d-flex flex-column">
              <label for="guide-content-input" class="form-label small text-uppercase text-secondary fw-semibold">Usage Instructions</label>
              <textarea id="guide-content-input" rows="13" required minlength="10" class="form-control flex-grow-1">${escapeHtml(guide.content)}</textarea>
              <div class="form-text text-secondary small mt-1">
                Tip: Start numbered sections with <span class="mono text-info">1. Title</span> and bullet items with <span class="mono text-info">- Bullet text</span>.
              </div>
            </div>
            <div class="d-flex justify-content-end gap-2 pt-2 siem-divider">
              <button id="guide-save-btn" type="submit" class="btn btn-info text-dark fw-bold px-4">
                <i class="bi bi-save me-1"></i>Save Guide Changes
              </button>
            </div>
          </form>
        </div>
      </div>

      <div class="col-12 col-lg-6" id="guide-live-preview-slot">
        ${renderPortalGuideCard(guide)}
      </div>
    </div>
  `;

  const titleInput = document.getElementById("guide-title-input");
  const contentInput = document.getElementById("guide-content-input");
  const previewSlot = document.getElementById("guide-live-preview-slot");
  const saveBtn = document.getElementById("guide-save-btn");

  const updatePreview = () => {
    previewSlot.innerHTML = renderPortalGuideCard({
      ...guide,
      title: titleInput.value,
      content: contentInput.value,
    });
  };

  titleInput?.addEventListener("input", updatePreview);
  contentInput?.addEventListener("input", updatePreview);

  document.getElementById("guide-editor-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    saveBtn.disabled = true;
    saveBtn.textContent = "Saving...";
    try {
      guide = await api.updatePortalGuide(titleInput.value.trim(), contentInput.value.trim());
      updatePreview();
      showToast("Portal Usage Guide updated and logged to Audit Trail", "success");
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      saveBtn.disabled = false;
      saveBtn.innerHTML = `<i class="bi bi-save me-1"></i>Save Guide Changes`;
    }
  });
}
