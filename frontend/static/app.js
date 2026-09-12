const API = "/api";
let selectedId = "";
let pollTimer = null;
let currentView = "dashboard";
let state = { scans: [], schedules: [] };

const errorMessage = document.getElementById("error-message");
const severityGrid = document.getElementById("severity-grid");
const dashboardScanList = document.getElementById("dashboard-scan-list");
const scanList = document.getElementById("scan-list");
const scanDetail = document.getElementById("scan-detail");
const reportsList = document.getElementById("reports-list");
const scheduleList = document.getElementById("schedule-list");
const routeSurface = document.getElementById("route-surface");

function showError(message) {
  errorMessage.textContent = message;
  errorMessage.classList.remove("hidden");
}

function clearError() {
  errorMessage.textContent = "";
  errorMessage.classList.add("hidden");
}

async function jsonRequest(path, options) {
  const response = await fetch(`${API}${path}`, options);
  if (!response.ok) throw new Error(await response.text());
  return await response.json();
}

function setView(view) {
  currentView = view;
  if (routeSurface) {
    routeSurface.classList.remove("route-fade-in");
    routeSurface.classList.add("route-fade-out");
    window.setTimeout(() => {
      routeSurface.classList.remove("route-fade-out");
      routeSurface.classList.add("route-fade-in");
    }, 80);
  }
  document.querySelectorAll(".view-panel").forEach((section) => section.classList.add("hidden"));
  document.querySelectorAll("[data-view]").forEach((button) => button.classList.toggle("active", button.dataset.view === view));
  const section = document.getElementById(`view-${view}`);
  if (section) section.classList.remove("hidden");
}

function updateMetrics() {
  const total = state.scans.length;
  const running = state.scans.filter((scan) => ["running", "queued", "paused"].includes(scan.status)).length;
  const completed = state.scans.filter((scan) => scan.status === "completed").length;
  const scheduled = state.schedules.filter((item) => item.status === "scheduled").length;
  document.getElementById("metric-total-scans").textContent = String(total);
  document.getElementById("metric-running").textContent = String(running);
  document.getElementById("metric-completed").textContent = String(completed);
  document.getElementById("metric-scheduled").textContent = String(scheduled);
}

function renderSeverity(detail) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const finding of detail?.findings || []) {
    const sev = String(finding.severity || "info").toLowerCase();
    counts[sev] = (counts[sev] || 0) + 1;
  }
  severityGrid.innerHTML = Object.entries(counts).map(([label, value]) => `<div class="metric"><span>${label}</span><strong>${value}</strong></div>`).join("");
}

function renderDashboard() {
  const latest = state.scans.slice(0, 5);
  dashboardScanList.innerHTML = latest.length ? latest.map(renderScanCard).join("") : '<div class="muted">No scans yet.</div>';
  const latestCompleted = state.scans.find((scan) => scan.status === "completed");
  const latestText = latestCompleted ? `${escapeHtml(latestCompleted.target)} • ${escapeHtml(latestCompleted.phase)}` : "No completed scan yet.";
  document.getElementById("dashboard-summary").innerHTML = `
    <div class="entity-card"><div class="entity-title">Latest Completed</div><div class="entity-copy">${latestText}</div></div>
    <div class="entity-card"><div class="entity-title">Native Engines</div><div class="entity-copy">Crawler, parameter probes, form attacks, active heuristics, passive header review, report generation.</div></div>
  `;
}

function renderScanCard(scan) {
  return `
    <button class="scan-card ${scan.id === selectedId ? "active" : ""}" data-scan-id="${scan.id}">
      <div><strong>${escapeHtml(scan.target)}</strong></div>
      <div class="scan-meta">${escapeHtml(scan.status)} • ${escapeHtml(scan.phase)} • ${scan.progress}%</div>
      <div class="scan-meta">${new Date(scan.updated_at).toLocaleString()}</div>
    </button>
  `;
}

function bindScanButtons(root) {
  root.querySelectorAll("[data-scan-id]").forEach((button) => {
    button.addEventListener("click", () => {
      selectedId = button.getAttribute("data-scan-id") || "";
      refreshDetail();
      renderScans();
      setView("live-operations");
    });
  });
}

function renderScans() {
  const html = state.scans.length ? state.scans.map(renderScanCard).join("") : '<div class="muted">No scans yet.</div>';
  scanList.innerHTML = html;
  dashboardScanList.innerHTML = state.scans.slice(0, 5).length ? state.scans.slice(0, 5).map(renderScanCard).join("") : '<div class="muted">No scans yet.</div>';
  bindScanButtons(scanList);
  bindScanButtons(dashboardScanList);
}

function renderReports() {
  const completed = state.scans.filter((scan) => scan.status === "completed");
  reportsList.innerHTML = completed.length ? completed.map((scan) => `
    <div class="entity-card">
      <div class="entity-title">${escapeHtml(scan.target)}</div>
      <div class="entity-copy">${new Date(scan.updated_at).toLocaleString()} • ${escapeHtml(scan.phase)}</div>
      <div class="report-links">
        <a href="#" data-download-report="${scan.id}|sarif">SARIF</a>
        <a href="#" data-download-report="${scan.id}|txt">TXT</a>
        <a href="#" data-download-report="${scan.id}|html">HTML</a>
      </div>
    </div>
  `).join("") : '<div class="muted">No completed reports yet.</div>';
  bindReportDownloads(reportsList);
}

function renderSchedules() {
  scheduleList.innerHTML = state.schedules.length ? state.schedules.map((item) => `
    <div class="entity-card">
      <div class="entity-title">${escapeHtml(item.target)}</div>
      <div class="entity-copy">${new Date(item.scheduled_at).toLocaleString()} • ${escapeHtml(item.status)}</div>
      ${item.launched_scan_id ? `<div class="entity-copy">Scan: ${escapeHtml(item.launched_scan_id)}</div>` : ""}
      ${item.last_error ? `<div class="entity-copy">Error: ${escapeHtml(item.last_error)}</div>` : ""}
      <button class="quiet-button" data-delete-schedule="${item.id}" ${item.status !== "scheduled" ? "disabled" : ""}>Delete</button>
    </div>
  `).join("") : '<div class="muted">No scheduled scans yet.</div>';
  scheduleList.querySelectorAll("[data-delete-schedule]").forEach((button) => {
    button.addEventListener("click", () => deleteSchedule(button.getAttribute("data-delete-schedule")));
  });
}

function renderDetail(detail) {
  if (!detail) {
    scanDetail.innerHTML = '<div class="detail-state empty">Select a scan to inspect live operations.</div>';
    renderSeverity(null);
    return;
  }
  renderSeverity(detail);
  const findingsHtml = detail.findings.length ? detail.findings.map((finding) => `
    <div class="finding-card">
      <div class="finding-grid"><div><h3>${escapeHtml(finding.title)}</h3><div class="finding-url">${escapeHtml(finding.url)}</div></div><div class="scan-meta">${escapeHtml(finding.severity)} • ${escapeHtml(finding.confidence)}</div></div>
      <div class="finding-copy">${escapeHtml(finding.description)}</div>
      <div class="finding-copy"><strong>Remediation:</strong> ${escapeHtml(finding.remediation)}</div>
      <div class="evidence">
        <div><strong>Payload:</strong> ${escapeHtml(finding.evidence.payload)}</div>
        <div><strong>Parameter:</strong> ${escapeHtml(finding.evidence.parameter || "n/a")}</div>
        <div><strong>Status:</strong> ${escapeHtml(String(finding.evidence.status_code ?? "n/a"))}</div>
        <div><strong>Notes:</strong> ${escapeHtml((finding.evidence.notes || []).join(" • ") || "n/a")}</div>
      </div>
    </div>
  `).join("") : '<div class="muted">No findings yet.</div>';
  const logsHtml = detail.logs.length ? detail.logs.map((log) => `<div class="log-card"><div class="log-time">${new Date(log.time).toLocaleTimeString()} • ${escapeHtml(log.level)}</div><div class="finding-copy">${escapeHtml(log.message)}</div></div>`).join("") : '<div class="muted">No logs yet.</div>';
  const canPause = detail.status === "running" || detail.status === "queued";
  const canResume = detail.status === "paused";
  const canStop = !["completed", "failed", "stopped"].includes(detail.status);
  scanDetail.innerHTML = `
    <div class="detail-top">
      <div>
        <h2>${escapeHtml(detail.target)}</h2>
        <div class="scan-meta">Status: ${escapeHtml(detail.status)} • Phase: ${escapeHtml(detail.phase)} • Progress: ${detail.progress}%</div>
        <div class="scan-meta">Pages ${escapeHtml(String(detail.summary?.pages_discovered ?? 0))} • Forms ${escapeHtml(String(detail.summary?.forms_discovered ?? 0))} • Tested Forms ${escapeHtml(String(detail.summary?.forms_tested ?? 0))} • Param Targets ${escapeHtml(String(detail.summary?.parameterized_candidates ?? 0))}</div>
        <div class="scan-meta">Source: ${escapeHtml(String(detail.summary?.launch_source ?? "manual"))} • Port profile: ${escapeHtml(String(detail.summary?.port_probe_profile ?? "common"))} • Custom payloads: ${escapeHtml(String(detail.summary?.custom_payloads_loaded ?? 0))}</div>
      </div>
      <div class="button-row">
        <button class="quiet-button" data-scan-control="pause" ${canPause ? "" : "disabled"}>Pause</button>
        <button class="quiet-button" data-scan-control="resume" ${canResume ? "" : "disabled"}>Resume</button>
        <button class="quiet-button" data-scan-control="stop" ${canStop ? "" : "disabled"}>Stop</button>
      </div>
    </div>
    <section class="finding-list" style="margin-top:18px">${findingsHtml}</section>
    <section class="report-shell">
      <h3>Reports</h3>
      <div class="report-links">
        <a href="#" data-download-report="${detail.id}|sarif">SARIF</a>
        <a href="#" data-download-report="${detail.id}|txt">TXT</a>
        <a href="#" data-download-report="${detail.id}|html">HTML</a>
      </div>
    </section>
    <section class="log-shell"><h3>Execution Log</h3><div class="log-list">${logsHtml}</div></section>
  `;
  scanDetail.querySelectorAll("[data-scan-control]").forEach((button) => {
    button.addEventListener("click", () => controlScan(button.getAttribute("data-scan-control")));
  });
  bindReportDownloads(scanDetail);
}

async function saveReport(scanId, kind) {
  if (window.pywebview && window.pywebview.api && typeof window.pywebview.api.save_report === "function") {
    try {
      const result = await window.pywebview.api.save_report(scanId, kind);
      if (!result || !result.ok) {
        throw new Error(result?.error || "Report save was canceled or failed.");
      }
      clearError();
      showError(`Report saved to ${result.path}`);
      return;
    } catch (error) {
      showError(error instanceof Error ? error.message : String(error));
      return;
    }
  }

  window.location.href = `/api/scans/${scanId}/reports/${kind}`;
}

function bindReportDownloads(root) {
  root.querySelectorAll("[data-download-report]").forEach((button) => {
    button.addEventListener("click", (event) => {
      event.preventDefault();
      const payload = button.getAttribute("data-download-report") || "";
      const [scanId, kind] = payload.split("|");
      if (!scanId || !kind) return;
      saveReport(scanId, kind);
    });
  });
}

async function refreshScans() {
  state.scans = await jsonRequest("/scans", { cache: "no-store" });
  if (!selectedId && state.scans[0]?.id) selectedId = state.scans[0].id;
  updateMetrics();
  renderScans();
  renderReports();
  renderDashboard();
}

async function refreshSchedules() {
  state.schedules = await jsonRequest("/schedules", { cache: "no-store" });
  updateMetrics();
  renderSchedules();
}

async function refreshDetail() {
  if (!selectedId) {
    renderDetail(null);
    return;
  }
  const detail = await jsonRequest(`/scans/${selectedId}`, { cache: "no-store" });
  renderDetail(detail);
}

async function refreshAll() {
  try {
    await Promise.all([refreshScans(), refreshSchedules()]);
    await refreshDetail();
    clearError();
  } catch (error) {
    showError(error instanceof Error ? error.message : "Failed to refresh application state");
  }
}

async function startScan() {
  const targetInput = document.getElementById("target-input");
  const portProfileInput = document.getElementById("port-profile-input");
  const payloadFileInput = document.getElementById("payload-file-input");
  const target = targetInput.value.trim();
  const port_probe_profile = portProfileInput?.value || "common";
  if (!target) return showError("Target URL is required");
  clearError();
  try {
    const custom_payload_files = await readPayloadFiles(payloadFileInput?.files || []);
    const created = await jsonRequest("/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target, port_probe_profile, custom_payload_files }),
    });
    selectedId = created.id;
    setView("live-operations");
    await refreshAll();
  } catch (error) {
    showError(error instanceof Error ? error.message : "Failed to create scan");
  }
}

function updatePayloadFileSummary() {
  const payloadFileInput = document.getElementById("payload-file-input");
  const payloadFileSummary = document.getElementById("payload-file-summary");
  if (!payloadFileInput || !payloadFileSummary) return;
  const files = Array.from(payloadFileInput.files || []);
  payloadFileSummary.textContent = files.length ? `${files.length} file${files.length === 1 ? "" : "s"} selected` : "TXT, JSON, CSV, TSV";
}

async function readPayloadFiles(files) {
  const rows = [];
  for (const file of Array.from(files || [])) {
    if (file.size > 250000) {
      throw new Error(`Payload file is too large: ${file.name}`);
    }
    rows.push({ filename: file.name, content: await file.text() });
  }
  return rows;
}

async function createSchedule() {
  const target = document.getElementById("schedule-target").value.trim();
  const scheduledValue = document.getElementById("schedule-datetime").value;
  if (!target || !scheduledValue) return showError("Target and schedule time are required");
  clearError();
  try {
    await jsonRequest("/schedules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target, scheduled_at: new Date(scheduledValue).toISOString() }),
    });
    document.getElementById("schedule-target").value = "";
    document.getElementById("schedule-datetime").value = "";
    await refreshSchedules();
  } catch (error) {
    showError(error instanceof Error ? error.message : "Failed to create schedule");
  }
}

async function deleteSchedule(scheduleId) {
  if (!scheduleId) return;
  clearError();
  try {
    const response = await fetch(`${API}/schedules/${scheduleId}`, { method: "DELETE" });
    if (!response.ok) throw new Error(await response.text());
    await refreshSchedules();
  } catch (error) {
    showError(error instanceof Error ? error.message : "Failed to delete schedule");
  }
}

async function controlScan(action) {
  if (!selectedId || !action) return;
  clearError();
  try {
    await jsonRequest(`/scans/${selectedId}/${action}`, { method: "POST" });
    await refreshAll();
  } catch (error) {
    showError(error instanceof Error ? error.message : `Failed to ${action} scan`);
  }
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

document.querySelectorAll("[data-view]").forEach((button) => {
  button.addEventListener("click", () => setView(button.dataset.view || "dashboard"));
});
document.querySelectorAll("[data-view-link]").forEach((button) => {
  button.addEventListener("click", (event) => {
    event.preventDefault();
    setView(button.dataset.viewLink || "dashboard");
  });
});
document.getElementById("scan-button").addEventListener("click", startScan);
document.getElementById("payload-file-input")?.addEventListener("change", updatePayloadFileSummary);
document.getElementById("schedule-button").addEventListener("click", createSchedule);
document.getElementById("refresh-button").addEventListener("click", refreshAll);

refreshAll();
pollTimer = window.setInterval(async () => {
  try {
    await refreshScans();
    await refreshSchedules();
    if (currentView === "live-operations" || selectedId) await refreshDetail();
  } catch {}
}, 2500);

window.addEventListener("beforeunload", () => {
  if (pollTimer) window.clearInterval(pollTimer);
});
