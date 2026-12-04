"use strict";

const state = {
  meta: null,
  endpoints: [],
  selectedEndpoints: new Set(),
  lastScan: null,
  sevFilter: "ALL",
  selectedFindingIdx: -1,
  previewFmt: "markdown",
};

const $ = (id) => document.getElementById(id);

function formatStatusLabel(status) {
  if (!status) return "Idle";
  const lower = String(status).toLowerCase();
  return lower.charAt(0).toUpperCase() + lower.slice(1);
}

function formatSeverityLabel(sev) {
  const lower = String(sev || "").toLowerCase();
  return lower.charAt(0).toUpperCase() + lower.slice(1);
}

function showAlert(msg) {
  const box = $("alert-box");
  if (!msg) {
    box.classList.add("hidden");
    box.textContent = "";
    return;
  }
  box.textContent = msg;
  box.classList.remove("hidden");
}

function updateGuardPills() {
  const allowRemote = $("allow-remote").checked;
  const allowState = $("allow-state").checked;
  const burst = Math.min(50, Math.max(1, Number($("rate-burst").value || 50)));

  const hostPill = $("guard-host");
  hostPill.querySelector(".guard-text").textContent = allowRemote ? "Remote enabled" : "Localhost only";
  hostPill.classList.toggle("warn", allowRemote);

  const modePill = $("guard-mode");
  modePill.querySelector(".guard-text").textContent = allowState ? "State-changing" : "Read-only";
  modePill.classList.toggle("warn", allowState);

  $("guard-burst").textContent = `Burst \u2264 ${burst}`;
}

function updatePostureBar(bySeverity, total) {
  const denom = total > 0 ? total : 1;
  $("bar-crit").style.width = `${((bySeverity.CRITICAL || 0) / denom) * 100}%`;
  $("bar-high").style.width = `${((bySeverity.HIGH || 0) / denom) * 100}%`;
  $("bar-med").style.width = `${((bySeverity.MEDIUM || 0) / denom) * 100}%`;
  $("bar-low").style.width = `${((bySeverity.LOW || 0) / denom) * 100}%`;
}

function createRemoveIcon() {
  const svgNS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("class", "icon");
  svg.setAttribute("width", "16");
  svg.setAttribute("height", "16");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.5");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");

  const l1 = document.createElementNS(svgNS, "line");
  l1.setAttribute("x1", "18");
  l1.setAttribute("y1", "6");
  l1.setAttribute("x2", "6");
  l1.setAttribute("y2", "18");

  const l2 = document.createElementNS(svgNS, "line");
  l2.setAttribute("x1", "6");
  l2.setAttribute("y1", "6");
  l2.setAttribute("x2", "18");
  l2.setAttribute("y2", "18");

  svg.append(l1, l2);
  return svg;
}

function addRoleRow(name = "", privilege = "user", token = "") {
  const row = document.createElement("div");
  row.className = "role-row";

  const nameInput = document.createElement("input");
  nameInput.type = "text";
  nameInput.placeholder = "Role name";
  nameInput.value = name;

  const privSelect = document.createElement("select");
  const privs = (state.meta && state.meta.privileges) || ["low", "user", "alt_user", "high", "admin"];
  for (const p of privs) {
    const opt = document.createElement("option");
    opt.value = p;
    opt.textContent = p;
    if (p === privilege) opt.selected = true;
    privSelect.appendChild(opt);
  }

  const tokInput = document.createElement("input");
  tokInput.type = "password";
  tokInput.placeholder = "Bearer token";
  tokInput.value = token;

  const rmBtn = document.createElement("button");
  rmBtn.type = "button";
  rmBtn.className = "btn btn-icon";
  rmBtn.setAttribute("aria-label", "Remove role");
  rmBtn.appendChild(createRemoveIcon());
  rmBtn.addEventListener("click", () => row.remove());

  row.append(nameInput, privSelect, tokInput, rmBtn);
  $("roles-list").appendChild(row);
}

function collectRoles() {
  const roles = [];
  for (const row of $("roles-list").querySelectorAll(".role-row")) {
    const [nameEl, privEl, tokEl] = row.querySelectorAll("input, select");
    const name = nameEl.value.trim();
    const token = tokEl.value.trim();
    if (name && token) {
      roles.push({ name, privilege: privEl.value, token });
    }
  }
  return roles;
}

function collectEnabledChecks() {
  const boxes = $("checks-list").querySelectorAll('input[type="checkbox"]');
  return Array.from(boxes).filter((b) => b.checked).map((b) => b.value);
}

function renderChecks(checks) {
  const container = $("checks-list");
  const filterSelect = $("filter-check");
  container.replaceChildren();
  filterSelect.replaceChildren();

  const allOpt = document.createElement("option");
  allOpt.value = "ALL";
  allOpt.textContent = "All checks";
  filterSelect.appendChild(allOpt);

  for (const chk of checks) {
    const label = document.createElement("label");
    label.className = "check-row";
    label.title = chk.description;

    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.value = chk.check_id;
    cb.checked = true;

    const span = document.createElement("span");
    span.className = "mono";
    span.textContent = chk.check_id;

    label.append(cb, span);
    container.appendChild(label);

    const opt = document.createElement("option");
    opt.value = chk.check_id;
    opt.textContent = chk.check_id;
    filterSelect.appendChild(opt);
  }
}

function renderAttackSurface() {
  const tbody = $("surface-body");
  tbody.replaceChildren();
  for (const ep of state.endpoints) {
    const tr = document.createElement("tr");

    const tdCb = document.createElement("td");
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.checked = state.selectedEndpoints.has(ep.key);
    cb.addEventListener("change", () => {
      if (cb.checked) state.selectedEndpoints.add(ep.key);
      else state.selectedEndpoints.delete(ep.key);
    });
    tdCb.appendChild(cb);

    const tdMethod = document.createElement("td");
    tdMethod.className = "mono";
    tdMethod.textContent = ep.method;

    const tdPath = document.createElement("td");
    tdPath.className = "mono";
    tdPath.textContent = ep.path;

    const tdAuth = document.createElement("td");
    tdAuth.textContent = ep.auth_required ? "Required" : "Public";

    const tdParams = document.createElement("td");
    tdParams.className = "mono";
    tdParams.textContent = String(ep.param_count);

    const tdSum = document.createElement("td");
    tdSum.textContent = ep.summary || "\u2014";

    tr.append(tdCb, tdMethod, tdPath, tdAuth, tdParams, tdSum);
    tbody.appendChild(tr);
  }
}

function renderFindingDetail(finding) {
  const pane = $("finding-detail");
  pane.replaceChildren();
  if (!finding) {
    const empty = document.createElement("div");
    empty.className = "empty-note";
    empty.textContent = "Select a finding to inspect redacted HTTP evidence and remediation";
    pane.appendChild(empty);
    return;
  }

  const head = document.createElement("div");
  head.className = "detail-head";

  const badges = document.createElement("div");
  badges.className = "detail-badges";

  const tag = document.createElement("span");
  tag.className = `sev-tag sev-${finding.severity}`;
  tag.textContent = formatSeverityLabel(finding.severity);

  const checkId = document.createElement("span");
  checkId.className = "mono detail-check";
  checkId.textContent = finding.check_id;

  badges.append(tag, checkId);

  const title = document.createElement("div");
  title.className = "detail-title";
  title.textContent = finding.title;

  const ep = document.createElement("div");
  ep.className = "mono detail-endpoint";
  ep.textContent = finding.endpoint;

  head.append(badges, title, ep);

  const descSec = document.createElement("div");
  descSec.className = "detail-section";
  const descH = document.createElement("h3");
  descH.textContent = "Description";
  const descP = document.createElement("div");
  descP.className = "detail-body";
  descP.textContent = finding.description;
  descSec.append(descH, descP);

  const evSec = document.createElement("div");
  evSec.className = "detail-section";
  const evH = document.createElement("h3");
  evH.textContent = "Redacted evidence";

  const wire = document.createElement("div");
  wire.className = "wire-trace";

  const wireBar = document.createElement("div");
  wireBar.className = "wire-bar mono";

  const wireReq = document.createElement("span");
  wireReq.className = "wire-req";
  wireReq.textContent = `${finding.evidence.request_method} ${finding.evidence.request_url}`;
  wireReq.title = `${finding.evidence.request_method} ${finding.evidence.request_url}`;

  const wireStatus = document.createElement("span");
  wireStatus.className = "wire-status";
  wireStatus.textContent = `HTTP ${finding.evidence.response_status}`;

  wireBar.append(wireReq, wireStatus);

  const evLines = [];
  if (Object.keys(finding.evidence.request_headers || {}).length > 0) {
    evLines.push(`Headers: ${JSON.stringify(finding.evidence.request_headers)}`);
  }
  if (finding.evidence.response_body_excerpt) {
    evLines.push(finding.evidence.response_body_excerpt);
  }
  if (evLines.length === 0) {
    evLines.push("No response body excerpt captured");
  }

  const evPre = document.createElement("pre");
  evPre.className = "code-view";
  evPre.textContent = evLines.join("\n");

  wire.append(wireBar, evPre);
  evSec.append(evH, wire);

  const remSec = document.createElement("div");
  remSec.className = "detail-section";
  const remH = document.createElement("h3");
  remH.textContent = "Remediation";
  const remP = document.createElement("div");
  remP.className = "detail-body";
  remP.textContent = finding.remediation;
  remSec.append(remH, remP);

  pane.append(head, descSec, evSec, remSec);
}

function renderFindingsTable() {
  const tbody = $("findings-body");
  tbody.replaceChildren();
  const findings = (state.lastScan && state.lastScan.findings) || [];
  const checkFilter = $("filter-check").value;
  const search = $("filter-search").value.trim().toLowerCase();

  const filtered = findings.filter((f) => {
    if (state.sevFilter !== "ALL" && f.severity !== state.sevFilter) return false;
    if (checkFilter !== "ALL" && f.check_id !== checkFilter) return false;
    if (search && !`${f.endpoint} ${f.title} ${f.check_id}`.toLowerCase().includes(search)) {
      return false;
    }
    return true;
  });

  if (filtered.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 4;
    td.className = "muted";
    td.textContent = state.lastScan ? "No findings match the current filter" : "No audit executed yet";
    tr.appendChild(td);
    tbody.appendChild(tr);
    renderFindingDetail(null);
    return;
  }

  filtered.forEach((f, idx) => {
    const tr = document.createElement("tr");
    tr.tabIndex = 0;
    if (idx === state.selectedFindingIdx) tr.classList.add("selected");

    const selectRow = () => {
      state.selectedFindingIdx = idx;
      renderFindingsTable();
      renderFindingDetail(f);
    };
    tr.addEventListener("click", selectRow);
    tr.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        selectRow();
      }
    });

    const tdSev = document.createElement("td");
    const spanSev = document.createElement("span");
    spanSev.className = `sev-tag sev-${f.severity}`;
    spanSev.textContent = formatSeverityLabel(f.severity);
    tdSev.appendChild(spanSev);

    const tdChk = document.createElement("td");
    tdChk.className = "mono";
    tdChk.textContent = f.check_id;

    const tdEp = document.createElement("td");
    tdEp.className = "mono";
    tdEp.textContent = f.endpoint;

    const tdTitle = document.createElement("td");
    tdTitle.textContent = f.title;

    tr.append(tdSev, tdChk, tdEp, tdTitle);
    tbody.appendChild(tr);
  });

  if (state.selectedFindingIdx < 0 || state.selectedFindingIdx >= filtered.length) {
    state.selectedFindingIdx = 0;
    tbody.firstElementChild.classList.add("selected");
  }
  renderFindingDetail(filtered[state.selectedFindingIdx]);
}

async function loadPreview() {
  if (!state.lastScan) return;
  const res = await fetch(`/api/export/${state.lastScan.scan_id}?fmt=${state.previewFmt}`);
  if (!res.ok) return;
  $("preview-code").textContent = await res.text();
}

async function apiJson(url, options) {
  const res = await fetch(url, options);
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.detail || `Request failed (${res.status})`);
  }
  return data;
}

async function inspectCurrentSpec() {
  const specContent = $("spec-content").value.trim();
  if (!specContent) {
    showAlert("Provide an OpenAPI specification or load the vuln_api preset first");
    return;
  }
  showAlert("");
  const data = await apiJson("/api/inspect-spec", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      spec_content: specContent,
      spec_filename: $("spec-filename").textContent || "openapi.yaml",
    }),
  });
  state.endpoints = data.endpoints;
  state.selectedEndpoints = new Set(data.endpoints.map((e) => e.key));
  $("kpi-endpoints").textContent = String(data.endpoints.length);
  $("telemetry-detail").textContent = `Parsed ${data.endpoints.length} endpoints in ${data.parse_ms} ms`;
  renderAttackSurface();
}

async function runAudit() {
  const specContent = $("spec-content").value.trim();
  if (!specContent) {
    showAlert("Load or paste an OpenAPI specification before running an audit");
    return;
  }
  const btn = $("btn-run");
  const btnLabel = $("btn-run-label");
  btn.disabled = true;
  btnLabel.textContent = "Running audit";
  showAlert("");

  try {
    const payload = {
      spec_content: specContent,
      spec_filename: $("spec-filename").textContent || "openapi.yaml",
      target_url: $("target-url").value.trim(),
      allow_remote: $("allow-remote").checked,
      allow_state_changing: $("allow-state").checked,
      rate_burst: Math.min(50, Math.max(1, Number($("rate-burst").value || 50))),
      timeout: Math.min(30, Math.max(0.2, Number($("req-timeout").value || 5.0))),
      enabled_checks: collectEnabledChecks(),
      selected_endpoints: state.endpoints.length > 0 ? Array.from(state.selectedEndpoints) : null,
      roles: collectRoles(),
      include_timestamp: $("include-ts").checked,
    };

    const data = await apiJson("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });

    state.lastScan = data;
    state.endpoints = data.endpoints;
    state.selectedEndpoints = new Set(data.endpoints.map((e) => e.key));
    state.selectedFindingIdx = 0;

    const statusEl = $("kpi-status");
    statusEl.textContent = formatStatusLabel(data.summary.status);
    statusEl.className = `kpi-val kpi-val-text mono status-${data.summary.status}`;
    $("kpi-endpoints").textContent = String(data.summary.endpoints_audited);
    $("kpi-total").textContent = String(data.summary.total);
    $("kpi-crit").textContent = String(data.summary.by_severity.CRITICAL);
    $("kpi-high").textContent = String(data.summary.by_severity.HIGH);
    $("kpi-med").textContent = String(data.summary.by_severity.MEDIUM);
    $("kpi-low").textContent = String(data.summary.by_severity.LOW);
    $("kpi-latency").textContent = `${data.telemetry.total_ms} ms`;
    updatePostureBar(data.summary.by_severity, data.summary.total);

    $("telemetry-detail").textContent =
      `parse ${data.telemetry.parse_ms} ms | scan ${data.telemetry.scan_ms} ms | checks ${data.telemetry.checks_succeeded}/${data.telemetry.checks_attempted}`;

    if (data.errors.length > 0) {
      showAlert(
        `Scan ${data.summary.status}: ${data.errors.length} check error(s) — ${data.errors[0].endpoint}: ${data.errors[0].message}`
      );
    }

    for (const expBtn of document.querySelectorAll("[data-export]")) {
      expBtn.disabled = false;
    }

    renderAttackSurface();
    renderFindingsTable();
    await loadPreview();
  } catch (err) {
    showAlert(err.message);
  } finally {
    btn.disabled = false;
    btnLabel.textContent = "Run security audit";
  }
}

async function loadDemoPreset() {
  showAlert("");
  const data = await apiJson("/api/presets/vuln-api");
  $("spec-filename").textContent = data.spec_filename;
  $("spec-filename").title = data.spec_filename;
  $("spec-content").value = data.spec_content;
  $("target-url").value = data.target_url;
  await inspectCurrentSpec();
}

async function init() {
  try {
    state.meta = await apiJson("/api/meta");
    $("app-version").textContent = `v${state.meta.version}`;
    renderChecks(state.meta.checks);
    $("btn-demo").disabled = !state.meta.has_demo_preset;
    if (state.meta.has_demo_preset) {
      await loadDemoPreset();
    }
  } catch (err) {
    showAlert(`Failed to initialize console: ${err.message}`);
  }
  updateGuardPills();
}

$("allow-remote").addEventListener("change", updateGuardPills);
$("allow-state").addEventListener("change", updateGuardPills);
$("rate-burst").addEventListener("input", updateGuardPills);
$("btn-demo").addEventListener("click", () => loadDemoPreset().catch((e) => showAlert(e.message)));
$("btn-inspect").addEventListener("click", () => inspectCurrentSpec().catch((e) => showAlert(e.message)));
$("btn-run").addEventListener("click", runAudit);
$("btn-add-role").addEventListener("click", () => addRoleRow());
$("checks-all").addEventListener("click", () => {
  $("checks-list").querySelectorAll("input").forEach((c) => { c.checked = true; });
});
$("checks-none").addEventListener("click", () => {
  $("checks-list").querySelectorAll("input").forEach((c) => { c.checked = false; });
});
$("ep-all").addEventListener("click", () => {
  state.selectedEndpoints = new Set(state.endpoints.map((e) => e.key));
  renderAttackSurface();
});
$("ep-none").addEventListener("click", () => {
  state.selectedEndpoints.clear();
  renderAttackSurface();
});

$("spec-file").addEventListener("change", async (ev) => {
  const file = ev.target.files[0];
  if (!file) return;
  $("spec-filename").textContent = file.name;
  $("spec-filename").title = file.name;
  $("spec-content").value = await file.text();
  inspectCurrentSpec().catch((e) => showAlert(e.message));
});

document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((el) => {
      el.classList.remove("active");
      el.setAttribute("aria-selected", "false");
    });
    document.querySelectorAll(".tab-pane").forEach((el) => el.classList.remove("active"));
    btn.classList.add("active");
    btn.setAttribute("aria-selected", "true");
    $(`tab-${btn.dataset.tab}`).classList.add("active");
  });
});

$("sev-filters").addEventListener("click", (ev) => {
  const btn = ev.target.closest("[data-sev]");
  if (!btn) return;
  $("sev-filters").querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
  btn.classList.add("active");
  state.sevFilter = btn.dataset.sev;
  state.selectedFindingIdx = 0;
  renderFindingsTable();
});

$("filter-check").addEventListener("change", () => {
  state.selectedFindingIdx = 0;
  renderFindingsTable();
});

$("filter-search").addEventListener("input", () => {
  state.selectedFindingIdx = 0;
  renderFindingsTable();
});

$("preview-formats").addEventListener("click", (ev) => {
  const btn = ev.target.closest("[data-prev]");
  if (!btn) return;
  $("preview-formats").querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
  btn.classList.add("active");
  state.previewFmt = btn.dataset.prev;
  loadPreview();
});

$("btn-copy-preview").addEventListener("click", async () => {
  await navigator.clipboard.writeText($("preview-code").textContent);
  $("copy-preview-label").textContent = "Copied";
  setTimeout(() => { $("copy-preview-label").textContent = "Copy"; }, 1200);
});

document.querySelectorAll("[data-export]").forEach((btn) => {
  btn.addEventListener("click", () => {
    if (!state.lastScan) return;
    window.location.assign(`/api/export/${state.lastScan.scan_id}?fmt=${btn.dataset.export}`);
  });
});

init();
