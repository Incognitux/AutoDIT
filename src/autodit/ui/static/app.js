"use strict";

const TARGET_PRESETS = [
  "http://127.0.0.1:5050",
  "http://localhost:5050",
  "http://127.0.0.1:8000",
  "http://127.0.0.1:3000",
  "http://127.0.0.1:8080",
];
const RECENT_TARGETS_KEY = "autodit.ui.recentTargets";
const MAX_RECENT_TARGETS = 8;
const SIDEBAR_WIDTH_KEY = "autodit.ui.sidebarWidth";
const SPLIT_RATIO_KEY = "autodit.ui.splitRatio";
const ADVANCED_PANEL_KEY = "autodit.ui.advancedOpen";
const DEFAULT_SIDEBAR_WIDTH = 340;
const MIN_SIDEBAR_WIDTH = 280;
const MAX_SIDEBAR_WIDTH = 540;
const DEFAULT_SPLIT_RATIO = 54;
const MIN_SPLIT_RATIO = 30;
const MAX_SPLIT_RATIO = 70;

const state = {
  meta: null,
  endpoints: [],
  selectedEndpoints: new Set(),
  lastScan: null,
  sevFilter: "ALL",
  selectedFindingIdx: -1,
  previewFmt: "markdown",
  specDraftBeforeOpen: "",
  specStatus: { kind: "neutral", text: "No spec loaded" },
  specStatusBeforeOpen: { kind: "neutral", text: "No spec loaded" },
  recentTargets: [],
  liveTargets: [],
  specTitle: "",
  specServers: [],
  specPaths: [],
  targetProbe: null,
  comboboxOpen: false,
  comboboxActiveIdx: -1,
  comboboxOptions: [],
  sidebarWidth: DEFAULT_SIDEBAR_WIDTH,
  splitRatio: DEFAULT_SPLIT_RATIO,
  selectedFinding: null,
  detailCopyBtn: null,
  modalTrigger: null,
  theme: "dark",
  pendingCheckFilter: null,
  paletteActions: [],
  paletteFiltered: [],
  paletteIdx: -1,
};

const scanFeedback = {
  running: false,
  startedAt: 0,
  timer: 0,
  labelTick: 0,
  previousTitle: "",
};

const $ = (id) => document.getElementById(id);

const EMPTY_ICONS = {
  findings:
    '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.2" y2="16.2"/><line x1="8" y1="11" x2="14" y2="11"/></svg>',
  surface:
    '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l9 5-9 5-9-5 9-5z"/><path d="M3 13l9 5 9-5"/></svg>',
  detail:
    '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 4l7 16 2.2-6.8L20 11 4 4z"/></svg>',
};

function buildEmptyState(title, hint, iconKey) {
  const wrap = document.createElement("div");
  wrap.className = "empty-state";

  const icon = document.createElement("span");
  icon.className = "empty-state-icon";
  icon.innerHTML = EMPTY_ICONS[iconKey] || EMPTY_ICONS.findings;

  const heading = document.createElement("p");
  heading.className = "empty-state-title";
  heading.textContent = title;

  const copy = document.createElement("p");
  copy.className = "empty-state-hint";
  copy.textContent = hint;

  wrap.append(icon, heading, copy);
  return wrap;
}

function applyTheme(theme, { persist = false } = {}) {
  const next = theme === "light" ? "light" : "dark";
  state.theme = next;
  if (next === "light") {
    document.documentElement.dataset.theme = "light";
  } else {
    delete document.documentElement.dataset.theme;
  }

  const btn = $("btn-theme");
  const icon = $("theme-icon");
  if (btn) {
    const target = next === "light" ? "dark" : "light";
    btn.setAttribute("aria-label", `Switch to ${target} theme`);
    btn.setAttribute("aria-pressed", String(next === "light"));
    btn.title = `Switch to ${target} theme`;
  }
  if (icon) {
    icon.innerHTML =
      next === "light"
        ? '<circle cx="12" cy="12" r="4"/><line x1="12" y1="2" x2="12" y2="4"/><line x1="12" y1="20" x2="12" y2="22"/><line x1="4.9" y1="4.9" x2="6.3" y2="6.3"/><line x1="17.7" y1="17.7" x2="19.1" y2="19.1"/><line x1="2" y1="12" x2="4" y2="12"/><line x1="20" y1="12" x2="22" y2="12"/><line x1="4.9" y1="19.1" x2="6.3" y2="17.7"/><line x1="17.7" y1="6.3" x2="19.1" y2="4.9"/>'
        : '<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>';
  }

  if (persist) {
    try {
      window.localStorage.setItem("autodit.ui.theme", next);
    } catch {
      // Ignore storage errors (private mode / quota)
    }
  }
}

function initTheme() {
  let saved = null;
  try {
    saved = window.localStorage.getItem("autodit.ui.theme");
  } catch {
    // Ignore storage errors (private mode / quota)
  }
  const prefersLight =
    !saved && window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches;
  const initial = saved === "light" || saved === "dark" ? saved : prefersLight ? "light" : "dark";
  applyTheme(initial);
  const btn = $("btn-theme");
  if (btn) {
    btn.addEventListener("click", () => {
      applyTheme(state.theme === "light" ? "dark" : "light", { persist: true });
    });
  }
}

function getSidebarMaxWidth() {
  return Math.max(MIN_SIDEBAR_WIDTH, Math.min(MAX_SIDEBAR_WIDTH, window.innerWidth - 360));
}

function clampSidebarWidth(px) {
  const num = Number(px);
  if (!Number.isFinite(num)) return DEFAULT_SIDEBAR_WIDTH;
  return Math.round(Math.min(getSidebarMaxWidth(), Math.max(MIN_SIDEBAR_WIDTH, num)));
}

function clampSplitRatio(pct) {
  const num = Number(pct);
  if (!Number.isFinite(num)) return DEFAULT_SPLIT_RATIO;
  const clamped = Math.min(MAX_SPLIT_RATIO, Math.max(MIN_SPLIT_RATIO, num));
  return Math.round(clamped * 10) / 10;
}

function applySidebarWidth(px, { persist = false } = {}) {
  const maxWidth = getSidebarMaxWidth();
  const clamped = clampSidebarWidth(px);
  state.sidebarWidth = clamped;
  document.documentElement.style.setProperty("--sidebar-width", `${clamped}px`);
  const resizer = $("resizer-sidebar");
  if (resizer) {
    resizer.setAttribute("aria-valuemin", String(MIN_SIDEBAR_WIDTH));
    resizer.setAttribute("aria-valuemax", String(maxWidth));
    resizer.setAttribute("aria-valuenow", String(clamped));
  }
  if (persist) {
    try {
      window.localStorage.setItem(SIDEBAR_WIDTH_KEY, String(clamped));
    } catch {
      // Ignore storage errors (private mode / quota)
    }
  }
}

function applySplitRatio(pct, { persist = false } = {}) {
  const clamped = clampSplitRatio(pct);
  state.splitRatio = clamped;
  document.documentElement.style.setProperty("--findings-split", `${clamped}%`);
  const resizer = $("resizer-detail");
  if (resizer) {
    resizer.setAttribute("aria-valuemin", String(MIN_SPLIT_RATIO));
    resizer.setAttribute("aria-valuemax", String(MAX_SPLIT_RATIO));
    resizer.setAttribute("aria-valuenow", String(clamped));
  }
  if (persist) {
    try {
      window.localStorage.setItem(SPLIT_RATIO_KEY, String(clamped));
    } catch {
      // Ignore storage errors (private mode / quota)
    }
  }
}

function restorePaneSizes() {
  let savedSidebar = DEFAULT_SIDEBAR_WIDTH;
  let savedSplit = DEFAULT_SPLIT_RATIO;
  try {
    const rawSidebar = window.localStorage.getItem(SIDEBAR_WIDTH_KEY);
    if (rawSidebar !== null) savedSidebar = Number(rawSidebar);
    const rawSplit = window.localStorage.getItem(SPLIT_RATIO_KEY);
    if (rawSplit !== null) savedSplit = Number(rawSplit);
  } catch {
    // Ignore storage errors (private mode / quota)
  }
  applySidebarWidth(savedSidebar, { persist: false });
  applySplitRatio(savedSplit, { persist: false });
}

function attachVerticalResizer(resizerEl, { defaultValue, step, getValue, onApply, createDragUpdater }) {
  if (!resizerEl) return;

  let activePointerId = null;
  let rafId = 0;
  let pendingClientX = 0;
  let dragUpdater = null;

  const stopDrag = () => {
    if (rafId) {
      window.cancelAnimationFrame(rafId);
      rafId = 0;
    }
    if (activePointerId !== null) {
      try {
        if (resizerEl.hasPointerCapture(activePointerId)) {
          resizerEl.releasePointerCapture(activePointerId);
        }
      } catch {
        // Ignore if pointer capture was already released
      }
    }
    activePointerId = null;
    dragUpdater = null;
    resizerEl.classList.remove("is-active");
    document.body.classList.remove("is-resizing");
  };

  resizerEl.addEventListener("pointerdown", (ev) => {
    if (ev.button !== 0) return;
    ev.preventDefault();
    dragUpdater = createDragUpdater(ev);
    if (!dragUpdater) return;

    activePointerId = ev.pointerId;
    pendingClientX = ev.clientX;
    resizerEl.classList.add("is-active");
    document.body.classList.add("is-resizing");
    try {
      resizerEl.setPointerCapture(ev.pointerId);
    } catch {
      // Ignore environments without pointer capture
    }
  });

  resizerEl.addEventListener("pointermove", (ev) => {
    if (activePointerId === null || ev.pointerId !== activePointerId || !dragUpdater) return;
    pendingClientX = ev.clientX;
    if (rafId) return;
    rafId = window.requestAnimationFrame(() => {
      rafId = 0;
      if (!dragUpdater) return;
      onApply(dragUpdater(pendingClientX), { persist: true });
    });
  });

  resizerEl.addEventListener("pointerup", (ev) => {
    if (activePointerId === null || ev.pointerId !== activePointerId) return;
    if (dragUpdater) {
      onApply(dragUpdater(ev.clientX), { persist: true });
    }
    stopDrag();
  });

  resizerEl.addEventListener("pointercancel", (ev) => {
    if (activePointerId === null || ev.pointerId !== activePointerId) return;
    stopDrag();
  });

  resizerEl.addEventListener("dblclick", () => {
    onApply(defaultValue, { persist: true });
  });

  resizerEl.addEventListener("keydown", (ev) => {
    if (ev.key === "ArrowLeft") {
      ev.preventDefault();
      onApply(getValue() - step, { persist: true });
    } else if (ev.key === "ArrowRight") {
      ev.preventDefault();
      onApply(getValue() + step, { persist: true });
    } else if (ev.key === "Home") {
      ev.preventDefault();
      onApply(defaultValue, { persist: true });
    }
  });
}

function initResizers() {
  restorePaneSizes();

  attachVerticalResizer($("resizer-sidebar"), {
    defaultValue: DEFAULT_SIDEBAR_WIDTH,
    step: 16,
    getValue: () => state.sidebarWidth,
    onApply: applySidebarWidth,
    createDragUpdater: (startEv) => {
      const sidebar = $("sidebar-pane");
      if (!sidebar) return null;
      const startX = startEv.clientX;
      const startWidth = sidebar.getBoundingClientRect().width;
      return (clientX) => startWidth + (clientX - startX);
    },
  });

  attachVerticalResizer($("resizer-detail"), {
    defaultValue: DEFAULT_SPLIT_RATIO,
    step: 2,
    getValue: () => state.splitRatio,
    onApply: applySplitRatio,
    createDragUpdater: (startEv) => {
      const splitView = document.querySelector(".split-view");
      const tableWrap = splitView && splitView.querySelector(".table-wrap");
      if (!splitView || !tableWrap) return null;
      const containerWidth = splitView.getBoundingClientRect().width;
      if (containerWidth <= 0) return null;
      const startX = startEv.clientX;
      const startLeftWidth = tableWrap.getBoundingClientRect().width;
      return (clientX) => ((startLeftWidth + (clientX - startX)) / containerWidth) * 100;
    },
  });

  window.addEventListener("resize", () => {
    if (window.innerWidth > 1120) {
      applySidebarWidth(state.sidebarWidth, { persist: false });
    }
  });
}

function loadRecentTargets() {
  try {
    const raw = window.localStorage.getItem(RECENT_TARGETS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    const seen = new Set();
    const out = [];
    for (const item of parsed) {
      let url = "";
      let name = "";
      if (typeof item === "string") {
        url = item.trim();
      } else if (item && typeof item === "object" && typeof item.url === "string") {
        url = item.url.trim();
        name = typeof item.name === "string" ? item.name.trim() : "";
      }
      if (!url || seen.has(url)) continue;
      seen.add(url);
      out.push({ url, name });
      if (out.length >= MAX_RECENT_TARGETS) break;
    }
    return out;
  } catch {
    return [];
  }
}

function saveRecentTarget(url, name = "") {
  const trimmed = String(url || "").trim();
  if (!trimmed) return;
  const cleanName = String(name || "").trim();
  const prev = state.recentTargets.find((item) => item.url === trimmed);
  const resolvedName = cleanName || (prev ? prev.name : "");
  const next = [
    { url: trimmed, name: resolvedName },
    ...state.recentTargets.filter((item) => item.url !== trimmed),
  ].slice(0, MAX_RECENT_TARGETS);
  state.recentTargets = next;
  try {
    window.localStorage.setItem(RECENT_TARGETS_KEY, JSON.stringify(next));
  } catch {
    // Ignore storage errors (private mode / quota)
  }
}

function summarizeStatusError(msg) {
  const cleaned = String(msg || "Error").replace(/^Error:\s*/i, "").replace(/\s+/g, " ").trim();
  if (cleaned.length <= 110) return cleaned || "Error";
  return `${cleaned.slice(0, 107)}\u2026`;
}

function setSpecStatus(kind, message) {
  state.specStatus = { kind, text: message };
  const statusEl = $("spec-status");
  if (!statusEl) return;
  statusEl.classList.remove("is-ok", "is-error");
  if (kind === "ok") statusEl.classList.add("is-ok");
  else if (kind === "error") statusEl.classList.add("is-error");
  const textEl = statusEl.querySelector(".spec-status-text");
  if (textEl) textEl.textContent = message;
  statusEl.title = message;
}

let parseFlashTimer = 0;
let parseLabelTimer = 0;

function flashParseFeedback() {
  const statusEl = $("spec-status");
  if (statusEl) {
    statusEl.classList.remove("is-flash");
    void statusEl.offsetWidth;
    statusEl.classList.add("is-flash");
    window.clearTimeout(parseFlashTimer);
    parseFlashTimer = window.setTimeout(() => statusEl.classList.remove("is-flash"), 1000);
  }

  const btn = $("btn-inspect");
  const label = $("btn-inspect-label");
  if (btn && label) {
    window.clearTimeout(parseLabelTimer);
    label.textContent = "Parsed";
    btn.classList.add("is-success");
    parseLabelTimer = window.setTimeout(() => {
      label.textContent = "Parse spec";
      btn.classList.remove("is-success");
    }, 1200);
  }
}

function showModalError(msg) {
  const box = $("spec-modal-error");
  if (!box) return;
  if (!msg) {
    box.classList.add("hidden");
    box.textContent = "";
    return;
  }
  box.textContent = msg;
  box.classList.remove("hidden");
}

function openSpecModal() {
  const modal = $("spec-modal");
  if (!modal) return;
  state.modalTrigger = document.activeElement;
  state.specDraftBeforeOpen = $("spec-content").value;
  state.specStatusBeforeOpen = { ...state.specStatus };
  $("modal-spec-filename").textContent = $("spec-filename").textContent || "openapi.yaml";
  showModalError("");
  if (typeof modal.showModal === "function") {
    if (!modal.open) modal.showModal();
  } else {
    modal.setAttribute("open", "");
  }
  $("spec-content").focus();
}

function closeSpecModal({ restore = false } = {}) {
  const modal = $("spec-modal");
  if (!modal) return;
  if (restore) {
    $("spec-content").value = state.specDraftBeforeOpen;
    setSpecStatus(state.specStatusBeforeOpen.kind, state.specStatusBeforeOpen.text);
  }
  showModalError("");
  if (typeof modal.close === "function") {
    if (modal.open) modal.close();
  } else {
    modal.removeAttribute("open");
  }
  const trigger = state.modalTrigger;
  state.modalTrigger = null;
  if (trigger && typeof trigger.focus === "function" && document.contains(trigger)) {
    trigger.focus();
  } else {
    $("btn-edit-spec").focus();
  }
}

function getModalFocusable(modal) {
  const selector =
    'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
  return Array.from(modal.querySelectorAll(selector)).filter(
    (el) => !el.hidden && el.getAttribute("aria-hidden") !== "true"
  );
}

function trapModalFocus(ev) {
  const modal = $("spec-modal");
  if (!modal) return;

  if (ev.key === "Escape") {
    ev.preventDefault();
    closeSpecModal({ restore: true });
    return;
  }
  if (ev.key !== "Tab") return;

  const focusable = getModalFocusable(modal);
  if (focusable.length === 0) {
    ev.preventDefault();
    return;
  }
  const first = focusable[0];
  const last = focusable[focusable.length - 1];
  const active = document.activeElement;

  if (ev.shiftKey) {
    if (active === first || !modal.contains(active)) {
      ev.preventDefault();
      last.focus();
    }
  } else if (active === last || !modal.contains(active)) {
    ev.preventDefault();
    first.focus();
  }
}

async function saveSpecModal() {
  const saveBtn = $("btn-spec-save");
  saveBtn.disabled = true;
  showModalError("");
  try {
    await parseCurrentSpec();
    closeSpecModal({ restore: false });
  } catch (err) {
    showModalError(err.message);
  } finally {
    saveBtn.disabled = false;
  }
}

let targetProbeTimer = 0;
let targetProbeSeq = 0;

function normalizeTargetUrl(url) {
  return String(url || "").trim().replace(/\/+$/, "");
}

function setTargetLiveState(liveState, message) {
  const dot = $("target-live-dot");
  const status = $("target-live-status");
  if (dot) {
    dot.dataset.state = liveState;
    dot.title = message || "";
  }
  if (status) status.textContent = message || "";
}

function normalizeSpecPath(path) {
  const cleaned = String(path || "")
    .trim()
    .replace(/\{[^}]*\}/g, "{}")
    .replace(/\/+$/, "");
  return cleaned || "/";
}

function uniqueSpecPaths(paths) {
  return Array.from(new Set((Array.isArray(paths) ? paths : []).map(normalizeSpecPath)));
}

function computeSpecTargetNotice() {
  const probe = state.targetProbe;
  if (!probe || probe.live !== true) return "";
  const advertisedTitle = String(probe.advertised_title || "").trim();
  const advertisedPaths = uniqueSpecPaths(probe.advertised_paths);
  const specTitle = String(state.specTitle || "").trim();
  const specPaths = uniqueSpecPaths(state.specPaths);
  if (!advertisedTitle && advertisedPaths.length === 0) return "";

  const reasons = [];
  if (advertisedTitle && specTitle && advertisedTitle.toLowerCase() !== specTitle.toLowerCase()) {
    reasons.push(`Target advertises "${advertisedTitle}", loaded spec is "${specTitle}".`);
  }
  if (advertisedPaths.length > 0 && specPaths.length > 0) {
    const advertised = new Set(advertisedPaths);
    const matched = specPaths.filter((path) => advertised.has(path)).length;
    const ratio = matched / specPaths.length;
    if (ratio < 0.5) {
      reasons.push(
        `${matched} of ${specPaths.length} spec path${specPaths.length === 1 ? "" : "s"} ` +
          `(${Math.round(ratio * 100)}%) match the target's advertised spec.`
      );
    }
  }
  if (reasons.length === 0) return "";
  return `Possible spec/target mismatch. ${reasons.join(" ")}`;
}

function refreshSpecTargetNotice() {
  const el = $("spec-target-notice");
  if (!el) return;
  const message = computeSpecTargetNotice();
  if (!message) {
    el.classList.add("hidden");
    el.textContent = "";
    return;
  }
  el.textContent = message;
  el.classList.remove("hidden");
}

function scheduleTargetProbe() {
  window.clearTimeout(targetProbeTimer);
  const raw = $("target-url").value.trim();
  if (!raw) {
    targetProbeSeq += 1;
    state.targetProbe = null;
    setTargetLiveState("idle", "");
    refreshSpecTargetNotice();
    return;
  }
  setTargetLiveState("checking", "Checking target reachability");
  targetProbeTimer = window.setTimeout(() => probeTargetReachability(raw), 500);
}

async function probeTargetReachability(raw) {
  const seq = ++targetProbeSeq;
  try {
    const data = await apiJson(`/api/targets/probe?target=${encodeURIComponent(raw.trim())}`);
    if (seq !== targetProbeSeq) return;
    const wanted = normalizeTargetUrl(raw);
    const targets = Array.isArray(data.targets) ? data.targets : [];
    const matched = targets.find((t) => normalizeTargetUrl(t.url) === wanted) || null;
    state.targetProbe = matched;
    if (matched) setTargetLiveState("ok", `Target ${wanted} is reachable`);
    else setTargetLiveState("error", `Target ${wanted} did not respond`);
    refreshSpecTargetNotice();
  } catch (err) {
    if (seq !== targetProbeSeq) return;
    state.targetProbe = null;
    setTargetLiveState("error", err.message || "Target is unreachable");
    refreshSpecTargetNotice();
  }
}

async function refreshLiveTargets(extraTarget = "") {
  try {
    const query = extraTarget ? `?target=${encodeURIComponent(extraTarget)}` : "";
    const data = await apiJson(`/api/targets/probe${query}`);
    state.liveTargets = Array.isArray(data.targets) ? data.targets : [];
    if (state.comboboxOpen) {
      openTargetMenu({ filter: false });
    }
  } catch {
    // Ignore probe errors (e.g. external URL or offline)
  }
}

function getTargetOptions(filterText = "") {
  const byUrl = new Map();
  const addOption = (url, kind, name = "", live = false) => {
    const cleanUrl = String(url || "").trim();
    if (!cleanUrl) return;
    const cleanName = String(name || "").trim();
    const existing = byUrl.get(cleanUrl);
    if (!existing) {
      byUrl.set(cleanUrl, { value: cleanUrl, kind, name: cleanName, live });
    } else {
      if (!existing.name && cleanName) existing.name = cleanName;
      if (live) existing.live = true;
    }
  };

  for (const item of state.liveTargets) {
    addOption(item.url, "Live", item.name || "", Boolean(item.live));
  }
  for (const srv of state.specServers) {
    if (srv.startsWith("http://") || srv.startsWith("https://")) {
      addOption(srv, "Spec", state.specTitle);
    }
  }
  for (const item of state.recentTargets) {
    addOption(item.url, "Recent", item.name);
  }
  for (const url of TARGET_PRESETS) {
    addOption(url, "Preset");
  }

  const all = Array.from(byUrl.values());
  const q = filterText.trim().toLowerCase();
  if (!q) return all;
  return all.filter(
    (opt) => opt.value.toLowerCase().includes(q) || opt.name.toLowerCase().includes(q)
  );
}

function syncActiveDescendant() {
  const input = $("target-url");
  if (!state.comboboxOpen || state.comboboxActiveIdx < 0) {
    input.removeAttribute("aria-activedescendant");
    return;
  }
  input.setAttribute("aria-activedescendant", `target-opt-${state.comboboxActiveIdx}`);
}

function renderTargetMenu() {
  const menu = $("target-url-menu");
  const currentVal = $("target-url").value.trim();
  menu.replaceChildren();

  state.comboboxOptions.forEach((opt, idx) => {
    const li = document.createElement("li");
    li.id = `target-opt-${idx}`;
    li.role = "option";
    li.className = "combobox-option";
    const isCurrent = opt.value === currentVal;
    li.setAttribute("aria-selected", isCurrent ? "true" : "false");
    if (isCurrent) li.classList.add("selected");
    if (idx === state.comboboxActiveIdx) li.classList.add("active");

    const leftWrap = document.createElement("span");
    leftWrap.className = "combobox-opt-left";
    if (opt.live) {
      const dot = document.createElement("span");
      dot.className = "combobox-live-dot";
      dot.setAttribute("aria-hidden", "true");
      leftWrap.appendChild(dot);
    }
    const urlSpan = document.createElement("span");
    urlSpan.className = "mono combobox-opt-url";
    urlSpan.textContent = opt.value;
    leftWrap.appendChild(urlSpan);

    const metaWrap = document.createElement("span");
    metaWrap.className = "combobox-opt-meta";
    if (opt.name) {
      const nameSpan = document.createElement("span");
      nameSpan.className = "combobox-opt-name";
      nameSpan.title = opt.name;
      nameSpan.textContent = opt.name;
      metaWrap.appendChild(nameSpan);
    }
    const badgeSpan = document.createElement("span");
    badgeSpan.className = opt.live ? "combobox-opt-badge live" : "combobox-opt-badge";
    badgeSpan.textContent = opt.kind;
    metaWrap.appendChild(badgeSpan);

    li.append(leftWrap, metaWrap);
    li.addEventListener("mousedown", (ev) => ev.preventDefault());
    li.addEventListener("click", () => selectTargetOption(opt.value));
    li.addEventListener("mousemove", () => {
      if (state.comboboxActiveIdx !== idx) {
        state.comboboxActiveIdx = idx;
        updateComboboxHighlight();
      }
    });
    menu.appendChild(li);
  });

  syncActiveDescendant();
}

function updateComboboxHighlight() {
  const menu = $("target-url-menu");
  const items = menu.children;
  for (let i = 0; i < items.length; i += 1) {
    items[i].classList.toggle("active", i === state.comboboxActiveIdx);
  }
  if (state.comboboxActiveIdx >= 0 && items[state.comboboxActiveIdx]) {
    items[state.comboboxActiveIdx].scrollIntoView({ block: "nearest" });
  }
  syncActiveDescendant();
}

function openTargetMenu({ filter = false } = {}) {
  const input = $("target-url");
  const toggle = $("btn-target-toggle");
  const menu = $("target-url-menu");
  const options = getTargetOptions(filter ? input.value : "");
  if (filter && options.length === 0) {
    closeTargetMenu();
    return;
  }

  state.comboboxOptions = options;
  state.comboboxOpen = true;
  const currentVal = input.value.trim();
  const matchIdx = options.findIndex((o) => o.value === currentVal);
  state.comboboxActiveIdx = matchIdx >= 0 ? matchIdx : options.length > 0 ? 0 : -1;

  renderTargetMenu();
  menu.classList.remove("hidden");
  input.setAttribute("aria-expanded", "true");
  toggle.setAttribute("aria-expanded", "true");
}

function closeTargetMenu() {
  if (!state.comboboxOpen) return;
  state.comboboxOpen = false;
  state.comboboxActiveIdx = -1;
  $("target-url-menu").classList.add("hidden");
  $("target-url").setAttribute("aria-expanded", "false");
  $("btn-target-toggle").setAttribute("aria-expanded", "false");
  $("target-url").removeAttribute("aria-activedescendant");
}

function selectTargetOption(value) {
  $("target-url").value = value;
  closeTargetMenu();
  scheduleTargetProbe();
  $("target-url").focus();
}

function formatStatusLabel(status) {
  if (!status) return "Idle";
  const lower = String(status).toLowerCase();
  return lower.charAt(0).toUpperCase() + lower.slice(1);
}

function formatElapsed(ms) {
  const totalSeconds = Math.max(0, Math.floor(ms / 1000));
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return `${String(minutes).padStart(2, "0")}:${String(seconds).padStart(2, "0")}`;
}

function setRunBusy(busy) {
  const btn = $("btn-run");
  const label = $("btn-run-label");
  if (!btn || !label) return;
  btn.disabled = busy;
  btn.classList.toggle("is-running", busy);
  btn.setAttribute("aria-busy", busy ? "true" : "false");
  label.textContent = busy ? "Running audit" : "Run security audit";
}

function setKpiRunningStatus() {
  const statusEl = $("kpi-status");
  if (!statusEl) return;
  statusEl.className = "metric-val metric-val-text mono status-running";
  statusEl.replaceChildren();

  const dot = document.createElement("span");
  dot.className = "scan-running-dot";
  dot.setAttribute("aria-hidden", "true");

  const text = document.createElement("span");
  text.id = "kpi-status-text";
  text.textContent = "Running \u00b7 00:00";

  statusEl.append(dot, text);
}

function updateKpiRunningStatus() {
  const text = $("kpi-status-text");
  if (!text) return;
  text.textContent = `Running \u00b7 ${formatElapsed(performance.now() - scanFeedback.startedAt)}`;
}

function startScanFeedback(endpointCount) {
  scanFeedback.running = true;
  scanFeedback.startedAt = performance.now();
  scanFeedback.labelTick = 0;
  scanFeedback.previousTitle = document.title;

  setKpiRunningStatus();
  updateKpiRunningStatus();

  const progress = $("scan-progress");
  if (progress) {
    progress.classList.remove("hidden");
    progress.setAttribute("aria-valuetext", "Audit in progress");
  }

  const resultsArea = $("results-area");
  if (resultsArea) {
    resultsArea.classList.add("is-scanning");
    resultsArea.setAttribute("aria-busy", "true");
  }

  const overlay = $("scan-overlay");
  const overlayText = $("scan-overlay-text");
  if (overlayText) {
    overlayText.textContent =
      endpointCount > 0
        ? `Auditing ${endpointCount} endpoint${endpointCount === 1 ? "" : "s"}\u2026`
        : "Auditing target\u2026";
  }
  if (overlay) overlay.classList.remove("hidden");

  document.title = "Scanning\u2026 \u00b7 AutoDIT";

  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  window.clearInterval(scanFeedback.timer);
  scanFeedback.timer = window.setInterval(() => {
    if (!scanFeedback.running) return;
    updateKpiRunningStatus();
    scanFeedback.labelTick += 1;
    const dots = reduceMotion ? "\u2026" : ".".repeat((scanFeedback.labelTick % 3) + 1);
    const label = $("btn-run-label");
    if (label) label.textContent = `Running audit${dots}`;
  }, 320);
}

function stopScanFeedback(statusText, statusClass) {
  scanFeedback.running = false;
  window.clearInterval(scanFeedback.timer);
  scanFeedback.timer = 0;

  const progress = $("scan-progress");
  if (progress) progress.classList.add("hidden");

  const resultsArea = $("results-area");
  if (resultsArea) {
    resultsArea.classList.remove("is-scanning");
    resultsArea.removeAttribute("aria-busy");
  }

  const overlay = $("scan-overlay");
  if (overlay) overlay.classList.add("hidden");

  document.title = scanFeedback.previousTitle || "AutoDIT \u2014 Security Audit Console";

  if (statusText) {
    const statusEl = $("kpi-status");
    if (statusEl) {
      statusEl.textContent = statusText;
      statusEl.className = `metric-val metric-val-text mono ${statusClass || ""}`.trim();
    }
  }
}

function formatSeverityLabel(sev) {
  const lower = String(sev || "").toLowerCase();
  return lower.charAt(0).toUpperCase() + lower.slice(1);
}

function copyFindingToClipboard(finding, btn) {
  const lines = [
    `AutoDIT Finding: ${finding.check_id} (${formatSeverityLabel(finding.severity)})`,
    `Endpoint: ${finding.endpoint}`,
    `Title: ${finding.title}`,
    `Description: ${finding.description}`,
    `Remediation: ${finding.remediation}`,
    "",
    "--- Redacted Evidence ---",
    `Request: ${finding.evidence.request_method} ${finding.evidence.request_url}`,
    `Response Status: HTTP ${finding.evidence.response_status}`,
  ];

  if (finding.evidence.request_headers && Object.keys(finding.evidence.request_headers).length > 0) {
    lines.push(`Request Headers: ${JSON.stringify(finding.evidence.request_headers, null, 2)}`);
  }
  if (finding.evidence.response_headers && Object.keys(finding.evidence.response_headers).length > 0) {
    lines.push(`Response Headers: ${JSON.stringify(finding.evidence.response_headers, null, 2)}`);
  }
  if (finding.evidence.response_body_excerpt) {
    lines.push(`Response Body Excerpt: ${finding.evidence.response_body_excerpt}`);
  }

  const text = lines.join("\n");

  navigator.clipboard.writeText(text).then(() => {
    const originalHTML = btn.innerHTML;
    btn.innerHTML = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"></polyline></svg>`;
    btn.title = "Copied!";
    btn.classList.add("copied");
    setTimeout(() => {
      btn.innerHTML = originalHTML;
      btn.title = "Copy finding details (Ctrl+C)";
      btn.classList.remove("copied");
    }, 1500);
  }).catch(() => {
    btn.title = "Failed to copy";
    setTimeout(() => { btn.title = "Copy finding details (Ctrl+C)"; }, 1500);
  });
}

function showAlert(msg, kind = "error") {
  const box = $("alert-box");
  if (!msg) {
    box.className = "alert hidden";
    box.textContent = "";
    return;
  }
  box.textContent = msg;
  box.className = kind === "warn" ? "alert alert-warn" : "alert";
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

function createGripIcon() {
  const svgNS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("class", "icon");
  svg.setAttribute("width", "14");
  svg.setAttribute("height", "14");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "currentColor");
  svg.setAttribute("stroke", "none");
  svg.setAttribute("aria-hidden", "true");

  for (const cy of [6, 12, 18]) {
    for (const cx of [9, 15]) {
      const dot = document.createElementNS(svgNS, "circle");
      dot.setAttribute("cx", String(cx));
      dot.setAttribute("cy", String(cy));
      dot.setAttribute("r", "1.4");
      svg.appendChild(dot);
    }
  }
  return svg;
}

let roleDragRow = null;

function clearRoleDragState() {
  roleDragRow = null;
  $("roles-list").querySelectorAll(".role-row").forEach((el) => {
    el.classList.remove("dragging", "drop-before", "drop-after");
  });
}

function addRoleRow(name = "", privilege = "user", token = "") {
  const row = document.createElement("div");
  row.className = "role-row";

  const handle = document.createElement("span");
  handle.className = "role-drag";
  handle.draggable = true;
  handle.tabIndex = 0;
  handle.setAttribute("role", "button");
  handle.setAttribute("aria-label", "Reorder role (drag, or Alt+Up/Down)");
  handle.title = "Drag to reorder \u00b7 Alt+\u2191/\u2193";
  handle.appendChild(createGripIcon());

  const nameInput = document.createElement("input");
  nameInput.type = "text";
  nameInput.placeholder = "Role name";
  nameInput.setAttribute("aria-label", "Role name");
  nameInput.value = name;

  const privSelect = document.createElement("select");
  privSelect.setAttribute("aria-label", "Role privilege");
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
  tokInput.setAttribute("aria-label", "Bearer token");
  tokInput.value = token;

  const rmBtn = document.createElement("button");
  rmBtn.type = "button";
  rmBtn.className = "btn btn-icon";
  rmBtn.setAttribute("aria-label", "Remove role");
  rmBtn.appendChild(createRemoveIcon());
  rmBtn.addEventListener("click", () => row.remove());

  handle.addEventListener("dragstart", (ev) => {
    roleDragRow = row;
    row.classList.add("dragging");
    if (ev.dataTransfer) {
      ev.dataTransfer.effectAllowed = "move";
      ev.dataTransfer.setData("text/plain", "role");
    }
  });
  handle.addEventListener("dragend", clearRoleDragState);

  row.addEventListener("dragover", (ev) => {
    if (!roleDragRow || roleDragRow === row) return;
    ev.preventDefault();
    if (ev.dataTransfer) ev.dataTransfer.dropEffect = "move";
    const rect = row.getBoundingClientRect();
    const after = ev.clientY > rect.top + rect.height / 2;
    row.classList.toggle("drop-before", !after);
    row.classList.toggle("drop-after", after);
  });
  row.addEventListener("dragleave", (ev) => {
    if (ev.relatedTarget && row.contains(ev.relatedTarget)) return;
    row.classList.remove("drop-before", "drop-after");
  });
  row.addEventListener("drop", (ev) => {
    ev.preventDefault();
    const source = roleDragRow;
    if (!source || source === row) {
      clearRoleDragState();
      return;
    }
    const rect = row.getBoundingClientRect();
    const after = ev.clientY > rect.top + rect.height / 2;
    if (after) row.after(source);
    else row.before(source);
    clearRoleDragState();
    handle.focus();
  });

  handle.addEventListener("keydown", (ev) => {
    if (!ev.altKey) return;
    if (ev.key === "ArrowUp" && row.previousElementSibling) {
      ev.preventDefault();
      row.previousElementSibling.before(row);
      handle.focus();
    } else if (ev.key === "ArrowDown" && row.nextElementSibling) {
      ev.preventDefault();
      row.nextElementSibling.after(row);
      handle.focus();
    }
  });

  row.append(handle, nameInput, privSelect, rmBtn, tokInput);
  $("roles-list").appendChild(row);
  return row;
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
    label.dataset.tip = chk.description;

    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.value = chk.check_id;
    cb.checked = true;

    const span = document.createElement("span");
    span.className = "mono";
    span.textContent = chk.check_id;

    const desc = document.createElement("span");
    desc.className = "sr-only";
    desc.id = `check-desc-${chk.check_id}`;
    desc.textContent = chk.description;
    cb.setAttribute("aria-describedby", desc.id);

    label.append(cb, span, desc);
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

  if (state.endpoints.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 6;
    td.className = "empty-cell";
    td.appendChild(
      buildEmptyState(
        "No endpoints mapped yet",
        "Load or paste an OpenAPI 3.x spec, then Parse spec to map the attack surface.",
        "surface"
      )
    );
    tr.appendChild(td);
    tbody.appendChild(tr);
  }
}

function renderFindingDetail(finding) {
  const pane = $("finding-detail");
  pane.replaceChildren();
  state.selectedFinding = finding || null;
  state.detailCopyBtn = null;
  if (!finding) {
    pane.appendChild(
      buildEmptyState(
        "Nothing selected",
        "Pick a finding from the list to inspect redacted HTTP evidence and remediation.",
        "detail"
      )
    );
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

  // Copy button
  const copyBtn = document.createElement("button");
  copyBtn.className = "btn btn-icon copy-finding-btn";
  copyBtn.title = "Copy finding details (Ctrl+C)";
  copyBtn.setAttribute("aria-label", "Copy finding details");
  copyBtn.innerHTML = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>`;
  copyBtn.addEventListener("click", () => copyFindingToClipboard(finding, copyBtn));
  badges.append(copyBtn);
  state.detailCopyBtn = copyBtn;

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

function updateSeverityCounts(baseFindings) {
  const counts = { ALL: baseFindings.length, CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of baseFindings) {
    if (Object.prototype.hasOwnProperty.call(counts, f.severity)) counts[f.severity] += 1;
  }
  const chips = $("sev-filters").querySelectorAll("[data-sev]");
  chips.forEach((chip) => {
    const sev = chip.dataset.sev;
    const label = sev === "ALL" ? "All" : formatSeverityLabel(sev);
    chip.textContent = `${label} (${counts[sev] || 0})`;
  });
}

function renderFindingsTable() {
  const tbody = $("findings-body");
  tbody.replaceChildren();
  const findings = (state.lastScan && state.lastScan.findings) || [];
  const checkFilter = $("filter-check").value;
  const search = $("filter-search").value.trim().toLowerCase();

  const baseFiltered = findings.filter((f) => {
    if (checkFilter !== "ALL" && f.check_id !== checkFilter) return false;
    if (search && !`${f.endpoint} ${f.title} ${f.check_id}`.toLowerCase().includes(search)) {
      return false;
    }
    return true;
  });

  updateSeverityCounts(baseFiltered);

  const filtered = baseFiltered.filter(
    (f) => state.sevFilter === "ALL" || f.severity === state.sevFilter
  );

  if (filtered.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 4;
    td.className = "empty-cell";
    const hasScan = Boolean(state.lastScan);
    td.appendChild(
      buildEmptyState(
        hasScan ? "No findings match this filter" : "No audit run yet",
        hasScan
          ? "Adjust the severity, check, or search filters to widen the results."
          : "Load a spec and run a security audit to populate prioritized findings.",
        "findings"
      )
    );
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

async function parseCurrentSpec() {
  const specContent = $("spec-content").value.trim();
  if (!specContent) {
    const msg = "Provide an OpenAPI specification or load the vuln_api preset first";
    setSpecStatus("error", "No spec loaded");
    throw new Error(msg);
  }
  showAlert("");
  try {
    const data = await apiJson("/api/inspect-spec", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        spec_content: specContent,
        spec_filename: $("spec-filename").textContent || "openapi.yaml",
      }),
    });
    state.endpoints = data.endpoints;
    state.specTitle = data.api_title || "";
    state.specServers = Array.isArray(data.servers) ? data.servers : [];
    state.specPaths = data.endpoints.map((e) => e.path);
    state.selectedEndpoints = new Set(data.endpoints.map((e) => e.key));
    $("kpi-endpoints").textContent = String(data.endpoints.length);
    $("telemetry-detail").textContent = `Parsed ${data.endpoints.length} endpoints in ${data.parse_ms} ms`;
    const count = data.endpoints.length;
    setSpecStatus("ok", `Parsed \u00b7 ${count} endpoint${count === 1 ? "" : "s"}`);
    refreshSpecTargetNotice();
    flashParseFeedback();
    renderAttackSurface();
    return data;
  } catch (err) {
    setSpecStatus("error", summarizeStatusError(err.message));
    throw err;
  }
}

async function runAudit() {
  const specContent = $("spec-content").value.trim();
  if (!specContent) {
    setSpecStatus("error", "No spec loaded");
    showAlert("Load or paste an OpenAPI specification before running an audit");
    return;
  }
  closeTargetMenu();
  setRunBusy(true);
  startScanFeedback(state.selectedEndpoints.size);
  showAlert("");

  try {
    const targetUrl = $("target-url").value.trim();
    const payload = {
      spec_content: specContent,
      spec_filename: $("spec-filename").textContent || "openapi.yaml",
      target_url: targetUrl,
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
    stopScanFeedback();

    state.specTitle = data.api_title || state.specTitle;
    state.specServers = Array.isArray(data.servers) ? data.servers : state.specServers;
    saveRecentTarget(targetUrl, state.specTitle);

    state.lastScan = data;
    state.endpoints = data.endpoints;
    state.specTitle = data.api_title || "";
    state.specServers = Array.isArray(data.servers) ? data.servers : [];
    state.specPaths = data.endpoints.map((e) => e.path);
    state.selectedEndpoints = new Set(data.endpoints.map((e) => e.key));
    state.selectedFindingIdx = 0;
    refreshSpecTargetNotice();

    const statusEl = $("kpi-status");
    statusEl.textContent = formatStatusLabel(data.summary.status);
    statusEl.className = `metric-val metric-val-text mono status-${data.summary.status}`;
    $("kpi-endpoints").textContent = String(data.summary.endpoints_audited);
    $("kpi-total").textContent = String(data.summary.total);
    $("kpi-crit").textContent = String(data.summary.by_severity.CRITICAL);
    $("kpi-high").textContent = String(data.summary.by_severity.HIGH);
    $("kpi-med").textContent = String(data.summary.by_severity.MEDIUM);
    $("kpi-low").textContent = String(data.summary.by_severity.LOW);
    $("kpi-latency").textContent = `${data.telemetry.total_ms} ms`;
    $("kpi-requests").textContent = String(data.telemetry.requests_sent ?? 0);
    updatePostureBar(data.summary.by_severity, data.summary.total);

    $("telemetry-detail").textContent =
      `parse ${data.telemetry.parse_ms} ms | scan ${data.telemetry.scan_ms} ms | checks ${data.telemetry.checks_succeeded}/${data.telemetry.checks_attempted} | requests ${data.telemetry.requests_sent ?? 0}`;

    if (data.errors.length > 0) {
      const firstErr = `${data.errors[0].endpoint}: ${data.errors[0].message}`;
      showAlert(`Scan ${data.summary.status}: ${data.errors.length} check error(s) \u2014 ${firstErr}`);
      setSpecStatus("error", summarizeStatusError(firstErr));
    } else if (Array.isArray(data.warnings) && data.warnings.length > 0) {
      showAlert(data.warnings[0], "warn");
      setSpecStatus("error", "Spec mismatch \u00b7 some routes did not respond");
    } else {
      const count = data.endpoints.length;
      setSpecStatus("ok", `Parsed \u00b7 ${count} endpoint${count === 1 ? "" : "s"}`);
    }

    for (const expBtn of document.querySelectorAll("[data-export]")) {
      expBtn.disabled = false;
    }

    renderAttackSurface();
    renderFindingsTable();
    await loadPreview();
  } catch (err) {
    stopScanFeedback("Failed", "status-failed");
    showAlert(err.message);
    setSpecStatus("error", summarizeStatusError(err.message));
  } finally {
    if (scanFeedback.running) stopScanFeedback();
    setRunBusy(false);
  }
}

async function loadDemoPreset() {
  showAlert("");
  closeTargetMenu();
  const data = await apiJson("/api/presets/vuln-api");
  $("spec-filename").textContent = data.spec_filename;
  $("spec-filename").title = data.spec_filename;
  $("spec-content").value = data.spec_content;
  $("target-url").value = data.target_url;
  scheduleTargetProbe();
  await parseCurrentSpec();
}

function isTextEntry(el) {
  if (!el) return false;
  const tag = el.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || el.isContentEditable;
}

function isModalOpen() {
  return ["spec-modal", "command-palette"].some((id) => {
    const modal = $(id);
    return Boolean(modal && (modal.open || modal.hasAttribute("open")));
  });
}

function initKeyboardShortcuts() {
  const isMac = navigator.platform.toUpperCase().indexOf("MAC") >= 0;

  document.addEventListener("keydown", (ev) => {
    const modifier = isMac ? ev.metaKey : ev.ctrlKey;
    if (!modifier || isModalOpen()) return;

    if (ev.key.toLowerCase() === "k") {
      ev.preventDefault();
      openPalette();
      return;
    }

    if (ev.key === "Enter") {
      const runBtn = $("btn-run");
      if (runBtn.disabled || isTextEntry(document.activeElement)) return;
      ev.preventDefault();
      runAudit();
      return;
    }

    if (ev.key.toLowerCase() === "c") {
      if (ev.shiftKey) return;
      if (isTextEntry(document.activeElement)) return;
      const selection = window.getSelection && window.getSelection();
      if (selection && String(selection).length > 0) return;
      const findingsTab = $("tab-findings");
      if (!findingsTab || !findingsTab.classList.contains("active")) return;
      if (!state.selectedFinding || !state.detailCopyBtn) return;
      ev.preventDefault();
      copyFindingToClipboard(state.selectedFinding, state.detailCopyBtn);
    }
  });
}

function initCheckTooltips() {
  const list = $("checks-list");
  if (!list) return;

  const tip = document.createElement("div");
  tip.className = "tooltip";
  tip.id = "check-tooltip";
  tip.setAttribute("role", "tooltip");
  tip.hidden = true;
  document.body.appendChild(tip);

  let activeRow = null;

  const position = (row) => {
    const rect = row.getBoundingClientRect();
    const tipRect = tip.getBoundingClientRect();
    const gap = 10;
    let left = rect.right + gap;
    if (left + tipRect.width > window.innerWidth - 8) {
      left = rect.left - tipRect.width - gap;
    }
    left = Math.max(8, Math.min(left, window.innerWidth - tipRect.width - 8));
    let top = rect.top + rect.height / 2 - tipRect.height / 2;
    top = Math.max(8, Math.min(top, window.innerHeight - tipRect.height - 8));
    tip.style.left = `${left}px`;
    tip.style.top = `${top}px`;
  };

  const show = (row) => {
    const text = row.dataset.tip;
    if (!text) return;
    activeRow = row;
    tip.textContent = text;
    tip.hidden = false;
    tip.classList.add("visible");
    position(row);
  };

  const hide = () => {
    if (!activeRow) return;
    activeRow = null;
    tip.classList.remove("visible");
    tip.hidden = true;
  };

  list.addEventListener("pointerover", (ev) => {
    const row = ev.target.closest(".check-row");
    if (row && row !== activeRow) show(row);
  });
  list.addEventListener("pointerout", (ev) => {
    const row = ev.target.closest(".check-row");
    if (!row) return;
    if (ev.relatedTarget && row.contains(ev.relatedTarget)) return;
    hide();
  });
  list.addEventListener("focusin", (ev) => {
    const row = ev.target.closest(".check-row");
    if (row) show(row);
  });
  list.addEventListener("focusout", (ev) => {
    const row = ev.target.closest(".check-row");
    if (row && !row.contains(ev.relatedTarget)) hide();
  });
  document.addEventListener("scroll", hide, true);
  window.addEventListener("resize", hide);
}

function activateTab(name) {
  const btn = document.querySelector(`.tab[data-tab="${name}"]`);
  const pane = $(`tab-${name}`);
  if (!btn || !pane) return;
  document.querySelectorAll(".tab").forEach((el) => {
    el.classList.remove("active");
    el.setAttribute("aria-selected", "false");
  });
  document.querySelectorAll(".tab-pane").forEach((el) => el.classList.remove("active"));
  btn.classList.add("active");
  btn.setAttribute("aria-selected", "true");
  pane.classList.add("active");
}

function exportReport(fmt) {
  if (!state.lastScan) return;
  window.location.assign(`/api/export/${state.lastScan.scan_id}?fmt=${fmt}`);
}

function toggleAdvancedPanel() {
  const panel = $("advanced-panel");
  if (!panel) return;
  panel.open = !panel.open;
  if (panel.open) panel.scrollIntoView({ block: "nearest" });
}

function buildFilterUrl() {
  const url = new URL(window.location.href);
  const params = url.searchParams;
  const check = $("filter-check").value;
  const search = $("filter-search").value.trim();

  if (state.sevFilter && state.sevFilter !== "ALL") params.set("sev", state.sevFilter);
  else params.delete("sev");

  if (check && check !== "ALL") params.set("check", check);
  else params.delete("check");

  if (search) params.set("q", search);
  else params.delete("q");

  return url;
}

function syncFiltersToUrl() {
  try {
    window.history.replaceState(null, "", buildFilterUrl().toString());
  } catch {
    // Ignore history errors (file:// origins, restricted browsers)
  }
}

function applyFiltersFromUrl() {
  let params;
  try {
    params = new URLSearchParams(window.location.search);
  } catch {
    return;
  }

  const sev = (params.get("sev") || "").toUpperCase();
  if (["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"].includes(sev)) {
    state.sevFilter = sev;
    $("sev-filters").querySelectorAll(".chip").forEach((chip) => {
      chip.classList.toggle("active", chip.dataset.sev === sev);
    });
  }

  const search = params.get("q");
  if (search) $("filter-search").value = search;

  const check = params.get("check");
  if (check) state.pendingCheckFilter = check;
  applyPendingCheckFilter();
}

function applyPendingCheckFilter() {
  if (!state.pendingCheckFilter) return;
  const select = $("filter-check");
  const match = Array.from(select.options).find((opt) => opt.value === state.pendingCheckFilter);
  if (match) {
    select.value = state.pendingCheckFilter;
    state.pendingCheckFilter = null;
  }
}

async function copyShareView() {
  const url = buildFilterUrl().toString();
  syncFiltersToUrl();

  const label = $("share-view-label");
  const original = label ? label.textContent : "";
  try {
    await navigator.clipboard.writeText(url);
    if (label) {
      label.textContent = "Copied";
      setTimeout(() => {
        label.textContent = original;
      }, 1200);
    }
  } catch {
    window.prompt("Copy this view URL:", url);
  }
}

const PALETTE_EXPORT_FORMATS = [
  ["pdf", "PDF"],
  ["markdown", "Markdown"],
  ["json", "JSON"],
  ["sarif", "SARIF"],
  ["html", "HTML"],
];

function getPaletteActions() {
  const actions = [
    {
      label: "Run security audit",
      hint: "Scan",
      keywords: "run scan audit execute",
      disabled: $("btn-run").disabled,
      run: runAudit,
    },
    {
      label: "Edit OpenAPI specification",
      hint: "Spec",
      keywords: "spec edit openapi yaml json",
      run: openSpecModal,
    },
    {
      label: "Parse loaded spec",
      hint: "Spec",
      keywords: "parse inspect validate spec",
      run: () => parseCurrentSpec().catch((err) => showAlert(err.message)),
    },
    {
      label: "Load vuln_api demo preset",
      hint: "Preset",
      keywords: "demo preset example vuln_api",
      run: () => loadDemoPreset().catch((err) => showAlert(err.message)),
    },
    {
      label: "Switch to Findings",
      hint: "Tab",
      keywords: "tab findings results",
      run: () => activateTab("findings"),
    },
    {
      label: "Switch to Attack surface",
      hint: "Tab",
      keywords: "tab endpoints surface",
      run: () => activateTab("surface"),
    },
    {
      label: "Switch to Report preview",
      hint: "Tab",
      keywords: "tab report preview",
      run: () => activateTab("preview"),
    },
    {
      label: "Share current filter view",
      hint: "Link",
      keywords: "share link url filter copy",
      run: copyShareView,
    },
    {
      label: "Toggle light/dark theme",
      hint: "Appearance",
      keywords: "theme dark light appearance color",
      run: () => applyTheme(state.theme === "light" ? "dark" : "light", { persist: true }),
    },
    {
      label: "Toggle advanced options",
      hint: "Layout",
      keywords: "advanced panel settings sidebar",
      run: toggleAdvancedPanel,
    },
  ];

  for (const [fmt, name] of PALETTE_EXPORT_FORMATS) {
    actions.push({
      label: `Export ${name} report`,
      hint: "Export",
      keywords: `export download ${fmt} ${name}`,
      disabled: !state.lastScan,
      run: () => exportReport(fmt),
    });
  }
  return actions;
}

function openPalette() {
  const modal = $("command-palette");
  if (!modal) return;
  state.paletteActions = getPaletteActions();
  state.paletteIdx = -1;
  $("palette-input").value = "";
  renderPaletteResults("");
  if (typeof modal.showModal === "function") {
    if (!modal.open) modal.showModal();
  } else {
    modal.setAttribute("open", "");
  }
  $("palette-input").focus();
}

function closePalette() {
  const modal = $("command-palette");
  if (!modal) return;
  if (typeof modal.close === "function") {
    if (modal.open) modal.close();
  } else {
    modal.removeAttribute("open");
  }
}

function renderPaletteResults(query) {
  const list = $("palette-list");
  list.replaceChildren();
  const needle = query.trim().toLowerCase();
  state.paletteFiltered = state.paletteActions.filter((action) => {
    const haystack = `${action.label} ${action.hint || ""} ${action.keywords || ""}`.toLowerCase();
    return !needle || haystack.includes(needle);
  });

  if (state.paletteFiltered.length === 0) {
    state.paletteIdx = -1;
    const empty = document.createElement("li");
    empty.className = "palette-empty";
    empty.textContent = "No matching commands";
    list.appendChild(empty);
    $("palette-input").removeAttribute("aria-activedescendant");
    return;
  }

  if (state.paletteIdx < 0 || state.paletteIdx >= state.paletteFiltered.length) {
    const firstEnabled = state.paletteFiltered.findIndex((action) => !action.disabled);
    state.paletteIdx = firstEnabled >= 0 ? firstEnabled : -1;
  }

  state.paletteFiltered.forEach((action, idx) => {
    const item = document.createElement("li");
    item.className = "palette-item";
    item.id = `palette-item-${idx}`;
    item.setAttribute("role", "option");
    item.setAttribute("aria-selected", String(idx === state.paletteIdx));
    if (idx === state.paletteIdx) item.classList.add("active");
    if (action.disabled) item.classList.add("disabled");

    const label = document.createElement("span");
    label.className = "palette-label";
    label.textContent = action.label;

    const hint = document.createElement("span");
    hint.className = "palette-hint";
    hint.textContent = action.hint || "";

    item.append(label, hint);
    item.addEventListener("pointermove", () => {
      if (state.paletteIdx !== idx) {
        state.paletteIdx = idx;
        updatePaletteActive();
      }
    });
    item.addEventListener("click", () => runPaletteAction(idx));
    list.appendChild(item);
  });

  updatePaletteActive();
}

function updatePaletteActive() {
  const items = $("palette-list").querySelectorAll(".palette-item");
  items.forEach((item, idx) => {
    const active = idx === state.paletteIdx;
    item.classList.toggle("active", active);
    item.setAttribute("aria-selected", String(active));
  });
  const activeItem = items[state.paletteIdx];
  if (activeItem) {
    activeItem.scrollIntoView({ block: "nearest" });
    $("palette-input").setAttribute("aria-activedescendant", activeItem.id);
  } else {
    $("palette-input").removeAttribute("aria-activedescendant");
  }
}

function movePalette(delta) {
  const total = state.paletteFiltered.length;
  if (total === 0) return;
  let idx = state.paletteIdx;
  for (let step = 0; step < total; step += 1) {
    idx = (idx + delta + total) % total;
    if (!state.paletteFiltered[idx].disabled) {
      state.paletteIdx = idx;
      updatePaletteActive();
      return;
    }
  }
}

function runPaletteAction(idx) {
  const action = state.paletteFiltered[idx];
  if (!action || action.disabled) return;
  closePalette();
  window.setTimeout(() => {
    try {
      action.run();
    } catch (err) {
      showAlert(err.message);
    }
  }, 0);
}

function initCommandPalette() {
  const modal = $("command-palette");
  const input = $("palette-input");
  if (!modal || !input) return;

  input.addEventListener("input", () => {
    state.paletteIdx = -1;
    renderPaletteResults(input.value);
  });
  input.addEventListener("keydown", (ev) => {
    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      movePalette(1);
    } else if (ev.key === "ArrowUp") {
      ev.preventDefault();
      movePalette(-1);
    } else if (ev.key === "Enter") {
      ev.preventDefault();
      if (state.paletteIdx >= 0) runPaletteAction(state.paletteIdx);
    } else if (ev.key === "Escape") {
      ev.preventDefault();
      closePalette();
    }
  });
  modal.addEventListener("cancel", (ev) => {
    ev.preventDefault();
    closePalette();
  });
  modal.addEventListener("click", (ev) => {
    if (ev.target === modal) closePalette();
  });
}

async function init() {
  initTheme();
  state.recentTargets = loadRecentTargets();
  setSpecStatus("neutral", "No spec loaded");
  applyFiltersFromUrl();
  refreshLiveTargets();
  try {
    state.meta = await apiJson("/api/meta");
    $("app-version").textContent = `v${state.meta.version}`;
    renderChecks(state.meta.checks);
    applyPendingCheckFilter();
    $("btn-demo").disabled = !state.meta.has_demo_preset;
    if (state.meta.has_demo_preset) {
      await loadDemoPreset();
    }
  } catch (err) {
    showAlert(`Failed to initialize console: ${err.message}`);
  }
  renderFindingsTable();
  renderAttackSurface();
  scheduleTargetProbe();
  updateGuardPills();
  initKeyboardShortcuts();
  initCheckTooltips();
  initCommandPalette();
  initAdvancedPanelPersistence();
}

function initAdvancedPanelPersistence() {
  const panel = $("advanced-panel");
  if (!panel) return;
  try {
    const saved = window.localStorage.getItem("autodit.ui.advancedOpen");
    if (saved === "true") panel.open = true;
  } catch {
    // Ignore storage errors (private mode / quota)
  }
  panel.addEventListener("toggle", () => {
    try {
      window.localStorage.setItem("autodit.ui.advancedOpen", panel.open ? "true" : "false");
    } catch {
      // Ignore storage errors (private mode / quota)
    }
  });
}

function decimalPlaces(value) {
  const match = String(value || "").match(/\.(\d+)/);
  return match ? match[1].length : 0;
}

function stepNumberInput(btn) {
  const targetId = btn.dataset.stepTarget;
  const dir = Number(btn.dataset.stepDir || "0");
  const input = $(targetId);
  if (!input || !dir) return;

  const step = input.step && input.step !== "any" ? Number(input.step) : 1;
  const min = input.min !== "" ? Number(input.min) : -Infinity;
  const max = input.max !== "" ? Number(input.max) : Infinity;

  const raw = input.value.trim();
  const parsed = raw === "" ? NaN : Number(raw);
  const fallback = input.defaultValue !== "" ? Number(input.defaultValue) : (Number.isFinite(min) ? min : 0);
  const base = Number.isFinite(parsed) ? parsed : fallback;

  const precision = Math.max(decimalPlaces(input.step), decimalPlaces(input.min), decimalPlaces(raw || input.defaultValue));
  const factor = 10 ** precision;
  const stepped = Math.round((base + dir * step) * factor) / factor;
  const clamped = Math.min(max, Math.max(min, stepped));

  input.value = precision > 0 ? clamped.toFixed(precision) : String(clamped);
  input.dispatchEvent(new Event("input", { bubbles: true }));
}

document.querySelectorAll("[data-step-target]").forEach((btn) => {
  btn.addEventListener("click", () => stepNumberInput(btn));
});

$("allow-remote").addEventListener("change", updateGuardPills);
$("allow-state").addEventListener("change", updateGuardPills);
$("rate-burst").addEventListener("input", updateGuardPills);
$("btn-demo").addEventListener("click", () => loadDemoPreset().catch((e) => showAlert(e.message)));
$("btn-inspect").addEventListener("click", () => parseCurrentSpec().catch((e) => showAlert(e.message)));
$("btn-edit-spec").addEventListener("click", openSpecModal);
$("btn-spec-cancel").addEventListener("click", () => closeSpecModal({ restore: true }));
$("btn-spec-close").addEventListener("click", () => closeSpecModal({ restore: true }));
$("btn-spec-save").addEventListener("click", saveSpecModal);
$("spec-modal").addEventListener("cancel", (ev) => {
  ev.preventDefault();
  closeSpecModal({ restore: true });
});
$("spec-modal").addEventListener("click", (ev) => {
  if (ev.target === $("spec-modal")) closeSpecModal({ restore: true });
});
$("spec-modal").addEventListener("keydown", trapModalFocus);

$("btn-target-toggle").addEventListener("mousedown", (ev) => ev.preventDefault());
$("btn-target-toggle").addEventListener("click", () => {
  if (state.comboboxOpen) {
    closeTargetMenu();
  } else {
    openTargetMenu({ filter: false });
    refreshLiveTargets($("target-url").value.trim());
  }
  $("target-url").focus();
});
$("target-url").addEventListener("input", () => {
  openTargetMenu({ filter: true });
  scheduleTargetProbe();
});
$("target-url").addEventListener("keydown", (ev) => {
  if (ev.key === "ArrowDown") {
    ev.preventDefault();
    if (!state.comboboxOpen) {
      openTargetMenu({ filter: false });
    } else if (state.comboboxOptions.length > 0) {
      state.comboboxActiveIdx = (state.comboboxActiveIdx + 1) % state.comboboxOptions.length;
      updateComboboxHighlight();
    }
  } else if (ev.key === "ArrowUp") {
    ev.preventDefault();
    if (!state.comboboxOpen) {
      openTargetMenu({ filter: false });
      if (state.comboboxOptions.length > 0) {
        state.comboboxActiveIdx = state.comboboxOptions.length - 1;
        updateComboboxHighlight();
      }
    } else if (state.comboboxOptions.length > 0) {
      state.comboboxActiveIdx =
        (state.comboboxActiveIdx - 1 + state.comboboxOptions.length) % state.comboboxOptions.length;
      updateComboboxHighlight();
    }
  } else if (ev.key === "Enter") {
    if (
      state.comboboxOpen &&
      state.comboboxActiveIdx >= 0 &&
      state.comboboxActiveIdx < state.comboboxOptions.length
    ) {
      ev.preventDefault();
      selectTargetOption(state.comboboxOptions[state.comboboxActiveIdx].value);
    }
  } else if (ev.key === "Escape") {
    if (state.comboboxOpen) {
      ev.preventDefault();
      closeTargetMenu();
    }
  } else if (ev.key === "Tab") {
    closeTargetMenu();
  }
});
document.addEventListener("pointerdown", (ev) => {
  if (state.comboboxOpen && !$("target-combobox").contains(ev.target)) {
    closeTargetMenu();
  }
});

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
  ev.target.value = "";
  parseCurrentSpec().catch((e) => showAlert(e.message));
});

document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => activateTab(btn.dataset.tab));
});

$("sev-filters").addEventListener("click", (ev) => {
  const btn = ev.target.closest("[data-sev]");
  if (!btn) return;
  $("sev-filters").querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
  btn.classList.add("active");
  state.sevFilter = btn.dataset.sev;
  state.selectedFindingIdx = 0;
  renderFindingsTable();
  syncFiltersToUrl();
});

$("filter-check").addEventListener("change", () => {
  state.selectedFindingIdx = 0;
  renderFindingsTable();
  syncFiltersToUrl();
});

$("filter-search").addEventListener("input", () => {
  state.selectedFindingIdx = 0;
  renderFindingsTable();
  syncFiltersToUrl();
});

$("btn-share-view").addEventListener("click", () => {
  copyShareView().catch((err) => showAlert(err.message));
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
  btn.addEventListener("click", () => exportReport(btn.dataset.export));
});

initResizers();
init();
