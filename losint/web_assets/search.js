"use strict";

const byId = (id) => document.getElementById(id);
const tokenMeta = document.querySelector('meta[name="losint-token"]');
const token = tokenMeta ? tokenMeta.content : "";
const target = byId("target");
const searchButton = byId("search-button");
const searchStatus = byId("search-status");
const report = byId("report");
const saveReport = byId("save-report");
const settingsDialog = byId("settings-dialog");
const openSettings = byId("open-settings");
const directory = byId("directory");
const progressCheckbox = byId("show-search-progress");
const settingsStatus = byId("settings-status");

const statuses = {
  queued: "В очереди",
  running: "Проверяется…",
  ok: "Найдено",
  not_found: "Нет данных",
  no_key: "Нужен ключ",
  error: "Ошибка",
};

let selectedMode;
let queryTypes = [];
let manualQueryType = null;
let detectedInfo = null;
let detectTimer = null;
let reportId = null;
let progressEnabled = false;
let exportDirectory = "";
let osintKeys = [];
let aiSettings;
let chatHistory = [];
let chatPending = false;

async function api(path, payload) {
  const options = { headers: { "X-LOsint-Token": token } };
  if (payload !== undefined) {
    options.method = "POST";
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(payload);
  }
  let response;
  try {
    response = await fetch(path, options);
  } catch {
    throw new Error("Связь с LOsint потеряна. Откройте «Поиск в браузере» из консоли ещё раз.");
  }
  if (!response.ok) {
    const message = response.status <= 502 ? await response.text() : "Ошибка локального сервера.";
    throw new Error(message);
  }
  return response.json();
}

function addText(parent, tag, value) {
  const element = document.createElement(tag);
  element.textContent = value;
  parent.append(element);
  return element;
}

function selectMode(mode, button) {
  selectedMode = mode;
  for (const item of byId("categories").children) {
    item.setAttribute("aria-pressed", String(item === button));
  }
  target.placeholder = mode.placeholder;
  byId("target-label").textContent = mode.placeholder;
  byId("instruction").textContent = mode.instruction;
  byId("dorks-preset-wrap").hidden = mode.key !== "dorks";
  renderDetectionBar();
}

function renderTypeOverrides() {
  const container = byId("type-overrides");
  container.replaceChildren();
  const autoBtn = document.createElement("button");
  autoBtn.type = "button";
  autoBtn.className = "type-pill";
  autoBtn.textContent = "Авто";
  autoBtn.setAttribute("aria-pressed", String(manualQueryType === null));
  autoBtn.addEventListener("click", () => {
    manualQueryType = null;
    void refreshDetection();
  });
  container.append(autoBtn);

  for (const qt of queryTypes) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "type-pill";
    btn.textContent = qt.title;
    btn.setAttribute("aria-pressed", String(manualQueryType === qt.key));
    btn.addEventListener("click", () => {
      manualQueryType = qt.key;
      void refreshDetection();
    });
    container.append(btn);
  }
}

function renderDetectionBar() {
  const bar = byId("detect-bar");
  const summary = byId("detect-summary");
  const stepsEl = byId("chain-steps");
  if (!selectedMode || selectedMode.key === "dorks" || !target.value.trim()) {
    bar.hidden = true;
    return;
  }
  bar.hidden = false;
  renderTypeOverrides();

  if (detectedInfo) {
    const prefix = manualQueryType ? "Выбран тип" : "Распознано";
    summary.textContent = `${prefix}: ${detectedInfo.title} → ${detectedInfo.target} · ${detectedInfo.reason}`;
  } else {
    summary.textContent = "Определяем тип запроса…";
  }

  if (selectedMode.key === "chain" && detectedInfo?.steps?.length) {
    stepsEl.replaceChildren();
    for (const step of detectedInfo.steps) {
      addText(stepsEl, "li", step);
    }
    stepsEl.hidden = false;
  } else {
    stepsEl.hidden = true;
  }
}

async function refreshDetection() {
  const value = target.value.trim();
  const requestedType = manualQueryType;
  if (!value || !selectedMode || selectedMode.key === "dorks") {
    detectedInfo = null;
    renderDetectionBar();
    return;
  }
  try {
    const res = await api("/api/detect", { target: value, query_type: requestedType });
    if (target.value.trim() !== value || manualQueryType !== requestedType) return;
    detectedInfo = res.detected || null;
    renderDetectionBar();
  } catch {
    // Non-blocking preview
  }
}

target.addEventListener("input", () => {
  clearTimeout(detectTimer);
  renderDetectionBar();
  detectTimer = setTimeout(() => { void refreshDetection(); }, 180);
});

function formatScalar(value) {
  if (typeof value === "boolean") return value ? "Да" : "Нет";
  if (value === null || value === undefined || value === "") return "—";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

function renderDataBlock(container, data) {
  const entries = Object.entries(data || {});
  if (!entries.length) return;
  const dl = document.createElement("dl");
  dl.className = "kv-grid";

  for (const [label, value] of entries) {
    addText(dl, "dt", label);
    const dd = document.createElement("dd");
    if (Array.isArray(value)) {
      if (!value.length) {
        dd.textContent = "—";
      } else if (typeof value[0] === "object" && value[0] !== null) {
        const ul = addText(dd, "ul", "");
        ul.className = "record-list";
        for (const item of value) {
          const li = addText(ul, "li", "");
          const linkUrl = item.url || item.link || item.report;
          const linkLabel = item.platform || item.title || item.login || item.email || item.name || item.source;
          if (linkUrl && /^https?:\/\//i.test(String(linkUrl))) {
            const a = addText(li, "a", String(linkLabel || linkUrl));
            a.href = String(linkUrl);
            a.target = "_blank";
            a.rel = "noopener noreferrer";
            if (item.query) addText(li, "span", ` · ${item.query}`).className = "hint";
          } else {
            li.textContent = Object.entries(item)
              .filter(([, v]) => v !== null && v !== "" && v !== undefined)
              .map(([k, v]) => `${k}: ${formatScalar(v)}`)
              .join(" · ");
          }
        }
      } else {
        dd.textContent = value.map(formatScalar).join(", ");
      }
    } else if (typeof value === "string" && /^https?:\/\//i.test(value)) {
      const a = addText(dd, "a", value);
      a.href = value;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
    } else {
      dd.textContent = formatScalar(value);
    }
    dl.append(dd);
  }
  container.append(dl);
}

function resultDetails(result) {
  const details = document.createElement("details");
  details.className = "result";
  details.dataset.status = result.status;
  details.open = result.status === "ok" || result.source === "Validation";

  const summary = addText(details, "summary", "");
  addText(summary, "span", result.source).className = "result-source";
  const ms = typeof result.duration_ms === "number" ? ` · ${result.duration_ms} мс` : "";
  addText(summary, "span", `${statuses[result.status] || result.status}${ms}`).className = "result-status";

  if (result.url && /^https?:\/\//i.test(result.url)) {
    const meta = addText(details, "p", "Источник: ");
    meta.className = "result-meta";
    const link = addText(meta, "a", result.url);
    link.href = result.url;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
  }
  if (result.error) {
    const errEl = addText(details, "p", result.error);
    errEl.className = result.status === "error" ? "result-error" : "result-meta";
  }

  renderDataBlock(details, result.data);

  if (result.raw !== undefined && result.raw !== null) {
    const rawBox = document.createElement("details");
    rawBox.className = "raw-box";
    addText(rawBox, "summary", "Исходный ответ источника");
    addText(rawBox, "pre", JSON.stringify(result.raw, null, 2));
    details.append(rawBox);
  }
  return details;
}

function renderReport(data) {
  byId("result-title").textContent = `${data.title} · ${data.target}`;

  // 1. Summary cards
  const summaryEl = byId("report-summary");
  summaryEl.replaceChildren();
  const s = data.summary || {};
  const metrics = [
    ["Источников", s.total_sources ?? 0],
    ["Найдено", s.ok ?? 0],
    ["Нет данных", s.not_found ?? 0],
    ["Нужен ключ", s.skipped_no_key ?? 0],
    ["Ошибок", s.errors ?? 0],
    ["Фактов / Расхождений", `${s.facts ?? 0} / ${s.conflicts ?? 0}`],
  ];
  for (const [label, val] of metrics) {
    const card = document.createElement("div");
    card.className = "summary-card";
    addText(card, "span", label).className = "hint";
    addText(card, "strong", String(val));
    summaryEl.append(card);
  }

  // 2. Merged facts
  const factsSection = byId("facts-section");
  const factsList = byId("facts-list");
  factsList.replaceChildren();
  const facts = data.facts || [];
  if (facts.length) {
    const table = document.createElement("table");
    table.className = "data-table";
    const thead = document.createElement("thead");
    const tr = document.createElement("tr");
    for (const col of ["Цель", "Поле", "Значение", "Источники"]) addText(tr, "th", col);
    thead.append(tr);
    table.append(thead);
    const tbody = document.createElement("tbody");
    for (const f of facts.slice(0, 60)) {
      const row = document.createElement("tr");
      addText(row, "td", String(f.target));
      addText(row, "td", String(f.field));
      addText(row, "td", String(f.value));
      addText(row, "td", (f.sources || []).join(", "));
      tbody.append(row);
    }
    table.append(tbody);
    factsList.append(table);
    factsSection.hidden = false;
  } else {
    factsSection.hidden = true;
  }

  // 3. Conflicts (side-by-side)
  const conflictsSection = byId("conflicts-section");
  const conflictsList = byId("conflicts-list");
  conflictsList.replaceChildren();
  const conflicts = data.conflicts || [];
  if (conflicts.length) {
    const table = document.createElement("table");
    table.className = "data-table";
    const thead = document.createElement("thead");
    const tr = document.createElement("tr");
    for (const col of ["Цель", "Поле", "Варианты по источникам"]) addText(tr, "th", col);
    thead.append(tr);
    table.append(thead);
    const tbody = document.createElement("tbody");
    for (const c of conflicts) {
      const row = document.createElement("tr");
      addText(row, "td", String(c.target));
      addText(row, "td", String(c.field));
      const cell = document.createElement("td");
      const wrap = document.createElement("div");
      wrap.className = "conflict-values";
      for (const v of c.values || []) {
        const chip = document.createElement("span");
        chip.className = "conflict-chip";
        addText(chip, "strong", String(v.value));
        addText(chip, "span", ` (${(v.sources || []).join(", ")})`).className = "hint";
        wrap.append(chip);
      }
      cell.append(wrap);
      row.append(cell);
      tbody.append(row);
    }
    table.append(tbody);
    conflictsList.append(table);
    conflictsSection.hidden = false;
  } else {
    conflictsSection.hidden = true;
  }

  // 4. Sources & raw responses
  byId("results").replaceChildren(...(data.results || []).map(resultDetails));

  // 5. Limitations & errors
  const limSection = byId("limitations-section");
  const limList = byId("limitations-list");
  limList.replaceChildren();
  const lim = data.limitations || {};
  const ul = document.createElement("ul");
  ul.className = "lim-list";
  for (const note of lim.notes || []) addText(ul, "li", note);
  for (const err of lim.errors || []) addText(ul, "li", `Ошибка · ${err.source}: ${err.error}`);
  for (const mk of lim.missing_keys || []) addText(ul, "li", `Нужен ключ · ${mk.source} (${mk.key_name})`);
  limList.append(ul);
  limSection.hidden = false;

  report.hidden = false;
}

function upsertProgressRow(progressMap, listEl, event) {
  const key = `${event.stage || ""}|${event.target || ""}|${event.source}`;
  let li = progressMap.get(key);
  if (!li) {
    li = document.createElement("li");
    li.className = "progress-item";
    const srcSpan = addText(li, "span", event.source);
    srcSpan.className = "progress-source";
    const stSpan = addText(li, "span", "");
    stSpan.className = "progress-state";
    listEl.append(li);
    progressMap.set(key, li);
  }
  li.dataset.state = event.state;
  const stSpan = li.querySelector(".progress-state");
  const ms = typeof event.duration_ms === "number" && event.state !== "queued" && event.state !== "running"
    ? ` · ${event.duration_ms} мс`
    : "";
  const label = event.state === "error" && event.detail
    ? event.detail
    : (statuses[event.state] || event.label || event.state);
  stSpan.textContent = `${label}${ms}`;
}

async function runStreamSearch(payload) {
  const progressPanel = byId("progress-panel");
  const progressList = byId("progress-list");
  const progressMap = new Map();
  progressList.replaceChildren();
  progressPanel.hidden = !progressEnabled;

  let response;
  try {
    response = await fetch("/api/search/stream", {
      method: "POST",
      headers: {
        "X-LOsint-Token": token,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(payload),
    });
  } catch {
    throw new Error("Связь с LOsint потеряна. Откройте «Поиск в браузере» из консоли ещё раз.");
  }
  if (!response.ok) {
    const message = response.status <= 502 ? await response.text() : "Ошибка локального сервера.";
    throw new Error(message);
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let finalData = null;

  function consumeLine(line) {
    if (!line) return;
    const msg = JSON.parse(line);
    if (msg.type === "progress" && progressEnabled) {
      upsertProgressRow(progressMap, progressList, msg.event);
    } else if (msg.type === "error") {
      throw new Error(msg.error || "Ошибка поиска.");
    } else if (msg.type === "complete") {
      finalData = msg.payload;
    }
  }

  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let idx;
    while ((idx = buffer.indexOf("\n")) !== -1) {
      const line = buffer.slice(0, idx).trim();
      buffer = buffer.slice(idx + 1);
      consumeLine(line);
    }
  }
  buffer += decoder.decode();
  if (buffer.trim()) consumeLine(buffer.trim());
  if (!finalData) throw new Error("Поиск завершился без итогового ответа.");
  return finalData;
}

byId("search-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const query = target.value.trim();
  if (!query || searchButton.disabled) return;
  searchButton.disabled = true;
  report.hidden = true;
  reportId = null;
  byId("export-status").textContent = "";
  searchStatus.textContent = progressEnabled ? "Проверяем источники…" : "Идёт поиск…";

  const payload = { mode: selectedMode.key, target: query };
  if (selectedMode.key !== "dorks" && manualQueryType) {
    payload.query_type = manualQueryType;
  }
  if (selectedMode.key === "dorks") {
    payload.preset = byId("dorks-preset").value || "1";
  }

  try {
    const data = await runStreamSearch(payload);
    reportId = data.id;
    searchStatus.textContent = "";
    renderReport(data);
  } catch (error) {
    searchStatus.textContent = error.message;
  } finally {
    searchButton.disabled = false;
  }
});

saveReport.addEventListener("click", async () => {
  const id = reportId;
  if (!id || saveReport.disabled) return;
  const status = byId("export-status");
  saveReport.disabled = true;
  status.textContent = "Сохраняем HTML и JSON…";
  try {
    const data = await api(`/api/reports/${id}/save`, {});
    if (reportId === id) status.textContent = `Отчёт HTML: ${data.html_path} · JSON: ${data.path}`;
  } catch (error) {
    if (reportId === id) status.textContent = error.message;
  } finally {
    saveReport.disabled = false;
  }
});

function showSettings(section) {
  directory.value = exportDirectory;
  progressCheckbox.checked = progressEnabled;
  settingsStatus.textContent = "";
  byId("key-status").textContent = "";
  byId("ai-status").textContent = "";
  byId("ai-provider").value = aiSettings.active;
  showAIProfile();
  showKeyProfile();
  byId(section).open = true;
  settingsDialog.showModal();
}

openSettings.addEventListener("click", () => showSettings(byId("chat-view").hidden ? "key-settings" : "ai-settings"));
byId("open-ai-settings").addEventListener("click", () => showSettings("ai-settings"));
byId("close-settings").addEventListener("click", () => settingsDialog.close());
settingsDialog.addEventListener("close", () => {
  byId("osint-key").value = byId("ai-key").value = "";
});

byId("settings-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = byId("save-settings");
  if (button.disabled) return;
  button.disabled = true;
  settingsStatus.textContent = "Сохраняем настройки…";
  try {
    const data = await api("/api/settings", {
      export_directory: directory.value,
      show_search_progress: progressCheckbox.checked,
    });
    directory.value = exportDirectory = data.export_directory;
    progressEnabled = Boolean(data.show_search_progress);
    progressCheckbox.checked = progressEnabled;
    if (!progressEnabled) byId("progress-panel").hidden = true;
    settingsStatus.textContent = "Настройки сохранены.";
  } catch (error) {
    settingsStatus.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

function selectOptions(select, data, label) {
  select.replaceChildren(...data.map((item) => new Option(label(item), item.id)));
}

function showKeyProfile() {
  const profile = osintKeys.find((item) => item.id === byId("key-service").value);
  if (!profile) return;
  byId("osint-key").value = "";
  byId("key-desc").textContent = profile.description || "";
  byId("key-state").textContent = profile.has_key ? "Ключ сохранён" : "Ключ отсутствует";
  byId("key-link").href = profile.url;
  byId("remove-osint-key").disabled = !profile.has_key;
}

async function updateOSINTKey(remove) {
  const select = byId("key-service");
  const profile = osintKeys.find((item) => item.id === select.value);
  if (!profile) return;
  const key = remove ? "" : byId("osint-key").value.trim();
  const status = byId("key-status");
  if (!remove && !key) {
    status.textContent = "Ключ не указан. Введите API-ключ из личного кабинета сервиса.";
    byId("osint-key").focus();
    return;
  }
  select.disabled = byId("save-osint-key").disabled = byId("remove-osint-key").disabled = true;
  try {
    const updated = await api("/api/settings/keys", { id: profile.id, key, remove });
    profile.has_key = updated.has_key;
    status.textContent = remove ? "Ключ удалён." : "Ключ сохранён.";
    showKeyProfile();
  } catch (error) {
    status.textContent = error.message;
  } finally {
    select.disabled = byId("save-osint-key").disabled = false;
    byId("remove-osint-key").disabled = !profile.has_key;
  }
}

function aiProfile(id = aiSettings?.active) {
  return aiSettings?.providers?.find((item) => item.id === id);
}

function showAIProfile() {
  const profile = aiProfile(byId("ai-provider").value);
  if (!profile) return;
  const custom = profile.id === "custom";
  byId("custom-endpoint").hidden = !custom;
  byId("ai-base-url").disabled = !custom;
  byId("ai-base-url").required = custom;
  byId("ai-base-url").value = custom ? profile.base_url : "";
  byId("ai-endpoint").textContent = custom ? "" : profile.base_url;
  byId("ai-model").value = profile.model;
  byId("ai-key").value = "";
  byId("ai-key-state").textContent = profile.has_key
    ? "Ключ сохранён. Оставьте поле пустым, чтобы его сохранить."
    : "Для запросов нужен ключ провайдера.";
  byId("remove-ai-key").disabled = !profile.has_key;
  byId("test-ai").disabled = profile.id !== aiSettings?.active || !profile.has_key || !profile.model;
}

function clearChat() {
  chatHistory = [];
  byId("chat-log").replaceChildren();
  byId("chat-status").textContent = "";
  updateChatState();
}

async function updateAIProfile(remove) {
  const selectedProvider = byId("ai-provider");
  const profile = aiProfile(selectedProvider.value);
  if (!profile) return;
  const payload = {
    provider: profile.id,
    model: byId("ai-model").value.trim(),
    base_url: byId("ai-base-url").value.trim(),
  };
  const key = byId("ai-key").value.trim();
  if (remove) payload.remove_key = true;
  else if (key) payload.key = key;
  const status = byId("ai-status");
  const controls = [selectedProvider, byId("save-ai"), byId("test-ai"), byId("remove-ai-key")];
  controls.forEach((control) => { control.disabled = true; });
  try {
    const old = aiProfile();
    aiSettings = await api("/api/settings/ai", payload);
    const current = aiProfile();
    if (old?.id !== aiSettings.active || old?.base_url !== current?.base_url) clearChat();
    updateChatState();
    status.textContent = remove ? "Ключ удалён." : "Настройки сохранены. Провайдер выбран для чата.";
    showAIProfile();
  } catch (error) {
    status.textContent = error.message;
  } finally {
    selectedProvider.disabled = byId("save-ai").disabled = false;
    const stored = aiProfile(selectedProvider.value);
    byId("remove-ai-key").disabled = !stored?.has_key;
    byId("test-ai").disabled = !stored || stored.id !== aiSettings?.active || !stored.has_key || !stored.model;
  }
}

byId("key-service").addEventListener("change", () => {
  byId("key-status").textContent = "";
  showKeyProfile();
});
byId("key-form").addEventListener("submit", (event) => {
  event.preventDefault();
  void updateOSINTKey(false);
});
byId("remove-osint-key").addEventListener("click", () => { void updateOSINTKey(true); });
byId("ai-provider").addEventListener("change", () => {
  byId("ai-status").textContent = "";
  showAIProfile();
});
byId("ai-form").addEventListener("submit", (event) => {
  event.preventDefault();
  void updateAIProfile(false);
});
byId("remove-ai-key").addEventListener("click", () => { void updateAIProfile(true); });
byId("test-ai").addEventListener("click", async () => {
  const profile = aiProfile();
  if (!profile) return;
  const button = byId("test-ai");
  const status = byId("ai-status");
  button.disabled = byId("ai-provider").disabled = byId("save-ai").disabled = byId("remove-ai-key").disabled = true;
  status.textContent = "Проверяем сохранённое подключение…";
  try {
    await api("/api/ai/test", {
      provider: profile.id, base_url: profile.base_url, message: "Коротко ответь, что подключение работает.",
    });
    status.textContent = "Провайдер ответил. Подключение работает.";
  } catch (error) {
    status.textContent = error.message;
  } finally {
    byId("ai-provider").disabled = byId("save-ai").disabled = false;
    button.disabled = false;
    byId("remove-ai-key").disabled = !profile.has_key;
  }
});

function updateChatState() {
  const profile = aiProfile();
  const ready = Boolean(profile?.has_key && profile.model && profile.base_url);
  byId("chat-message").disabled = !ready;
  byId("chat-message").readOnly = chatPending;
  byId("chat-form").hidden = !ready;
  byId("chat-setup").hidden = ready;
  byId("send-chat").disabled = !ready || chatPending;
  byId("clear-chat").disabled = chatPending || !byId("chat-log").children.length;
  byId("chat-provider").textContent = ready
    ? `${profile.name} · ${profile.model} · ${profile.base_url}`
    : "Для чата нужны модель и ключ провайдера.";
}

function showChat(on) {
  byId("search-view").hidden = on;
  byId("chat-view").hidden = !on;
  byId("open-chat").setAttribute("aria-pressed", String(on));
  byId("open-search").setAttribute("aria-pressed", String(!on));
  if (on) updateChatState();
  document.querySelector(`${on ? "#chat-view" : "#search-view"} .page-title`).focus();
}

function addList(parent, heading, values) {
  if (!values.length) return;
  addText(parent, "h4", heading);
  const list = addText(parent, "ul", "");
  for (const value of values) addText(list, "li", value);
}

function addMessage(role, label) {
  const node = document.createElement("article");
  node.className = `chat-message ${role}`;
  addText(node, "h3", label);
  const body = addText(node, "div", "");
  body.className = "message-body";
  byId("chat-log").append(node);
  return body;
}

function addSearchLinks(parent, title, links) {
  if (!links.length) return;
  addText(parent, "h4", title);
  const list = addText(parent, "ul", "");
  for (const source of links) {
    if (!/^https?:\/\//i.test(source.url)) continue;
    const link = addText(addText(list, "li", ""), "a", source.title);
    link.href = source.url;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
  }
}

function renderChatAnswer(profile, data) {
  const message = addMessage("assistant", profile.name);
  if (data.reply) {
    addText(message, "p", data.reply.summary);
    addList(message, "Что найдено", data.reply.findings);
    addList(message, "Что важно учесть", data.reply.limits);
  } else {
    addText(message, "p", data.provider_error);
  }
  if (data.report) {
    const { name, phone, checks, mentions, matches, links, queries } = data.report;
    addText(message, "h4", name ? `Публичные упоминания · ${name}` : `Проверка LOsint · ${phone}`);
    if (mentions) addText(message, "p", mentions);
    addSearchLinks(message, "Ссылки из выдачи", matches);
    addSearchLinks(message, "Открыть поиск вручную", links);
    if (queries?.length) {
      const search = addText(message, "details", "");
      search.className = "source-group";
      addText(search, "summary", `Поисковые запросы · ${queries.length}`);
      for (const query of queries) addText(search, "p", query);
    }
    if (checks.length) {
      const sources = addText(message, "details", "");
      sources.className = "source-group";
      sources.open = !data.reply;
      addText(sources, "summary", `Данные источников · ${checks.length}`);
      sources.append(...checks.map(resultDetails));
    }
  }
  return message.parentElement;
}

byId("open-search").addEventListener("click", () => showChat(false));
byId("open-chat").addEventListener("click", () => showChat(true));
byId("clear-chat").addEventListener("click", clearChat);
byId("chat-message").addEventListener("keydown", (event) => {
  if (event.key === "Enter" && event.ctrlKey && !byId("send-chat").disabled) {
    event.preventDefault();
    byId("chat-form").requestSubmit();
  }
});
byId("chat-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const input = byId("chat-message");
  const profile = aiProfile();
  const message = input.value.trim();
  if (!profile || !message || byId("send-chat").disabled) return;
  const userMessage = addMessage("user", "Вы");
  addText(userMessage, "p", message);
  input.value = "";
  chatPending = true;
  updateChatState();
  const status = byId("chat-status");
  status.textContent = "Готовим ответ…";
  try {
    const data = await api("/api/ai/chat", {
      message, history: chatHistory, provider: profile.id, base_url: profile.base_url,
    });
    const active = aiProfile();
    if (!active || active.id !== profile.id || active.base_url !== profile.base_url) return;
    const result = renderChatAnswer(profile, data);
    if (data.reply) {
      const context = [data.reply.summary, ...data.reply.findings, ...data.reply.limits].join("\n");
      chatHistory = [
        ...chatHistory, { role: "user", content: message.slice(0, 1200) },
        { role: "assistant", content: context.slice(0, 1200) },
      ].slice(-4);
    }
    result.scrollIntoView({ block: "nearest" });
    status.textContent = "";
  } catch (error) {
    userMessage.parentElement.remove();
    const active = aiProfile();
    if (active && active.id === profile.id && active.base_url === profile.base_url) {
      status.textContent = error.message;
      if (!input.value) input.value = message;
    }
  } finally {
    chatPending = false;
    updateChatState();
    if (!byId("chat-view").hidden && !settingsDialog.open) input.focus({ preventScroll: true });
  }
});

async function initialize() {
  try {
    const data = await api("/api/settings");
    exportDirectory = data.export_directory;
    progressEnabled = Boolean(data.show_search_progress);
    osintKeys = data.api_keys;
    aiSettings = data.ai;
    queryTypes = data.query_types || [];
    selectOptions(byId("key-service"), osintKeys, (item) => `${item.name} · ${item.category}`);
    selectOptions(byId("ai-provider"), aiSettings.providers, (item) => item.name);
    selectOptions(byId("dorks-preset"), data.dork_presets || [], (item) => `${item.id}. ${item.title}`);
    updateChatState();

    const categories = byId("categories");
    categories.replaceChildren();
    for (const mode of data.modes || []) {
      const button = document.createElement("button");
      button.className = "category";
      button.type = "button";
      button.textContent = mode.title;
      button.setAttribute("aria-pressed", "false");
      button.addEventListener("click", () => selectMode(mode, button));
      categories.append(button);
    }
    if (data.modes?.length && categories.firstElementChild) {
      selectMode(data.modes[0], categories.firstElementChild);
    }
    openSettings.disabled = byId("open-chat").disabled = searchButton.disabled = target.disabled = false;
  } catch (error) {
    searchStatus.textContent = error.message;
  }
}

void initialize();
