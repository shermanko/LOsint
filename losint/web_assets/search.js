"use strict";

const byId = (id) => document.getElementById(id);
const token = document.querySelector('meta[name="losint-token"]').content;
const target = byId("target");
const searchButton = byId("search-button");
const searchStatus = byId("search-status");
const report = byId("report");
const saveReport = byId("save-report");
const settingsDialog = byId("settings-dialog");
const openSettings = byId("open-settings");
const directory = byId("directory");
const settingsStatus = byId("settings-status");
const statuses = {
  ok: "Найдено",
  not_found: "Нет данных",
  no_key: "Нужен API-ключ",
  error: "Ошибка",
};

let selected;
let reportId;
let exportDirectory;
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

function selectCategory(tab, button) {
  selected = tab;
  for (const item of byId("categories").children) {
    item.setAttribute("aria-pressed", String(item === button));
  }
  target.placeholder = tab.placeholder;
  target.inputMode = ({ phone: "tel", email: "email", domain: "url" })[tab.key] || "search";
  byId("target-label").textContent = tab.placeholder;
  byId("instruction").textContent = tab.instruction;
}

function formatValue(value) {
  if (typeof value === "object" && value !== null) return JSON.stringify(value, null, 2);
  if (value === null) return "—";
  return String(value);
}

function resultDetails(result) {
  const details = document.createElement("details");
  details.className = "result";
  details.dataset.status = result.status;
  details.open = result.status === "ok" || result.source === "Validation";
  const summary = addText(details, "summary", "");
  addText(summary, "span", result.source).className = "result-source";
  addText(summary, "span", statuses[result.status] || result.status).className = "result-status";
  if (result.error) addText(details, "p", result.error);
  const values = Object.entries(result.data || {});
  if (values.length) {
    addText(details, "pre", values.map(([label, value]) => `${label}: ${formatValue(value)}`).join("\n"));
  }
  return details;
}

function renderReport(tab, query, results) {
  byId("result-title").textContent = `${tab.title} · ${query}`;
  byId("results").replaceChildren(...results.map(resultDetails));
  report.hidden = false;
}

byId("search-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const query = target.value.trim();
  if (!query || searchButton.disabled) return;
  const tab = selected;
  searchButton.disabled = true;
  report.hidden = true;
  reportId = null;
  byId("export-status").textContent = "";
  searchStatus.textContent = "Идёт поиск…";
  try {
    const data = await api("/api/search", { category: tab.key, target: query });
    reportId = data.id;
    renderReport(tab, query, data.results);
    searchStatus.textContent = "";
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
  status.textContent = "Сохраняем JSON…";
  try {
    const data = await api(`/api/reports/${id}/save`, {});
    if (reportId === id) status.textContent = `JSON сохранён в ${data.path}`;
  } catch (error) {
    if (reportId === id) status.textContent = error.message;
  } finally {
    saveReport.disabled = false;
  }
});

function showSettings(section) {
  directory.value = exportDirectory;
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
  settingsStatus.textContent = "Сохраняем настройку…";
  try {
    const data = await api("/api/settings", { export_directory: directory.value });
    directory.value = exportDirectory = data.export_directory;
    settingsStatus.textContent = "Папка сохранена.";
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
  byId("osint-key").value = "";
  byId("key-state").textContent = profile.has_key ? "Ключ сохранён" : "Ключ отсутствует";
  byId("key-link").href = profile.url;
  byId("remove-osint-key").disabled = !profile.has_key;
}

async function updateOSINTKey(remove) {
  const select = byId("key-service");
  const profile = osintKeys.find((item) => item.id === select.value);
  const key = remove ? "" : byId("osint-key").value.trim();
  const status = byId("key-status");
  if (!remove && !key) {
    status.textContent = "Введите новый ключ.";
    byId("osint-key").focus();
    return;
  }
  select.disabled = byId("save-osint-key").disabled = byId("remove-osint-key").disabled = true;
  try {
    const updated = await api("/api/settings/keys", { id: profile.id, key });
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
  return aiSettings?.providers.find((item) => item.id === id);
}

function showAIProfile() {
  const profile = aiProfile(byId("ai-provider").value);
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
  byId("test-ai").disabled = profile.id !== aiSettings.active || !profile.has_key || !profile.model;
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
    if (old.id !== aiSettings.active || old.base_url !== aiProfile().base_url) clearChat();
    updateChatState();
    status.textContent = remove ? "Ключ удалён." : "Настройки сохранены. Провайдер выбран для чата.";
    showAIProfile();
  } catch (error) {
    status.textContent = error.message;
  } finally {
    selectedProvider.disabled = byId("save-ai").disabled = false;
    const stored = aiProfile(selectedProvider.value);
    byId("remove-ai-key").disabled = !stored.has_key;
    byId("test-ai").disabled = stored.id !== aiSettings.active || !stored.has_key || !stored.model;
  }
}

byId("key-service").addEventListener("change", () => {
  byId("key-status").textContent = "";
  showKeyProfile();
});
byId("key-form").addEventListener("submit", (event) => {
  event.preventDefault();
  updateOSINTKey(false);
});
byId("remove-osint-key").addEventListener("click", () => updateOSINTKey(true));
byId("ai-provider").addEventListener("change", () => {
  byId("ai-status").textContent = "";
  showAIProfile();
});
byId("ai-form").addEventListener("submit", (event) => {
  event.preventDefault();
  updateAIProfile(false);
});
byId("remove-ai-key").addEventListener("click", () => updateAIProfile(true));
byId("test-ai").addEventListener("click", async () => {
  const profile = aiProfile();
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

function addText(parent, tag, value) {
  const element = document.createElement(tag);
  element.textContent = value;
  parent.append(element);
  return element;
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
    link.rel = "noreferrer";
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
  if (!message || byId("send-chat").disabled) return;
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
    if (aiProfile().id !== profile.id || aiProfile().base_url !== profile.base_url) return;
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
    if (aiProfile().id === profile.id && aiProfile().base_url === profile.base_url) {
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
    osintKeys = data.api_keys;
    aiSettings = data.ai;
    selectOptions(byId("key-service"), osintKeys, (item) => `${item.name} · ${item.category}`);
    selectOptions(byId("ai-provider"), aiSettings.providers, (item) => item.name);
    updateChatState();
    const categories = byId("categories");
    for (const tab of data.tabs) {
      const button = document.createElement("button");
      button.className = "category";
      button.type = "button";
      button.textContent = tab.title;
      button.setAttribute("aria-pressed", "false");
      button.addEventListener("click", () => selectCategory(tab, button));
      categories.append(button);
    }
    selectCategory(data.tabs[0], categories.firstElementChild);
    openSettings.disabled = byId("open-chat").disabled = searchButton.disabled = target.disabled = false;
  } catch (error) {
    searchStatus.textContent = error.message;
  }
}

initialize();
