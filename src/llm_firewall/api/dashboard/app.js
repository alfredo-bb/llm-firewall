"use strict";
// Security dashboard for llm-firewall. No framework and no external files, so it runs behind
// a strict Content-Security-Policy. Data is only ever inserted with textContent, never
// innerHTML: values come from the network and must not become markup.

const OUTCOMES = ["allowed", "masked", "input_blocked", "output_blocked", "tool_blocked", "error"];
const LABELS = { allowed: "Allowed", masked: "Masked", input_blocked: "Blocked (input)",
                 output_blocked: "Blocked (output)", tool_blocked: "Blocked (tool)", error: "Error" };
const BLOCKS = ["input_blocked", "output_blocked", "tool_blocked"];
const blockedIn = (counts) => BLOCKS.reduce((n, k) => n + (counts[k] ?? 0), 0);
const REFRESH_MS = 5000;
const KEY = "llm-firewall-admin-key";
const $ = (id) => document.getElementById(id);

let timer = null;

// --- tiny DOM helpers ------------------------------------------------------------------------

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") node.className = v;
    else if (k === "style") Object.assign(node.style, v);
    else node.setAttribute(k, v);
  }
  for (const child of children) {
    if (child == null) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function svg(tag, attrs = {}) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  return node;
}

const color = (outcome) => `var(--${outcome})`;
const fmt = (n) => (n ?? 0).toLocaleString();
// Small amounts keep more decimals: a day of a cheap model can cost $0.0042.
const usd = (n) => "$" + (n ?? 0).toLocaleString(undefined,
  { minimumFractionDigits: 2, maximumFractionDigits: n && n < 0.1 ? 4 : 2 });
const ms = (n) => (n == null ? "–" : `${n < 10 ? n.toFixed(1) : Math.round(n)} ms`);
const pct = (part, total) => (total ? Math.round((100 * part) / total) + "%" : "–");

function kpi(label, value, sub) {
  return el("div", { class: "kpi" }, el("div", { class: "label" }, label),
            el("div", { class: "value" }, value), sub ? el("div", { class: "sub" }, sub) : null);
}

function badge(outcome) {
  return el("span", { class: "badge", style: { background: color(outcome) } }, LABELS[outcome] ?? outcome);
}

function fillRows(table, rows, empty) {
  const body = $(table).querySelector("tbody");
  body.replaceChildren(...(rows.length ? rows :
    [el("tr", {}, el("td", { colspan: "9", class: "empty" }, empty))]));
}

function bars(container, counts, empty) {
  const entries = Object.entries(counts);
  const max = Math.max(1, ...entries.map(([, n]) => n));
  $(container).replaceChildren(...(entries.length ? entries.map(([name, n]) =>
    el("div", { class: "bar-row" }, el("span", {}, name),
       el("div", { class: "bar-track" }, el("div", { class: "bar-fill", style: { width: (100 * n / max) + "%" } })),
       el("span", { class: "n" }, fmt(n)))) : [el("div", { class: "empty" }, empty)]));
}

function legend(container, outcomes) {
  $(container).replaceChildren(...outcomes.map((o) =>
    el("li", {}, el("span", { class: "swatch", style: { background: color(o) } }), LABELS[o])));
}

// --- API ---------------------------------------------------------------------------------------

async function api(path) {
  const response = await fetch(path, { headers: { "X-API-Key": sessionStorage.getItem(KEY) ?? "" } });
  if (response.status === 401 || response.status === 403) {
    const body = await response.json().catch(() => ({}));
    logout(body.title ?? "Not allowed");
    throw new Error("auth");
  }
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    const error = new Error(body.title ?? `HTTP ${response.status}`);
    error.status = response.status;
    throw error;
  }
  return response.json();
}

function setStatus(ok, text) {
  $("dot").className = "dot " + (ok ? "ok" : "bad");
  $("status-text").textContent = text;
}

// --- live tab ------------------------------------------------------------------------------------

function uptime(seconds) {
  const h = Math.floor(seconds / 3600), m = Math.floor((seconds % 3600) / 60);
  return h ? `${h} h ${m} min` : `${m} min`;
}

function renderLive(s) {
  const o = s.outcomes, total = s.requests;
  const blocked = blockedIn(o);
  $("live-kpis").replaceChildren(
    kpi("Requests", fmt(total), `since ${new Date(s.started_at).toLocaleTimeString()}`),
    kpi("Blocked", fmt(blocked), `${pct(blocked, total)} of requests`),
    kpi("Masked", fmt(o.masked), `${pct(o.masked, total)} of requests`),
    kpi("Errors", fmt(o.error), `${pct(o.error, total)} of requests`),
    kpi("Tokens", fmt(s.tokens.input + s.tokens.output), `${fmt(s.tokens.input)} in · ${fmt(s.tokens.output)} out`),
    kpi("Latency p50", ms(s.latency_ms.p50), s.latency_ms.p95 == null ? "" : `p95 ${ms(s.latency_ms.p95)}`),
  );

  $("outcome-bar").replaceChildren(...OUTCOMES.filter((k) => o[k]).map((k) =>
    el("span", { title: `${LABELS[k]}: ${o[k]}`, style: { width: (100 * o[k] / total) + "%", background: color(k) } })));
  $("outcome-legend").replaceChildren(...OUTCOMES.map((k) =>
    el("li", {}, el("span", { class: "swatch", style: { background: color(k) } }), `${LABELS[k]} ${fmt(o[k])}`)));

  bars("entities", s.entities, "No personal data found yet.");
  bars("rules", s.rules, "No injection rule triggered yet.");
  bars("tools", s.tool_denials, "No tool call denied yet.");

  fillRows("clients", Object.entries(s.clients).map(([name, c]) => el("tr", {},
    el("td", {}, name), el("td", { class: "num" }, fmt(c.requests)), el("td", { class: "num" }, fmt(c.blocked)),
    el("td", { class: "num" }, fmt(c.errors)), el("td", { class: "num" }, fmt(c.input_tokens + c.output_tokens)))),
    "No requests yet.");

  $("alerts").replaceChildren(...(s.alerts.length ? s.alerts.map((a) => el("li", {},
    el("strong", {}, `${a.client_id}: ${a.blocks} blocks`), ` in ${Math.round(a.window_s / 60)} min · `,
    el("span", { class: "muted" }, new Date(a.time).toLocaleTimeString()))) :
    [el("li", { class: "empty", style: { borderLeft: "0", background: "none", padding: "0" } }, "No alerts.")]));

  fillRows("recent", s.recent.map((r) => el("tr", {},
    el("td", { class: "muted" }, new Date(r.time).toLocaleTimeString()), el("td", {}, r.client_id),
    el("td", {}, badge(r.outcome)),
    el("td", {}, Object.entries(r.entities).map(([e, n]) => (n > 1 ? `${e} ×${n}` : e)).join(", ") || "–"),
    el("td", {}, [...r.rule_ids, ...r.tool_denials].join(", ") || "–"),
    el("td", { class: "muted" }, r.model ?? "–"),
    el("td", { class: "num" }, r.latency_ms < 10 ? r.latency_ms.toFixed(1) : Math.round(r.latency_ms)))),
    "No requests yet.");

  setStatus(true, `live · up ${uptime(s.uptime_s)}`);
}

async function refreshLive() {
  try {
    renderLive(await api("/v1/admin/stats"));
  } catch (error) {
    if (error.message !== "auth") setStatus(false, "cannot reach the firewall");
  }
}

// --- history tab ---------------------------------------------------------------------------------

function barChart(container, days, series) {
  // series: [{key, color}], stacked. days: [{date, ...values}]
  const width = 640, height = 220, left = 56, bottom = 22, top = 8;
  const totals = days.map((d) => series.reduce((sum, s) => sum + (s.value(d) || 0), 0));
  const max = Math.max(...totals) || 1;
  const chart = svg("svg", { viewBox: `0 0 ${width} ${height}`, role: "img" });
  const plotH = height - bottom - top, step = (width - left) / days.length;

  for (const fraction of [0, 0.5, 1]) {
    const y = top + plotH * (1 - fraction);
    chart.append(svg("line", { x1: left, x2: width, y1: y, y2: y, class: "grid-line" }));
    const label = svg("text", { x: left - 6, y: y + 4, "text-anchor": "end" });
    label.textContent = series.axis(max * fraction);
    chart.append(label);
  }
  days.forEach((d, i) => {
    let y = top + plotH;
    for (const s of series) {
      const value = s.value(d) || 0;
      if (!value) continue;
      const h = (plotH * value) / max;
      y -= h;
      const rect = svg("rect", { x: left + i * step + step * 0.15, y, width: step * 0.7, height: h, rx: 2, fill: s.color });
      const tip = svg("title"); tip.textContent = `${d.date} · ${s.label}: ${series.format(value)}`;
      rect.append(tip); chart.append(rect);
    }
    const every = Math.ceil(days.length / 8);
    if (i % every === 0) {
      const t = svg("text", { x: left + i * step + step / 2, y: height - 6, "text-anchor": "middle" });
      t.textContent = d.date.slice(5);
      chart.append(t);
    }
  });
  $(container).replaceChildren(chart);
}

function renderHistory(h) {
  const requests = h.daily.reduce((n, d) => n + Object.values(d.outcomes).reduce((a, b) => a + b, 0), 0);
  const blocked = h.daily.reduce((n, d) => n + blockedIn(d.outcomes), 0);
  const tokensIn = h.daily.reduce((n, d) => n + d.input_tokens, 0);
  const tokensOut = h.daily.reduce((n, d) => n + d.output_tokens, 0);
  $("history-kpis").replaceChildren(
    kpi("Cost", usd(h.total_cost_usd), `${usd(h.total_cost_usd / h.days)} per day on average`),
    kpi("Requests", fmt(requests), `${h.days} days`),
    kpi("Blocked", fmt(blocked), `${pct(blocked, requests)} of requests`),
    kpi("Tokens", fmt(tokensIn + tokensOut), `${fmt(tokensIn)} in · ${fmt(tokensOut)} out`),
  );

  const cost = [{ label: "Cost", color: "var(--accent)", value: (d) => d.cost_usd }];
  cost.format = (v) => usd(v);
  cost.axis = (v) => "$" + v.toFixed(v && v < 0.1 ? 3 : 2);
  barChart("cost-chart", h.daily, cost);

  const outcomes = OUTCOMES.map((o) => ({ label: LABELS[o], color: color(o), value: (d) => d.outcomes[o] }));
  outcomes.format = (v) => fmt(Math.round(v));
  outcomes.axis = outcomes.format;
  barChart("outcome-chart", h.daily, outcomes);
  legend("history-legend", OUTCOMES);

  const row = (name, r) => el("tr", {}, el("td", {}, name), el("td", { class: "num" }, usd(r.cost_usd)),
    el("td", { class: "num" }, fmt(r.input_tokens)), el("td", { class: "num" }, fmt(r.output_tokens)));
  fillRows("by-model", h.by_model.map((r) => row(r.model, r)), "No LLM calls in this period.");
  fillRows("by-client", h.by_client.map((r) => row(r.client, r)), "No clients configured.");
  $("history-note").textContent = `Updated ${new Date(h.to).toLocaleString()} · cached for a minute`;
}

async function refreshHistory() {
  $("history-error").hidden = true;
  try {
    const data = await api(`/v1/admin/history?days=${$("days").value}`);
    $("history-off").hidden = true; $("history-on").hidden = false;
    renderHistory(data);
  } catch (error) {
    if (error.message === "auth") return;
    $("history-on").hidden = true;
    if (error.status === 503) { $("history-off").hidden = false; return; }
    $("history-error").textContent = `Could not load history: ${error.message}`;
    $("history-error").hidden = false;
  }
}

// --- navigation and login ------------------------------------------------------------------------

function showTab(name) {
  for (const button of document.querySelectorAll(".tabs button")) {
    button.setAttribute("aria-selected", String(button.dataset.tab === name));
  }
  $("tab-live").hidden = name !== "live";
  $("tab-history").hidden = name !== "history";
  if (name === "history") refreshHistory();
}

function start() {
  $("login").hidden = true; $("app").hidden = false;
  refreshLive();
  clearInterval(timer);
  timer = setInterval(() => { if (!document.hidden) refreshLive(); }, REFRESH_MS);
}

function logout(message) {
  clearInterval(timer);
  sessionStorage.removeItem(KEY);
  $("app").hidden = true; $("login").hidden = false;
  $("login-error").textContent = message ?? "";
  $("login-error").hidden = !message;
  $("key").value = "";
  $("key").focus();
}

document.addEventListener("DOMContentLoaded", () => {
  $("login-form").addEventListener("submit", (event) => {
    event.preventDefault();
    sessionStorage.setItem(KEY, $("key").value);
    start();
  });
  $("logout").addEventListener("click", () => logout());
  for (const button of document.querySelectorAll(".tabs button")) {
    button.addEventListener("click", () => showTab(button.dataset.tab));
  }
  $("days").addEventListener("change", refreshHistory);
  if (sessionStorage.getItem(KEY)) start(); else logout();
});
