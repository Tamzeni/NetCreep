"use strict";

const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const el = (tag, className, text) => {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text; // never innerHTML: names come from the network
  return node;
};

// Units, counted in thousands
const scaled = (value, units, per = "") => {
  let i = 0;
  while (value >= 1000 && i < units.length - 1) { value /= 1000; i++; }
  return `${i === 0 || value >= 100 ? Math.round(value) : +value.toFixed(1)} ${units[i]}${per}`;
};
const bytes = (value) => scaled(value, ["B", "kB", "MB", "GB", "TB"]);
const UNITS = {
  rate: (value) => scaled(value * 8, ["bit", "kbit", "Mbit", "Gbit"], "/s"),
  percent: (value) => `${+value.toFixed(1)} %`,
};

// Times are sent in UTC and shown in this browser's time zone
const localise = (root = document) => $$("time[datetime]", root).forEach((node) => {
  const date = new Date(node.dateTime);
  const today = date.toDateString() === new Date().toDateString();
  node.textContent = date.toLocaleString([], today
    ? { hour: "2-digit", minute: "2-digit", second: "2-digit" }
    : { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
  node.title = date.toLocaleString();
});

// Charts: lines over time, with a crosshair, keyboard reading and a table of the same numbers
const svg = (tag, attributes, className) => {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  if (className) node.setAttribute("class", className);
  return node;
};

const niceStep = (top) => {
  const rough = top / 4, power = 10 ** Math.floor(Math.log10(rough));
  return [1, 2, 2.5, 5, 10].find((m) => m * power >= rough) * power;
};

function drawChart(figure, data) {
  const format = UNITS[figure.dataset.unit];
  const lines = figure.dataset.lines.split(",").map((part, i) => {
    const [key, name] = part.split(":");
    return { name, color: `c${i + 1}`, values: data[key] };
  });
  const long = data.step * data.times.length > 90000;
  const stamp = (seconds, full) => new Date(seconds * 1000).toLocaleString([], full
    ? { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }
    : long ? { month: "short", day: "numeric" } : { hour: "2-digit", minute: "2-digit" });

  const plot = figure.querySelector(".plot");
  const width = plot.clientWidth, height = plot.clientHeight;
  const known = lines.flatMap((line) => line.values).filter((v) => v !== null);
  const factor = figure.dataset.unit === "rate" ? 8 : 1; // so that ticks are round in bits
  let top = Math.max(...known, 0) * factor || 1;
  const tick = figure.dataset.unit === "percent" ? 25 : niceStep(top);
  top = figure.dataset.unit === "percent" ? 100 : Math.ceil(top / tick) * tick;
  const box = { left: 68, right: width - 14, top: 8, bottom: height - 24 };
  const x = (i) => box.left + (i / Math.max(data.times.length - 1, 1)) * (box.right - box.left);
  const y = (v) => box.bottom - ((v * factor) / top) * (box.bottom - box.top);

  plot.replaceChildren();
  for (let value = 0; value <= top * 1.001; value += tick) {
    const at = y(value / factor);
    plot.append(svg("line", { x1: box.left, x2: box.right, y1: at, y2: at }, value ? "grid" : "base"));
    const label = svg("text", { x: box.left - 8, y: at + 4, "text-anchor": "end" });
    label.textContent = format(value / factor);
    plot.append(label);
  }
  const every = Math.ceil(data.times.length / Math.max(2, Math.floor(width / 130)));
  data.times.forEach((time, i) => {
    if (i % every || x(i) > box.right - 24) return;
    const label = svg("text", { x: x(i), y: height - 6, "text-anchor": i ? "middle" : "start" });
    label.textContent = stamp(time);
    plot.append(label);
  });

  if (!known.length) {
    const label = svg("text", { x: (box.left + box.right) / 2, y: height / 2, "text-anchor": "middle" });
    label.textContent = "Nothing recorded in this time yet";
    plot.append(label);
  }
  for (const line of lines) {
    let path = "", start = null;
    line.values.forEach((value, i) => {
      if (value === null) { start = null; return; }
      path += `${start === null ? "M" : "L"}${x(i).toFixed(1)} ${y(value).toFixed(1)}`;
      start ??= i;
    });
    if (lines.length === 1 && known.length === line.values.length) {
      plot.append(svg("path", { d: `${path}L${box.right} ${box.bottom}L${box.left} ${box.bottom}Z` }, `wash ${line.color}`));
    }
    plot.append(svg("path", { d: path }, `stroke ${line.color}`));
  }

  // Legend, for two lines or more
  const legend = figure.querySelector(".legend");
  legend.replaceChildren(...(lines.length > 1 ? lines.map((l) => el("span", `key ${l.color}`, l.name)) : []));

  // Table
  const table = el("table"), head = table.createTHead().insertRow();
  head.append(el("th", "", "Time"), ...lines.map((l) => el("th", "num", l.name)));
  const body = table.createTBody();
  for (let i = data.times.length - 1; i >= 0; i--) {
    const row = body.insertRow();
    row.append(el("td", "nowrap", stamp(data.times[i], true)));
    row.append(...lines.map((l) => el("td", "num", l.values[i] === null ? "-" : format(l.values[i]))));
  }
  figure.querySelector("details .scroll").replaceChildren(table);

  // Crosshair and readout
  const cross = svg("g", { visibility: "hidden" });
  const tip = figure.querySelector(".tip");
  plot.append(cross);
  let at = data.times.length - 1;
  const show = (i) => {
    at = Math.min(Math.max(i, 0), data.times.length - 1);
    cross.replaceChildren(svg("line", { x1: x(at), x2: x(at), y1: box.top, y2: box.bottom }, "cross"));
    tip.replaceChildren(el("div", "muted", stamp(data.times[at], true)));
    for (const line of lines) {
      const value = line.values[at];
      if (value !== null) cross.append(svg("circle", { cx: x(at), cy: y(value), r: 5 }, line.color));
      const row = el("div");
      row.append(el("b", "", value === null ? "-" : format(value)), el("span", `key ${line.color}`, line.name));
      tip.append(row);
    }
    cross.setAttribute("visibility", "visible");
    tip.hidden = false;
    const left = x(at) + 14 + tip.offsetWidth > width ? x(at) - tip.offsetWidth - 14 : x(at) + 14;
    tip.style.left = `${Math.max(left, 0)}px`;
    tip.style.top = `${plot.offsetTop + 12}px`;
  };
  const hide = () => { cross.setAttribute("visibility", "hidden"); tip.hidden = true; };
  plot.onpointermove = (event) => {
    const part = (event.clientX - plot.getBoundingClientRect().left - box.left) / (box.right - box.left);
    show(Math.round(part * (data.times.length - 1)));
  };
  plot.onpointerleave = plot.onblur = hide;
  plot.onfocus = () => show(at);
  plot.onkeydown = (event) => {
    const move = { ArrowLeft: -1, ArrowRight: 1, Home: -Infinity, End: Infinity }[event.key];
    if (!move) return;
    event.preventDefault();
    show(at + move);
  };
}

const getJson = async (url) => {
  const response = await fetch(url, { headers: { Accept: "application/json" } });
  if (response.redirected) location.reload(); // signed out meanwhile
  if (!response.ok) throw new Error(response.status);
  return response.json();
};

const chartData = new Map();
async function loadCharts() {
  const figures = $$(".chart");
  for (const source of new Set(figures.map((f) => f.dataset.src))) {
    try { chartData.set(source, await getJson(source)); } catch { continue; } // keep the last drawing
    figures.filter((f) => f.dataset.src === source).forEach((f) => drawChart(f, chartData.get(source)));
  }
}

// What is happening now
let newest = 0;
function showPackets(body, packets) {
  body.replaceChildren(...packets.map((p) => {
    const row = el("tr", newest && p.id > newest ? "fresh" : "");
    const time = el("time");
    time.dateTime = p.time;
    const cell = el("td", "nowrap");
    cell.append(time);
    const kind = el("td", "nowrap");
    kind.append(el("span", "tag", p.protocol), ` ${p.service}`);
    row.append(cell, kind, el("td", "break", p.source), el("td", "break", p.destination), el("td", "num", bytes(p.size)));
    return row;
  }));
  newest = packets[0]?.id ?? 0;
  localise(body);
}

async function refresh() {
  if (document.hidden) return;
  let data;
  try { data = await getJson("/api/live/"); } catch { return; }
  const count = document.querySelector("[data-alerts]");
  count.textContent = data.open_alerts;
  count.hidden = !data.open_alerts;
  const state = document.querySelector(".state");
  const word = !data.running ? "off" : data.error ? "off" : data.capturing.length ? "on" : "paused";
  state.dataset.state = word;
  state.textContent = !data.running ? "Agent is not running" : data.error ? "Not capturing"
    : word === "on" ? `Capturing on ${data.capturing.join(", ")}` : "Capture paused";
  const error = document.querySelector("[data-error]");
  error.textContent = data.error;
  error.hidden = !data.error;
  document.querySelector("[data-stopped]").hidden = data.running;
  const show = { download: UNITS.rate, upload: UNITS.rate, packets: Math.round, cpu: UNITS.percent, memory: UNITS.percent, disk: UNITS.percent };
  $$("[data-live]").forEach((node) => {
    const value = data.live[node.dataset.live];
    node.textContent = value === undefined ? "-" : show[node.dataset.live](value);
  });
  const dropped = document.querySelector("[data-dropped]");
  if (dropped) {
    dropped.hidden = !data.live.dropped;
    dropped.textContent = `${data.live.dropped} missed: more than this machine can follow`;
  }
  const body = document.querySelector("[data-packets]");
  if (body && data.packets.length) showPackets(body, data.packets);
}

// Small things
document.querySelector("[data-theme-toggle]")?.addEventListener("click", () => {
  const root = document.documentElement;
  const chosen = root.dataset.theme; // the accounts pages store "auto" under the same name
  const dark = chosen === "dark" || (chosen !== "light" && matchMedia("(prefers-color-scheme: dark)").matches);
  root.dataset.theme = dark ? "light" : "dark";
  localStorage.setItem("theme", root.dataset.theme);
});
$$("details[data-keep]").forEach((panel) => {
  const key = `panel-${panel.dataset.keep}`;
  if (localStorage.getItem(key) === "closed") panel.open = false;
  panel.addEventListener("toggle", () => localStorage.setItem(key, panel.open ? "open" : "closed"));
});
$$("form[data-confirm]").forEach((form) => form.addEventListener("submit", (event) => {
  if (!confirm(form.dataset.confirm)) event.preventDefault();
}));

localise();
if (document.querySelector(".shell")) {
  refresh();
  setInterval(refresh, 3000);
  loadCharts();
  setInterval(() => document.hidden || loadCharts(), 60000);
  let waiting;
  addEventListener("resize", () => {
    clearTimeout(waiting);
    waiting = setTimeout(() => $$(".chart").forEach((f) => chartData.has(f.dataset.src) && drawChart(f, chartData.get(f.dataset.src))), 150);
  });
}
