// clewless dashboard. Every value shown comes from attacker-controlled
// requests: build DOM nodes and set textContent only, never innerHTML.
"use strict";

const $ = (id) => document.getElementById(id);

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
}

function hue(id) { return parseInt(String(id).slice(0, 6), 16) % 360 || 0; }

function who(id, ip) {
  const s = el("span", "who");
  const d = el("span", "dot");
  d.style.background = "hsl(" + hue(id) + ",65%,55%)"; // CSSOM: allowed by the CSP
  s.append(d, el("span", "mono", String(id).slice(0, 6)));
  if (ip) s.append(el("span", "dim", " " + ip));
  return s;
}

function hms(ms) {
  const t = Math.round(ms / 1000), h = Math.floor(t / 3600), m = Math.floor((t % 3600) / 60), s = t % 60;
  return h + ":" + String(m).padStart(2, "0") + ":" + String(s).padStart(2, "0");
}

function bytes(n) {
  const u = ["B", "KB", "MB", "GB"]; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i ? n.toFixed(1) : n) + " " + u[i];
}

function ago(ts, now) {
  if (!ts || ts.startsWith("0001")) return "never";
  const s = Math.max(0, (Date.parse(now) - Date.parse(ts)) / 1000);
  if (s < 60) return Math.round(s) + "s ago";
  if (s < 3600) return Math.round(s / 60) + "m ago";
  if (s < 86400) return (s / 3600).toFixed(1) + "h ago";
  return (s / 86400).toFixed(1) + "d ago";
}

function clock(ts) { return new Date(ts).toLocaleTimeString(); }

function pct(a, b) { return b ? Math.round((100 * a) / b) + "%" : "0%"; }

function renderCounters(list) {
  const root = $("counters");
  root.replaceChildren();
  for (const c of list) {
    const card = el("div", "card");
    card.append(el("h3", null, c.name));
    const top = el("div", "row");
    top.append(el("span", "big", c.requests.toLocaleString()), el("span", "dim", (c.clients_capped ? "≥" : "") + c.clients + " clients"));
    card.append(top);
    const bar = el("div", "bar");
    for (const [k, v] of [["real", c.real], ["lure", c.lure], ["decoy", c.decoy]]) {
      const s = el("span");
      s.style.width = (c.requests ? (100 * v) / c.requests : 0) + "%";
      s.style.background = "var(--" + k + ")";
      bar.append(s);
    }
    card.append(bar);
    const split = el("div", "row mono");
    split.append(el("span", null, "real " + c.real + " · " + pct(c.real, c.requests)),
      el("span", null, "lure " + c.lure + " · " + pct(c.lure, c.requests)),
      el("span", null, "decoy " + c.decoy + " · " + pct(c.decoy, c.requests)));
    card.append(split);
    const waste = el("div", "row");
    waste.append(el("span", null, "time on decoys " + hms(c.decoy_ms)), el("span", "dim", bytes(c.decoy_bytes) + " served"));
    card.append(waste);
    root.append(card);
  }
}

const COLD_TILES = 12; // unvisited tiles shown per kind; scaled decoy sets have hundreds

function renderMap(entries, now) {
  const root = $("map");
  root.replaceChildren();
  const kinds = new Map();
  for (const e of entries) {
    if (!kinds.has(e.kind)) kinds.set(e.kind, []);
    kinds.get(e.kind).push(e);
  }
  let visited = 0;
  for (const [kind, list] of kinds) {
    const box = el("div", "kind");
    const hits = list.reduce((n, e) => n + e.hits, 0);
    box.append(el("h4", null, (kind || "(no kind)") + " · " + hits + " hits"));
    const tiles = el("div", "tiles");
    let cold = 0; // unvisited tiles past COLD_TILES collapse into a count
    for (const e of list) {
      if (e.hits) visited++;
      else if (++cold > COLD_TILES) continue;
      const t = el("div", "tile" + (e.hits ? "" : " cold"));
      const p = el("div", "path");
      p.append(el("span", "method", e.method), el("span", null, e.path));
      t.append(p, el("div", "sum", e.summary));
      const st = el("div", "stats");
      st.append(el("span", null, e.hits + " hits"), el("span", "dim", ago(e.last, now)));
      t.append(st);
      tiles.append(t);
    }
    if (cold > COLD_TILES) tiles.append(el("div", "tile cold", "+" + (cold - COLD_TILES) + " more unvisited"));
    box.append(tiles);
    root.append(box);
  }
  $("map-sum").textContent = visited + " / " + entries.length + " visited";
}

function cell(tr, content, cls) {
  const td = el("td", cls);
  if (content instanceof Node) td.append(content); else td.textContent = content === undefined ? "" : String(content);
  tr.append(td);
  return td;
}

function renderFeed(events) {
  const shown = new Set([...document.querySelectorAll("#classes input:checked")].map((i) => i.value));
  const body = $("feed").tBodies[0];
  body.replaceChildren();
  for (const e of events) {
    if (!shown.has(e.class)) continue;
    const tr = el("tr", e.class);
    cell(tr, clock(e.ts));
    cell(tr, e.listener);
    cell(tr, who(e.client));
    cell(tr, e.class + (e.kind ? " · " + e.kind : ""), "cls");
    cell(tr, e.status);
    cell(tr, e.method + " " + e.path + (e.query ? "?" + e.query : ""));
    cell(tr, Math.round(e.ms));
    body.append(tr);
  }
}

function renderTrails(clients, now) {
  const body = $("trails").tBodies[0];
  body.replaceChildren();
  for (const c of clients) {
    if (!c.decoy) continue;
    const tr = el("tr");
    const w = el("div");
    w.append(who(c.id, c.ip), el("div", "ua", c.ua || "(no user-agent)"));
    w.lastChild.title = c.ua;
    cell(tr, w);
    cell(tr, ago(c.first, now));
    cell(tr, c.real + " / " + c.lure + " / " + c.decoy);
    cell(tr, hms(c.decoy_ms));
    const p = el("div", "pebbles");
    if (c.dropped) p.append(el("span", "dim", "…" + c.dropped + " earlier"));
    c.pebbles.forEach((pb, i) => {
      if (i || c.dropped) p.append(el("span", "arrow", "›"));
      const s = el("span", "pebble", pb.label);
      s.title = pb.kind;
      if (pb.count > 1) s.append(el("b", null, "×" + pb.count));
      p.append(s);
    });
    cell(tr, p);
    body.append(tr);
  }
}

function renderCaptures(caps, now) {
  const body = $("captures").tBodies[0];
  body.replaceChildren();
  for (const c of caps) {
    const tr = el("tr");
    cell(tr, ago(c.last, now));
    cell(tr, c.type);
    cell(tr, c.value);
    cell(tr, c.client ? who(c.client, c.ip) : "");
    cell(tr, c.request ? "#" + c.request : "");
    cell(tr, c.count);
    cell(tr, c.note || "");
    body.append(tr);
  }
}

let last = null;

async function poll() {
  try {
    const r = await fetch("/api/state", { cache: "no-store" });
    if (!r.ok) throw new Error(r.status);
    last = await r.json();
    render();
    $("status").textContent = "live · updated " + clock(last.now) + (last.dropped ? " · " + last.dropped + " records dropped" : "");
  } catch (e) {
    $("status").textContent = "disconnected (" + e.message + ")";
  }
  setTimeout(poll, 2000);
}

function render() {
  if (!last) return;
  renderCounters(last.listeners || []);
  renderMap(last.map || [], last.now);
  renderFeed(last.feed || []);
  renderTrails(last.trails || [], last.now);
  renderCaptures(last.captures || [], last.now);
}

document.addEventListener("DOMContentLoaded", () => {
  for (const i of document.querySelectorAll("#classes input")) i.addEventListener("change", () => last && renderFeed(last.feed || []));
  poll();
});
