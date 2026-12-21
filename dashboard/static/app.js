"use strict";
// Polls /api/state once a second and redraws. No libraries, so it works offline.

const POLL_MS = 1000;
const WINDOW_S = 120;

const ATTACKS = {
  normal: "Normal", portscan: "Port scan", synflood: "SYN flood",
  bruteforce: "Brute force", httpflood: "HTTP flood", manual: "Manual block",
};
// Feature names from the model, in words the audience understands.
const REASONS = {
  unique_ports: "many different ports",
  unanswered_ratio: "connections left unanswered",
  rst_ratio: "many resets",
  syn_ratio: "mostly SYN packets",
  syn_rate: "high SYN rate",
  ack_ratio: "few ACKs",
  new_conn_rate: "many new connections",
  pps: "high packet rate",
  bps: "high byte rate",
  manual: "blocked by hand",
};

let state = null;
let hoverIndex = null;
let busy = false;

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const attackName = (label) => ATTACKS[label] || label || "unknown";
const reasonName = (r) => REASONS[r] || String(r).replace(/_/g, " ");
const clock = (t) => new Date(t * 1000).toLocaleTimeString([], { hour12: false });

function fmtNumber(n) {
  if (n == null) return "–";
  if (n >= 1e6) return (n / 1e6).toFixed(1) + "M";
  if (n >= 1e4) return (n / 1e3).toFixed(1) + "k";
  return Math.round(n).toLocaleString();
}
function fmtBits(bps) {
  if (bps == null) return "–";
  if (bps >= 1e9) return (bps / 1e9).toFixed(2) + " Gb/s";
  if (bps >= 1e6) return (bps / 1e6).toFixed(1) + " Mb/s";
  if (bps >= 1e3) return (bps / 1e3).toFixed(0) + " kb/s";
  return Math.round(bps) + " b/s";
}

// --- talking to the server -------------------------------------------------

async function poll() {
  try {
    const response = await fetch("/api/state", { cache: "no-store" });
    state = await response.json();
    render();
  } catch (error) {
    setStatus(false, "Dashboard server not reachable");
  } finally {
    setTimeout(poll, POLL_MS);
  }
}

async function send(command, okText) {
  if (busy) return;
  busy = true;
  try {
    const response = await fetch("/api/command", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(command),
    });
    const result = await response.json();
    if (!result.ok) throw new Error(result.error || "command failed");
    toast(okText);
  } catch (error) {
    toast(error.message, true);
  } finally {
    busy = false;
  }
}

let toastTimer;
function toast(text, bad = false) {
  const el = $("toast");
  el.textContent = text;
  el.className = "toast" + (bad ? " bad" : "");
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, bad ? 6000 : 2500);
}

// --- drawing ---------------------------------------------------------------

function setStatus(online, text) {
  const el = $("status");
  el.className = "pill " + (online ? "pill-on" : "pill-off");
  el.textContent = text;
}

function render() {
  const s = state;
  setStatus(s.online, s.online ? "Engine running" : (s.history.length ? "Engine stopped" : "Waiting for the engine"));
  $("fake").hidden = !s.fake;

  document.querySelectorAll(".mode button").forEach((b) => {
    b.setAttribute("aria-pressed", String(b.dataset.mode === s.mode));
    b.disabled = !s.online;
  });

  $("k-pps").textContent = s.online ? fmtNumber(s.current.pps) : "–";
  $("k-bps").textContent = s.online ? fmtBits(s.current.bps) : "–";
  $("k-active").textContent = s.online ? fmtNumber(s.current.active_sources) : "–";
  $("k-blocked").textContent = s.blocked.length;
  $("k-blocked").classList.toggle("alarm", s.blocked.length > 0);
  $("k-dropped").textContent = fmtNumber(s.current.dropped_total);
  $("k-totals").textContent = `${s.totals.alerts} / ${s.totals.blocks}`;

  renderBlocked(s);
  renderTimeline(s);
  renderChart(s);
}

function renderBlocked(s) {
  $("blocked-count").textContent = s.blocked.length ? `${s.blocked.length} now` : "";
  if (!s.blocked.length) {
    $("blocked").innerHTML = `<li class="none">Nothing is blocked.</li>`;
    return;
  }
  $("blocked").innerHTML = s.blocked.map((b) => {
    const total = b.seconds || Math.max(b.remaining, 1);
    const left = Math.max(0, Math.min(100, (b.remaining / total) * 100));
    const confidence = b.confidence != null ? ` · ${Math.round(b.confidence * 100)}% sure` : "";
    return `<li>
      <div class="b-top">
        <span class="ip">${esc(b.src)}</span>
        <button type="button" class="small" data-unblock="${esc(b.src)}">Unblock</button>
      </div>
      <div><span class="attack">${esc(attackName(b.label))}</span><span class="meta">${confidence}</span></div>
      <div>${(b.reasons || []).map((r) => `<span class="chip">${esc(reasonName(r))}</span>`).join("")}</div>
      <div class="bar" title="${Math.ceil(b.remaining)} s until it is unblocked"><div style="width:${left}%"></div></div>
      <div class="meta">Unblocked automatically in ${Math.ceil(b.remaining)} s</div>
    </li>`;
  }).join("");
}

function describe(e) {
  const ip = `<span class="ip">${esc(e.src)}</span>`;
  const sure = e.confidence != null ? ` (${Math.round(e.confidence * 100)}% sure)` : "";
  const reasons = (e.reasons || []).length
    ? ` · ${e.reasons.map((r) => `<span class="chip">${esc(reasonName(r))}</span>`).join("")}` : "";
  switch (e.type) {
    case "alert":
      return `${ip} looks like a <b>${esc(attackName(e.label))}</b>${sure}${reasons}`;
    case "block": {
      const after = e.after_alert != null ? `, ${e.after_alert} s after the first alert` : "";
      return `${ip} blocked for ${esc(e.seconds)} s: <b>${esc(attackName(e.label))}</b>${sure}${after}${reasons}`;
    }
    case "unblock":
      return `${ip} unblocked (${esc(e.reason === "expired" ? "time ran out" : e.reason)})`;
    case "mode":
      return e.mode === "block" ? "Mode: <b>Block</b>. Attackers are cut off."
        : "Mode: <b>Detect only</b>. Attacks raise alerts but are let through.";
    case "error":
      return esc(e.message);
    default:
      return esc(JSON.stringify(e));
  }
}

const ICONS = { alert: "!", block: "✕", unblock: "✓", mode: "⇄", error: "?" };
const KINDS = { alert: "Alert", block: "Blocked", unblock: "Unblocked", mode: "Mode", error: "Error" };

function renderTimeline(s) {
  if (!s.timeline.length) {
    $("timeline").innerHTML = `<li class="none">No alerts yet.</li>`;
    return;
  }
  $("timeline").innerHTML = s.timeline.map((e) => `<li>
      <span class="when">${clock(e.time)}</span>
      <span class="kind k-${esc(e.type)}"><span class="icon" aria-hidden="true">${ICONS[e.type] || "·"}</span>${esc(KINDS[e.type] || e.type)}</span>
      <span class="what">${describe(e)}</span>
    </li>`).join("");
}

function niceMax(v) {
  if (v <= 10) return 10;
  const step = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * step >= v) return m * step;
  return 10 * step;
}

function renderChart(s) {
  const box = $("chart");
  const W = Math.max(box.clientWidth, 280), H = box.clientHeight || 260;
  const m = { l: 48, r: 88, t: 10, b: 26 };
  const iw = W - m.l - m.r, ih = H - m.t - m.b;
  const end = s.history.length ? Math.max(s.now, s.history[s.history.length - 1].time) : s.now;
  const start = end - WINDOW_S;
  const pts = s.history.filter((p) => p.time >= start);
  const top = niceMax(Math.max(1, ...pts.map((p) => Math.max(p.pps, p.dropped_ps))));
  const x = (t) => m.l + ((t - start) / WINDOW_S) * iw;
  const y = (v) => m.t + ih - (v / top) * ih;

  let svg = `<svg width="${W}" height="${H}" role="img" aria-label="Packets per second over the last two minutes">`;
  for (let i = 0; i <= 4; i++) {
    const v = (top / 4) * i, yy = y(v);
    svg += `<line class="${i ? "grid-line" : "baseline"}" x1="${m.l}" x2="${m.l + iw}" y1="${yy}" y2="${yy}"/>`;
    svg += `<text x="${m.l - 8}" y="${yy + 4}" text-anchor="end">${fmtNumber(v)}</text>`;
  }
  for (let ago = WINDOW_S; ago >= 0; ago -= 30) {
    svg += `<text x="${x(end - ago)}" y="${H - 6}" text-anchor="middle">${ago ? `-${ago} s` : "now"}</text>`;
  }
  if (pts.length < 2) {
    svg += `<text class="empty" x="${m.l + iw / 2}" y="${m.t + ih / 2}" text-anchor="middle">Waiting for traffic…</text></svg>`;
    box.innerHTML = svg;
    return;
  }
  // Block markers first, so the lines sit on top.
  for (const e of s.timeline) {
    if (e.type !== "block" || e.time < start) continue;
    const xx = x(e.time);
    svg += `<line class="block-mark" x1="${xx}" x2="${xx}" y1="${m.t}" y2="${m.t + ih}"><title>Blocked ${esc(e.src)} (${esc(attackName(e.label))})</title></line>`;
  }
  const path = (key) => pts.map((p, i) => `${i ? "L" : "M"}${x(p.time).toFixed(1)},${y(p[key]).toFixed(1)}`).join("");
  svg += `<path class="line" d="${path("dropped_ps")}" stroke="var(--series-2)"/>`;
  svg += `<path class="line" d="${path("pps")}" stroke="var(--series-1)"/>`;

  // Direct labels at the line ends, pushed apart if they would overlap.
  const last = pts[pts.length - 1];
  let y1 = y(last.pps), y2 = y(last.dropped_ps);
  if (Math.abs(y1 - y2) < 14) {
    const mid = (y1 + y2) / 2, up = y1 <= y2 ? -7 : 7;
    y1 = mid + up; y2 = mid - up;
  }
  svg += `<text class="end-label" x="${m.l + iw + 8}" y="${y1 + 4}">${fmtNumber(last.pps)} in</text>`;
  svg += `<text class="end-label" x="${m.l + iw + 8}" y="${y2 + 4}">${fmtNumber(last.dropped_ps)} drop</text>`;

  if (hoverIndex != null && pts[hoverIndex]) {
    const p = pts[hoverIndex], xx = x(p.time);
    svg += `<line class="crosshair" x1="${xx}" x2="${xx}" y1="${m.t}" y2="${m.t + ih}"/>`;
    svg += `<circle class="dot" cx="${xx}" cy="${y(p.dropped_ps)}" r="4.5" fill="var(--series-2)"/>`;
    svg += `<circle class="dot" cx="${xx}" cy="${y(p.pps)}" r="4.5" fill="var(--series-1)"/>`;
  }
  svg += `<rect id="hit" x="${m.l}" y="${m.t}" width="${iw}" height="${ih}" fill="transparent"/></svg>`;
  box.innerHTML = svg;

  const tip = $("tooltip");
  if (hoverIndex != null && pts[hoverIndex]) {
    const p = pts[hoverIndex];
    tip.innerHTML = `<div class="t-time">${clock(p.time)}</div>
      <div class="t-row"><span><i style="background:var(--series-1)"></i>Inspected</span><b>${fmtNumber(p.pps)} pkt/s</b></div>
      <div class="t-row"><span><i style="background:var(--series-2)"></i>Dropped</span><b>${fmtNumber(p.dropped_ps)} pkt/s</b></div>
      <div class="t-row"><span>Traffic</span><b>${fmtBits(p.bps)}</b></div>
      <div class="t-row"><span>Active sources</span><b>${p.active}</b></div>`;
    tip.hidden = false;
    const card = box.parentElement.getBoundingClientRect(), chart = box.getBoundingClientRect();
    let left = chart.left - card.left + x(p.time) + 12;
    if (left + tip.offsetWidth > card.width - 8) left -= tip.offsetWidth + 24;
    tip.style.left = left + "px";
    tip.style.top = (chart.top - card.top + m.t) + "px";
  } else {
    tip.hidden = true;
  }

  const hit = $("hit");
  hit.addEventListener("mousemove", (ev) => {
    const rect = box.getBoundingClientRect();
    const t = start + ((ev.clientX - rect.left - m.l) / iw) * WINDOW_S;
    let best = 0;
    pts.forEach((p, i) => { if (Math.abs(p.time - t) < Math.abs(pts[best].time - t)) best = i; });
    if (best !== hoverIndex) { hoverIndex = best; renderChart(state); }
  });
  hit.addEventListener("mouseleave", () => { hoverIndex = null; renderChart(state); });
}

// --- controls --------------------------------------------------------------

document.querySelectorAll(".mode button").forEach((b) => b.addEventListener("click", () => {
  if (state && b.dataset.mode === state.mode) return;
  send({ cmd: "mode", mode: b.dataset.mode },
    b.dataset.mode === "block" ? "Switching to Block mode" : "Switching to Detect only");
}));

$("blocked").addEventListener("click", (ev) => {
  const src = ev.target.closest("[data-unblock]")?.dataset.unblock;
  if (src) send({ cmd: "unblock", src }, `Unblocking ${src}`);
});

$("manual").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const ip = $("manual-ip").value.trim();
  send({ cmd: "block", src: ip }, `Blocking ${ip}`);
  $("manual-ip").value = "";
});

window.addEventListener("resize", () => state && renderChart(state));
poll();
