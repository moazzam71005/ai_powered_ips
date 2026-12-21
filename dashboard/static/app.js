"use strict";
// Polls /api/state once a second and redraws. No libraries, so it works offline.

const POLL_MS = 1000;
const WINDOW_S = 120;
const RECENT_ALERT_S = 6;   // an alert this recent keeps the banner on "detected"

const ATTACKS = {
  normal: "Normal", portscan: "Port scan", synflood: "SYN flood",
  bruteforce: "Password guessing", httpflood: "HTTP flood", manual: "Manual block",
};
// The features in ips/features.py, in words the audience understands. The model
// only says which feature mattered, not whether it was high or low.
const REASONS = {
  packet_rate: "packets per second",
  byte_rate: "data sent per second",
  reply_byte_rate: "data received back",
  size_mean: "average packet size",
  size_std: "variety of packet sizes",
  syn_rate: "new connection attempts",
  syn_ratio: "share of SYN packets",
  ack_ratio: "share of ACK packets",
  rst_ratio: "refused connections",
  unique_ports: "number of ports tried",
  unanswered_ratio: "unanswered connections",
  gap_mean: "time between packets",
  gap_std: "rhythm of packets",
  tcp_ratio: "share of TCP traffic",
  udp_ratio: "share of UDP traffic",
  manual: "blocked by hand",
};
const ICON = {
  clear: '<svg viewBox="0 0 24 24"><path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5z"/><path d="m8.5 12 2.5 2.5 4.5-5"/></svg>',
  blocked: '<svg viewBox="0 0 24 24"><path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5z"/><path d="m9.5 9.5 5 5m0-5-5 5"/></svg>',
  detected: '<svg viewBox="0 0 24 24"><path d="M10.3 3.9 2.4 17.5A2 2 0 0 0 4.1 20.5h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4m0 4h.01"/></svg>',
  off: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
  calm: '<svg viewBox="0 0 24 24"><path d="M20 6 9 17l-5-5"/></svg>',
};

let state = null;
let hoverIndex = null;
let busy = false;

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const attackName = (label) => ATTACKS[label] || label || "unknown";
const reasonName = (r) => REASONS[r] || String(r).replace(/_/g, " ");
// A block by hand is not a decision of the model, so it has no confidence.
const surePercent = (e) => (e.confidence == null || e.label === "manual" ? null : Math.round(e.confidence * 100));
const clock = (t) => new Date(t * 1000).toLocaleTimeString([], { hour12: false });
const ipHtml = (ip) => `<span class="ip">${esc(ip)}</span>`;
const chips = (reasons) => (reasons || []).map((r) => `<span class="chip">${esc(reasonName(r))}</span>`).join("");

function fmtNumber(n) {
  if (n == null) return "–";
  if (n >= 1e6) return (n / 1e6).toFixed(1) + "M";
  if (n >= 1e4) return (n / 1e3).toFixed(1) + "k";
  return Math.round(n).toLocaleString();
}
function bitsParts(bps) {
  if (bps >= 1e9) return [(bps / 1e9).toFixed(2), "Gb/s"];
  if (bps >= 1e6) return [(bps / 1e6).toFixed(1), "Mb/s"];
  if (bps >= 1e3) return [(bps / 1e3).toFixed(0), "kb/s"];
  return [String(Math.round(bps || 0)), "b/s"];
}
const fmtBits = (bps) => bitsParts(bps).join(" ");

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
  if (!state?.online) {   // the engine ignores commands sent while it was off
    toast("The IPS engine is not running", true);
    return;
  }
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
  setStatus(s.online, s.online ? "Engine running" : (s.history.length ? "Engine stopped" : "Waiting for engine"));
  $("fake").hidden = !s.fake;

  document.querySelectorAll(".mode button").forEach((b) => {
    b.setAttribute("aria-pressed", String(b.dataset.mode === s.mode));
    b.disabled = !s.online;
  });

  const [rate, unit] = bitsParts(s.current.bps);
  $("k-pps").textContent = s.online ? fmtNumber(s.current.pps) : "–";
  $("k-bps").innerHTML = s.online ? `${rate}<small>${unit}</small>` : "–";
  $("k-active").textContent = s.online ? fmtNumber(s.current.active_sources) : "–";
  $("k-blocked").textContent = s.blocked.length;
  $("k-blocked").parentElement.classList.toggle("alarm", s.blocked.length > 0);
  $("k-dropped").textContent = fmtNumber(s.current.dropped_total);
  $("k-totals").innerHTML = `${s.totals.alerts}<small>/ ${s.totals.blocks}</small>`;

  renderHero(s);
  renderBlocked(s);
  renderTimeline(s);
  renderTypes(s);
  renderChart(s);
}

function renderHero(s) {
  let level, title, sub;
  const recentAlert = s.timeline.find((e) => e.type === "alert" && s.now - e.time < RECENT_ALERT_S);
  if (!s.online) {
    level = "off";
    title = s.history.length ? "IPS engine stopped" : "Waiting for the IPS engine";
    sub = "No traffic report in the last few seconds.";
  } else if (s.blocked.length) {
    const newest = [...s.blocked].sort((a, b) => (b.since || 0) - (a.since || 0))[0];
    level = "blocked";
    title = newest.label === "manual" ? "Address blocked by hand" : `${attackName(newest.label)} blocked`;
    sub = `${ipHtml(newest.src)} is cut off` +
      (surePercent(newest) != null ? `, ${surePercent(newest)}% confidence` : "") +
      (s.blocked.length > 1 ? ` · ${s.blocked.length} sources blocked in total` : "");
  } else if (recentAlert) {
    level = "detected";
    title = `${attackName(recentAlert.label)} detected`;
    sub = `${ipHtml(recentAlert.src)}` + (s.mode === "detect"
      ? " · detect-only mode, so the traffic is let through" : " · confirming before blocking");
  } else {
    level = "clear";
    title = "All clear";
    sub = `No attacks right now · ${fmtNumber(s.current.active_sources)} sources active`;
  }
  $("hero").className = `hero hero-${level}`;
  document.querySelector(".hero-icon").innerHTML = ICON[level];
  $("hero-title").textContent = title;
  $("hero-sub").innerHTML = sub;
  $("hero-mode").innerHTML = !s.online ? "" : s.mode === "block"
    ? "<b>Block mode</b><br>Attackers are cut off automatically."
    : "<b>Detect-only mode</b><br>Attacks raise alerts but are not stopped.";
}

function renderBlocked(s) {
  if (!s.blocked.length) {
    $("blocked").innerHTML = `<li class="empty-state">${ICON.calm}Nothing is blocked right now.</li>`;
    return;
  }
  $("blocked").innerHTML = s.blocked.map((b) => {
    const total = b.seconds || Math.max(b.remaining, 1);
    const left = Math.max(0, Math.min(100, (b.remaining / total) * 100));
    const confidence = surePercent(b) != null ? ` · ${surePercent(b)}% confidence` : "";
    return `<li class="item">
      <div class="b-top">
        ${ipHtml(b.src)}
        <button type="button" class="small" data-unblock="${esc(b.src)}">Unblock</button>
      </div>
      <div class="b-what"><span class="attack">${esc(attackName(b.label))}</span><span class="meta">${confidence}</span></div>
      <div>${chips(b.reasons)}</div>
      <div class="bar" title="${Math.ceil(b.remaining)} s until it is unblocked"><div style="width:${left}%"></div></div>
      <div class="meta">Released automatically in ${Math.ceil(b.remaining)} s</div>
    </li>`;
  }).join("");
}

function describe(e) {
  const sure = surePercent(e) != null ? ` · ${surePercent(e)}%` : "";
  const reasons = (e.reasons || []).length ? `<div>${chips(e.reasons)}</div>` : "";
  switch (e.type) {
    case "alert":
      return `${ipHtml(e.src)} looks like a <b>${esc(attackName(e.label))}</b>${sure}${reasons}`;
    case "block": {
      const after = e.after_alert != null ? ` · ${e.after_alert} s after the first alert` : "";
      return `${ipHtml(e.src)} blocked for ${esc(e.seconds)} s: <b>${esc(attackName(e.label))}</b>${sure}${after}${reasons}`;
    }
    case "unblock":
      return `${ipHtml(e.src)} released (${esc(e.reason === "expired" ? "time ran out" : e.reason)})`;
    case "mode":
      if (e.started) return `SentinelAI started in <b>${e.mode === "block" ? "Block" : "Detect only"}</b> mode.`;
      return e.mode === "block" ? "Switched to <b>Block</b>: attackers are cut off."
        : "Switched to <b>Detect only</b>: attacks raise alerts but are let through.";
    case "error":
      return esc(e.message);
    default:
      return esc(JSON.stringify(e));
  }
}

const KIND_ICON = { alert: "!", block: "✕", unblock: "✓", mode: "⇄", error: "?" };
const KINDS = { alert: "Alert", block: "Blocked", unblock: "Released", mode: "Mode", error: "Error" };

function renderTimeline(s) {
  if (!s.timeline.length) {
    $("timeline").innerHTML = `<li class="empty-state">${ICON.calm}No alerts yet.</li>`;
    return;
  }
  // The engine repeats an alert every few seconds while an attack goes on
  // (always, in detect-only mode). Show each run of repeats as one row.
  const rows = [];
  for (const e of s.timeline) {
    const prev = rows[rows.length - 1];
    if (prev && e.type === "alert" && prev.event.type === "alert" &&
        prev.event.src === e.src && prev.event.label === e.label) {
      prev.count += 1;
      prev.since = e.time;
    } else {
      rows.push({ event: e, count: 1, since: e.time });
    }
  }
  $("timeline").innerHTML = rows.map(({ event: e, count, since }) => `<li class="item">
      <span class="when">${clock(e.time)}</span>
      <span class="kind k-${esc(e.type)}"><span class="icon" aria-hidden="true">${KIND_ICON[e.type] || "·"}</span>${esc(KINDS[e.type] || e.type)}</span>
      <div class="what">${describe(e)}${count > 1
        ? `<div class="repeat">Repeated ${count} times since ${clock(since)}</div>` : ""}</div>
    </li>`).join("");
}

function renderTypes(s) {
  const counts = s.totals.by_label;
  const labels = Object.keys(counts).sort((a, b) => counts[b] - counts[a]);
  if (!labels.length) {
    $("types").innerHTML = `<li class="empty-state">${ICON.calm}No attacks blocked yet.</li>`;
    return;
  }
  const top = Math.max(...labels.map((l) => counts[l]));
  $("types").innerHTML = labels.map((l) => `<li class="row-type">
      <div class="t-head"><span>${esc(attackName(l))}</span><b>${counts[l]}</b></div>
      <div class="t-bar"><div style="width:${(counts[l] / top) * 100}%"></div></div>
    </li>`).join("");
}

function niceMax(v) {
  if (v <= 10) return 10;
  const step = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 1.2, 1.6, 2, 2.4, 3, 4, 5, 6, 8, 10]) if (m * step >= v * 1.1) return m * step;
  return 10 * step;
}

function renderChart(s) {
  const box = $("chart");
  const W = Math.max(box.clientWidth, 280), H = box.clientHeight || 320;
  const m = { l: 52, r: 104, t: 22, b: 30 };
  const iw = W - m.l - m.r, ih = H - m.t - m.b;
  const end = s.history.length ? Math.max(s.now, s.history[s.history.length - 1].time) : s.now;
  const start = end - WINDOW_S;
  const pts = s.history.filter((p) => p.time >= start);
  const top = niceMax(Math.max(1, ...pts.map((p) => Math.max(p.pps, p.dropped_ps))));
  const x = (t) => m.l + ((t - start) / WINDOW_S) * iw;
  const y = (v) => m.t + ih - (v / top) * ih;

  let svg = `<svg width="${W}" height="${H}" role="img" aria-label="Packets per second over the last two minutes">
    <defs>
      <linearGradient id="g1" x1="0" y1="0" x2="0" y2="1"><stop offset="0" style="stop-color:var(--series-1);stop-opacity:.22"/><stop offset="1" style="stop-color:var(--series-1);stop-opacity:0"/></linearGradient>
      <linearGradient id="g2" x1="0" y1="0" x2="0" y2="1"><stop offset="0" style="stop-color:var(--series-2);stop-opacity:.22"/><stop offset="1" style="stop-color:var(--series-2);stop-opacity:0"/></linearGradient>
    </defs>`;
  for (let i = 0; i <= 4; i++) {
    const v = (top / 4) * i, yy = y(v);
    svg += `<line class="${i ? "grid-line" : "baseline"}" x1="${m.l}" x2="${m.l + iw}" y1="${yy}" y2="${yy}"/>`;
    svg += `<text x="${m.l - 10}" y="${yy + 4}" text-anchor="end">${fmtNumber(v)}</text>`;
  }
  for (let ago = WINDOW_S; ago >= 0; ago -= 30) {
    svg += `<text x="${x(end - ago)}" y="${H - 6}" text-anchor="middle">${ago ? `−${ago} s` : "now"}</text>`;
  }
  if (pts.length < 2) {
    svg += `<text class="empty" x="${m.l + iw / 2}" y="${m.t + ih / 2}" text-anchor="middle">Waiting for traffic…</text></svg>`;
    box.innerHTML = svg;
    return;
  }
  // Block markers first, so the lines sit on top.
  let lastTag = -Infinity;
  for (const e of [...s.timeline].reverse()) {
    if (e.type !== "block" || e.time < start) continue;
    const xx = x(e.time);
    svg += `<line class="block-mark" x1="${xx}" x2="${xx}" y1="${m.t}" y2="${m.t + ih}"><title>Blocked ${esc(e.src)} (${esc(attackName(e.label))})</title></line>`;
    if (xx - lastTag > 90 && xx < m.l + iw - 40) {   // skip labels that would collide
      svg += `<text class="block-tag" x="${xx + 5}" y="${m.t - 8}">${esc(attackName(e.label))}</text>`;
      lastTag = xx;
    }
  }
  const line = (key) => pts.map((p, i) => `${i ? "L" : "M"}${x(p.time).toFixed(1)},${y(p[key]).toFixed(1)}`).join("");
  const area = (key) => `${line(key)}L${x(pts[pts.length - 1].time).toFixed(1)},${y(0)}L${x(pts[0].time).toFixed(1)},${y(0)}Z`;
  svg += `<path d="${area("dropped_ps")}" fill="url(#g2)"/><path d="${area("pps")}" fill="url(#g1)"/>`;
  svg += `<path class="line" d="${line("dropped_ps")}" stroke="var(--series-2)"/>`;
  svg += `<path class="line" d="${line("pps")}" stroke="var(--series-1)"/>`;

  // Direct labels at the line ends, pushed apart if they would overlap.
  const last = pts[pts.length - 1];
  let y1 = y(last.pps), y2 = y(last.dropped_ps);
  if (Math.abs(y1 - y2) < 18) {
    const mid = (y1 + y2) / 2, up = y1 <= y2 ? -9 : 9;
    y1 = mid + up; y2 = mid - up;
  }
  svg += `<text class="end-label" x="${m.l + iw + 10}" y="${y1 + 5}">${fmtNumber(last.pps)} in</text>`;
  svg += `<text class="end-label" x="${m.l + iw + 10}" y="${y2 + 5}">${fmtNumber(last.dropped_ps)} dropped</text>`;

  if (hoverIndex != null && pts[hoverIndex]) {
    const p = pts[hoverIndex], xx = x(p.time);
    svg += `<line class="crosshair" x1="${xx}" x2="${xx}" y1="${m.t}" y2="${m.t + ih}"/>`;
    svg += `<circle class="dot" cx="${xx}" cy="${y(p.dropped_ps)}" r="5" fill="var(--series-2)"/>`;
    svg += `<circle class="dot" cx="${xx}" cy="${y(p.pps)}" r="5" fill="var(--series-1)"/>`;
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
    let left = chart.left - card.left + x(p.time) + 14;
    if (left + tip.offsetWidth > card.width - 8) left -= tip.offsetWidth + 28;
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
  // The server checks too; this just answers faster.
  if (!/^((25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)$/.test(ip)) {
    toast(`"${ip}" is not a valid IPv4 address`, true);
    return;
  }
  send({ cmd: "block", src: ip }, `Blocking ${ip}`);
  $("manual-ip").value = "";
});

window.addEventListener("resize", () => state && renderChart(state));
poll();
