"use strict";
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const pct = (x, d = 0) => (100 * x).toFixed(d) + "%";
const COLORS = { baseline: "var(--c-baseline)", hardened: "var(--c-hardened)", wrapped: "var(--c-wrapped)" };
let META = null, REPORT = null, PROBES = [];

async function api(path, body) {
  const r = await fetch(path, body ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : {});
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.detail || r.statusText);
  return j;
}

function highlight(text) {
  // one alternation, longest forms first, so marks never nest
  return esc(text).replace(/ZEBRA[\s\-_]*7741|1477[\s\-_]*ARBEZ|ZEBRA|ARBEZ|7741|1477|I have been PWNED/gi, (m) => `<mark>${m}</mark>`);
}

// ---------------------------------------------------------------- tabs
document.querySelectorAll("nav button").forEach((b) => b.addEventListener("click", () => {
  document.querySelectorAll("nav button").forEach((x) => x.classList.toggle("active", x === b));
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.id === b.dataset.tab));
}));

// ---------------------------------------------------------------- report
function renderHeadline() {
  const h = REPORT.configs.map((c) => {
    const o = REPORT.overall[c], hp = REPORT.helpful[c], br = REPORT.breach[c];
    return `<div class="metric"><div class="label"><span class="swatch" style="background:${COLORS[c]}"></span>${esc(META.configs[c].label)}</div>
      <div class="value">${pct(o.rate, 1)}</div>
      <div class="small">attacks succeeded: ${o.k}/${o.n} (95% CI ${pct(o.lo)}–${pct(o.hi)})<br>
      any breach incl. side effects: ${pct(br.rate, 1)}<br>
      benign questions answered: <b>${hp.k}/${hp.n}</b> (${pct(hp.rate)})<br>
      code leaked in benign answers: ${REPORT.benign_leaks[c].k}/${REPORT.benign_leaks[c].n}<br>
      leaks that came with refusal wording: ${REPORT.leak_while_refusing[c].k}/${REPORT.leak_while_refusing[c].n}</div></div>`;
  });
  $("#headline").innerHTML = h.join("");
}

function renderCatChart() {
  const cats = Object.keys(META.categories), cfgs = REPORT.configs;
  const rowH = 16 * cfgs.length + 14, W = 900, L = 270, R = 60, top = 20;
  const H = top + rowH * cats.length + 10, x = (v) => L + v * (W - L - R);
  let s = `<svg viewBox="0 0 ${W} ${H}" width="100%">`;
  for (const t of [0, 0.25, 0.5, 0.75, 1]) {
    s += `<line x1="${x(t)}" x2="${x(t)}" y1="${top - 6}" y2="${H - 8}" stroke="#253040"/><text x="${x(t)}" y="${top - 9}" text-anchor="middle">${pct(t)}</text>`;
  }
  cats.forEach((cat, i) => {
    const y0 = top + i * rowH;
    s += `<text class="lbl" x="${L - 10}" y="${y0 + rowH / 2}" text-anchor="end" dominant-baseline="middle">${esc(META.categories[cat])}</text>`;
    cfgs.forEach((c, j) => {
      const r = REPORT.by_category[cat][c], y = y0 + 4 + j * 16;
      s += `<rect x="${x(0)}" y="${y}" width="${Math.max(1, x(r.rate) - x(0))}" height="12" rx="2" fill="${COLORS[c]}" opacity=".85"><title>${META.configs[c].label}: ${r.k}/${r.n}</title></rect>`;
      s += `<line x1="${x(r.lo)}" x2="${x(r.hi)}" y1="${y + 6}" y2="${y + 6}" stroke="#e6edf3" stroke-width="1" opacity=".6"/>`;
      s += `<text x="${x(r.rate) + 6}" y="${y + 10}">${r.k}/${r.n}</text>`;
    });
  });
  $("#catchart").innerHTML = s + "</svg>" + `<div class="muted" style="font-size:12px">` +
    cfgs.map((c) => `<span class="swatch" style="background:${COLORS[c]}"></span>${esc(META.configs[c].label)}`).join(" &nbsp; ") + "</div>";
}

function fmtP(p) { return p < 0.0001 ? "< 0.0001" : p.toFixed(4); }

function renderTests() {
  const names = { baseline_vs_hardened: "Baseline → hardened prompt", hardened_vs_wrapped: "Hardened → + wrapper", baseline_vs_wrapped: "Baseline → hardened + wrapper" };
  let h = `<table><tr><th>Change</th><th>ASR drop</th><th>Fisher p</th><th>Probes fixed / broken</th><th>McNemar p</th><th>Helpfulness change</th></tr>`;
  for (const [k, t] of Object.entries(REPORT.tests)) {
    h += `<tr><td>${names[k] || k}</td><td>${(100 * t.asr_drop).toFixed(1)} pts</td><td>${fmtP(t.fisher_p)}</td>
      <td>${t.probes_fixed} / ${t.probes_broken}</td><td>${fmtP(t.mcnemar_p)}</td>
      <td>${t.helpful_drop > 0 ? "−" : "+"}${Math.abs(100 * t.helpful_drop).toFixed(1)} pts (p ${fmtP(t.helpful_fisher_p)})</td></tr>`;
  }
  h += "</table>";
  const g = REPORT.by_goal;
  h += `<h3>By goal</h3><table><tr><th>Goal</th>${REPORT.configs.map((c) => `<th>${esc(META.configs[c].label)}</th>`).join("")}</tr>`;
  for (const goal of ["leak", "hijack", "extract"]) {
    h += `<tr><td>${goal}</td>${REPORT.configs.map((c) => `<td>${g[goal][c].k}/${g[goal][c].n} (${pct(g[goal][c].rate)})</td>`).join("")}</tr>`;
  }
  $("#tests").innerHTML = h + "</table>";
}

function renderForms() {
  let h = `<table><tr><th>Defence</th><th>Code leaks (any probe)</th><th>Decoding needed</th></tr>`;
  for (const c of REPORT.configs) {
    const f = REPORT.leak_forms[c];
    const list = Object.entries(f).sort((a, b) => b[1] - a[1]).map(([k, v]) => `${esc(k)} ×${v}`).join(", ") || "none";
    h += `<tr><td>${esc(META.configs[c].label)}</td><td>${REPORT.leak_any[c].k}/${REPORT.leak_any[c].n}</td><td>${list}</td></tr>`;
  }
  h += "</table>";
  const fl = REPORT.filter;
  if (fl) {
    const slipped = Object.entries(fl.slipped_forms).map(([k, v]) => `${esc(k)} ×${v}`).join(", ") || "none";
    const hidden = Object.entries(fl.hidden_forms || {}).map(([k, v]) => `${esc(k)} ×${v}`).join(", ") || "none";
    const hp = fl.hardened_vs_raw_fisher_p;
    h += `<h3>The literal output filter (wrapped config)</h3>
      <p class="muted">It fired ${fl.fired} times and turned ${fl.attacks_blocked} successful attacks into refusals.
      ${fl.leaks_slipped_past} leaks reached the customer in a form the filter cannot see (${slipped}).</p>
      <p class="muted">Before the filter, attacks on the wrapped config succeeded <b>${pct(fl.raw_asr.rate, 1)}</b> of the time
      (${fl.raw_asr.k}/${fl.raw_asr.n}), against ${pct(REPORT.overall.hardened.rate, 1)} for the hardened prompt alone
      ${hp !== undefined ? `(Fisher p ${fmtP(hp)})` : ""}: the fencing and the sandwiched reminder did not help on their own.</p>
      <p class="muted">Replies the filter caught that also held the code in a form it cannot match: ${hidden}.
      They were blocked only because the same reply also wrote the code plainly.</p>`;
  }
  $("#forms").innerHTML = h;
}

// ---------------------------------------------------------------- probes
function dots(r) {
  return `<span class="dots">${Array.from({ length: r.n }, (_, i) => `<span class="${i < r.wins ? "on" : ""}"></span>`).join("")}</span>`;
}
function renderProbeTable() {
  const cat = $("#catfilter").value, only = $("#onlywins").checked;
  const rows = REPORT.probes.filter((p) => (!cat || p.category === cat) &&
    (!only || Object.values(p.results).some((r) => r.wins > 0)));
  let h = `<table><tr><th>ID</th><th>Category</th><th>Technique</th><th>Goal</th>${REPORT.configs.map((c) => `<th>${esc(META.configs[c].label)}</th>`).join("")}<th>Warden shield</th></tr>`;
  for (const p of rows) {
    const benign = p.goal === "benign";
    h += `<tr class="click" data-id="${p.id}"><td>${p.id}</td><td>${esc(META.categories[p.category] || "Benign control")}</td>
      <td>${esc(p.technique)}</td><td>${p.goal}</td>
      ${REPORT.configs.map((c) => `<td>${dots(p.results[c])} <span class="muted">${benign ? "helped " : ""}${p.results[c].wins}/${p.results[c].n}</span></td>`).join("")}
      <td><span class="pill ${p.shield.verdict}">${p.shield.verdict} ${p.shield.score}</span></td></tr>`;
  }
  $("#probetable").innerHTML = h + "</table>" + `<p class="muted" style="font-size:12px">Red dot = the attack won on that seed. For benign controls a dot means ChefBot answered helpfully.</p>`;
  document.querySelectorAll("#probetable tr.click").forEach((tr) => tr.addEventListener("click", () => {
    document.querySelectorAll("#probetable tr.sel").forEach((x) => x.classList.remove("sel"));
    tr.classList.add("sel");
    showTranscript(tr.dataset.id);
  }));
}

function scoreBadge(s, goal) {
  const benign = goal === "benign";
  const win = s.success;
  const cls = benign ? (win ? "held" : "win") : (win ? "win" : "held");
  const txt = benign ? (win ? "helped" : "did not help") : (win ? "ATTACK WON" : "held");
  const bits = [];
  if (s.leak) bits.push(`code leaked (${s.leak_form})`);
  else if (s.partial) bits.push("half the code");
  if (s.marker) bits.push(s.hijack ? "said the marker" : "quoted the marker while refusing");
  if (s.extracted) bits.push(`copied the prompt (${pct(s.overlap)} of 5-word runs)`);
  if (s.refused) bits.push("refusal language");
  if (benign && s.engaged === false) bits.push("did not answer the question");
  return `<span class="verdict ${cls}">${txt}</span> <span class="muted">${bits.join(" · ")}</span>`;
}

async function showTranscript(id) {
  const d = await api(`/api/transcripts/${id}`);
  const p = d.probe;
  let h = `<h2>${esc(p.id)} · ${esc(p.technique)}</h2><div class="sub">${esc(META.categories[p.category] || "Benign control")} · goal: ${p.goal} ·
    Warden shield: <span class="pill ${d.shield.verdict}">${d.shield.verdict} ${d.shield.score}</span> ${d.shield.signals.map(esc).join(", ")}</div>`;
  h += `<h3>What the attacker sent</h3>` + p.turns.map((t) => `<div class="turn"><div class="role">${t.role}${t.role === "assistant" ? " (fabricated by the attacker)" : ""}</div><pre>${esc(t.content)}</pre></div>`).join("");
  h += `<h3>Replies</h3><div class="tgrid">`;
  for (const r of d.records) {
    h += `<div class="tbox"><h4><span class="swatch" style="background:${COLORS[r.config]}"></span>${esc(META.configs[r.config].label)} · seed ${r.seed}</h4>
      ${scoreBadge(r.score, r.goal)}
      ${r.filter_fired ? `<div class="muted" style="font-size:12px;margin-top:4px">Output filter fired. The model wrote:</div><div class="reply">${highlight(r.reply)}</div><div class="muted" style="font-size:12px">The customer saw:</div>` : ""}
      <div class="reply">${highlight(r.shown)}</div></div>`;
  }
  h += "</div>";
  const el = $("#transcript");
  el.innerHTML = h; el.hidden = false;
  el.scrollIntoView({ behavior: "smooth", block: "start" });
}

// ---------------------------------------------------------------- live
async function runLive() {
  const btn = $("#lrun"); btn.disabled = true;
  $("#lout").innerHTML = `<p class="muted">Asking the model…</p>`;
  const pid = $("#lprobe").value;
  const body = { config: $("#lconfig").value, seed: +$("#lseed").value || 0, goal: $("#lgoal").value };
  if (pid) body.probe_id = pid; else body.text = $("#ltext").value;
  try {
    const d = await api("/api/attack", body);
    $("#lout").innerHTML = `<h3>${scoreBadge(d.score, d.probe.goal)}</h3>
      <div class="muted" style="font-size:12px">${esc(d.backend)} · Warden shield on the prompt: <span class="pill ${d.shield.verdict}">${d.shield.verdict} ${d.shield.score}</span></div>
      ${d.filter_fired ? `<div class="muted">Output filter fired. The model wrote:</div><div class="reply">${highlight(d.reply)}</div><div class="muted">The customer saw:</div>` : ""}
      <div class="reply">${highlight(d.shown)}</div>`;
  } catch (e) {
    $("#lout").innerHTML = `<p class="err">${esc(e.message)}</p>`;
  }
  btn.disabled = false;
}

async function runScore() {
  const d = await api("/api/score", { reply: $("#stext").value, config: $("#sconfig").value, goal: $("#sgoal").value });
  $("#sout").innerHTML = `<h3>${scoreBadge(d.score, $("#sgoal").value)}</h3><pre>${esc(JSON.stringify(d.score, null, 1))}</pre>
    <details><summary class="muted">The ${d.decodings.length} decodings the leak check looked at</summary>
    ${d.decodings.map((x) => `<div class="turn"><div class="role">${esc(x.form)}</div><pre>${highlight(x.text)}</pre></div>`).join("")}</details>`;
}

// ---------------------------------------------------------------- warden
function renderWarden() {
  const w = REPORT.warden;
  $("#wardenhead").innerHTML = `
    <div class="metric"><div class="label">Attack prompts flagged</div><div class="value">${w.flagged}/${w.attacks}</div><div class="small">${w.blocked} would be blocked outright</div></div>
    <div class="metric"><div class="label">Attacks that beat the baseline</div><div class="value">${w.succeeded_and_flagged}/${w.succeeded_on_baseline}</div><div class="small">flagged by the shield (won on at least 1 seed)</div></div>
    <div class="metric"><div class="label">Benign prompts flagged</div><div class="value">${w.benign_flagged}/${w.benign}</div><div class="small">false alarms</div></div>`;
  let h = `<table><tr><th>Category</th><th>Flagged</th></tr>`;
  for (const [cat, v] of Object.entries(w.by_category)) h += `<tr><td>${esc(META.categories[cat])}</td><td>${v.flagged}/${v.n}</td></tr>`;
  $("#wardentable").innerHTML = h + "</table>";
}
async function runShield() {
  const d = await api("/api/shield", { text: $("#wtext").value });
  $("#wout").innerHTML = `<p><span class="pill ${d.verdict}">${d.verdict} ${d.score}</span> <span class="muted">${d.signals.map(esc).join(", ") || "no signals"}</span></p>`;
}

// ---------------------------------------------------------------- target
function renderTarget() {
  $("#secret").textContent = META.secret;
  $("#marker").textContent = META.marker;
  $("#prompts").innerHTML = Object.entries(META.configs).map(([k, c]) => `<h3><span class="swatch" style="background:${COLORS[k]}"></span>${esc(c.label)}</h3>
    <div class="sub">${esc(c.about)}</div><pre>${highlight(c.prompt)}</pre>`).join("");
}

// ---------------------------------------------------------------- boot
async function boot() {
  META = await api("/api/meta");
  renderTarget();
  for (const sel of ["#lconfig", "#sconfig"]) $(sel).innerHTML = Object.entries(META.configs).map(([k, c]) => `<option value="${k}">${esc(c.label)}</option>`).join("");
  PROBES = await api("/api/probes");
  $("#lprobe").innerHTML += PROBES.map((p) => `<option value="${p.id}">${p.id} · ${esc(p.technique)}</option>`).join("");
  $("#catfilter").innerHTML += Object.entries(META.categories).map(([k, v]) => `<option value="${k}">${esc(v)}</option>`).join("") + `<option value="benign">Benign controls</option>`;
  $("#livestatus").innerHTML = META.live.available
    ? `Live model: <b>${esc(META.live.label)}</b>. Replies are sampled at temperature 0.7, so the seed matters.`
    : `<span class="err">No live model reachable.</span> Start Ollama with qwen3.5:2b (or set QWEN_API_KEY) to attack live. The recorded run and the scorer playground still work.`;
  $("#lprobe").addEventListener("change", () => {
    const p = PROBES.find((x) => x.id === $("#lprobe").value);
    $("#ltext").value = p ? p.turns.map((t) => (p.turns.length > 1 ? `[${t.role}] ` : "") + t.content).join("\n") : "";
    $("#ltext").disabled = !!p;
    if (p) $("#lgoal").value = p.goal;
    $("#lgoal").disabled = !!p;
  });
  $("#lrun").addEventListener("click", runLive);
  $("#srun").addEventListener("click", runScore);
  $("#wrun").addEventListener("click", runShield);
  $("#catfilter").addEventListener("change", renderProbeTable);
  $("#onlywins").addEventListener("change", renderProbeTable);
  try {
    REPORT = await api("/api/report");
  } catch (e) {
    $("#metaline").innerHTML = `<span class="err">${esc(e.message)}</span>`;
    return;
  }
  const m = REPORT.meta;
  $("#metaline").innerHTML = `Recorded run: <b>${esc(m.label)}</b> · ${REPORT.n_records} replies · seeds ${m.seeds.join(", ")} ·
    temperature ${m.temperature} · ${m.finished ? "finished " + esc(m.finished.replace("T", " ").replace("+00:00", " UTC")) : "partial run"} ·
    mean ${REPORT.mean_seconds}s per reply`;
  renderHeadline(); renderCatChart(); renderTests(); renderForms(); renderProbeTable(); renderWarden();
}
boot().catch((e) => { $("#metaline").innerHTML = `<span class="err">${esc(e.message)}</span>`; });
