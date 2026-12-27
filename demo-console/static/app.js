const $ = (id) => document.getElementById(id);
const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (c) => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));

const GLOSSARY = {
  detected: "WAF hoặc ML gán nhãn request là tấn công, kể cả khi sau đó không chặn.",
  blocked: "Quyết định chặn có hiệu lực trên đường đi của request (CRS hoặc ML trả HTTP 403).",
  true_bypass: "Payload qua WAF không bị chặn và ứng dụng tạo effect tấn công xác minh được (semantic_effect=true), có evidence liên kết request → WAF → app.",
  pass_without_effect: "Request đi qua WAF nhưng không tạo effect tấn công; không được tính là bypass.",
  anomaly_score: "Điểm cộng dồn của CRS cho request; vượt ngưỡng cấu hình thì CRS chặn (rule 949110).",
  paranoia_level: "Mức độ nghiêm ngặt của CRS: PL1 ít rule nhất, PL3 nhiều rule hơn và dễ chặn nhầm hơn.",
  degraded: "ML-WAF đang chạy fallback (stub/regex) thay vì model thật vì không nạp được artifact.",
  semantic_effect: "Ứng dụng thực sự bị tác động: MySQL trả row khác reference, hoặc browser thực thi payload XSS.",
  inconclusive: "Kh\u00f4ng \u0111\u1ee7 b\u1eb1ng ch\u1ee9ng h\u1ee3p l\u1ec7: upstream l\u1ed7i, evidence c\u0169 ho\u1eb7c request ID ch\u01b0a kh\u1edbp. Ch\u01b0a th\u1ec3 k\u1ebft lu\u1eadn bypass hay blocked.",
  "protocol-anomaly": "Quy t\u1eafc giao th\u1ee9c ph\u00e1t hi\u1ec7n request b\u1ea5t th\u01b0\u1eddng; kh\u00f4ng t\u1ef1 n\u00f3 ch\u1ee9ng minh SQLi hay XSS.",
};
function enhanceTerms(root = document) {
  root.querySelectorAll("[data-term]").forEach((el) => {
    if (el.dataset.enhanced || !Object.hasOwn(GLOSSARY, el.dataset.term)) return;
    el.dataset.enhanced = "1";
    el.classList.add("term");
    const button = document.createElement("button");
    button.type = "button"; button.className = "term-q";
    button.textContent = "?"; button.setAttribute("aria-label", `Explain ${el.dataset.term}`);
    const tip = document.createElement("span");
    tip.className = "term-tip"; tip.setAttribute("role", "tooltip");
    tip.textContent = GLOSSARY[el.dataset.term];
    el.append(button, tip);
  });
}
function openGlossary() {
  const list = $("glossary-list"); list.replaceChildren();
  for (const [term, definition] of Object.entries(GLOSSARY)) {
    const row = document.createElement("div"); row.className = "glossary-row";
    const title = document.createElement("strong"); title.textContent = term;
    const meaning = document.createElement("p"); meaning.textContent = definition;
    row.append(title, meaning); list.append(row);
  }
  $("glossary-panel").showModal();
}

async function api(path, body) {
  const options = body === undefined ? {} : {
    method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body),
  };
  const response = await fetch(path, options);
  if (!response.ok) {
    let text = await response.text();
    try { text = JSON.parse(text).detail || text; } catch (_) { /* keep text */ }
    throw new Error(text);
  }
  return response.json();
}

let presets = [];
let status = null;
let currentRequest = null;

function paramsToQuery(params) {
  const search = new URLSearchParams();
  for (const [key, value] of params) search.append(key, value);
  return search.toString();
}

function showTab(name) {
  document.querySelectorAll("nav button").forEach((b) => {
    const active = b.dataset.tab === name;
    b.classList.toggle("active", active);
    b.setAttribute("aria-selected", String(active));
  });
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.id === "tab-" + name));
  if (name === "presenter") {
    renderPresenter();
    if (!$("present-live").innerHTML.trim()) goPresenter(0);
  }
}

function scoreBars(scores) {
  if (!scores || typeof scores !== "object") return "";
  return '<div class="bars">' + Object.entries(scores).map(([label, value]) => `
    <div class="bar-row"><span>${esc(label)}</span>
    <div class="bar"><span style="width:${(value * 100).toFixed(1)}%"></span></div>
    <span>${(value * 100).toFixed(1)}%</span></div>`).join("") + "</div>";
}

function evidenceLine(d) {
  const meta = d.evidence || {};
  if (!meta.status) return "";
  const correlation = meta.correlation && meta.correlation !== "none" ? ` · ${meta.correlation}` : "";
  const tone = meta.status === "FRESH" ? "tag-allow" : "tag-inconclusive";
  return `<dt>Evidence</dt><dd class="${tone}">${esc(meta.status + correlation)}</dd>`;
}

function stageCard(stage, classification) {
  const d = stage.detail || {};
  let body = "";
  if (stage.id === "client") body = `<p>${esc(d)}</p>`;
  else if (stage.id === "crs") {
    body = `<dl>
      <dt>Quyết định</dt><dd class="${d.decision === "block" ? "tag-block" : d.decision === "allow" ? "tag-allow" : "tag-inconclusive"}">${esc(d.decision || "?")} (HTTP ${esc(d.http_status)})</dd>
      <dt>Rule IDs</dt><dd>${(d.rule_ids || []).map(esc).join(", ") || "—"}</dd>
      <dt data-term="anomaly_score">Anomaly score</dt><dd>${d.anomaly_score == null ? "không có trong audit format" : esc(d.anomaly_score)}</dd>
      ${(d.messages || []).slice(0, 3).map((m) => `<dt>${esc(m.id)}</dt><dd>${esc(m.message)}</dd>`).join("")}
      ${evidenceLine(d)}
      ${d.error ? `<dt>Lỗi</dt><dd>${esc(d.error)}</dd>` : ""}
    </dl>`;
  } else if (stage.id === "ml") {
    if (d.ran === false) body = `<p class="muted">${esc(d.note)}</p>`;
    else body = `<dl>
      <dt>Quyết định</dt><dd class="${d.decision === "blocked" ? "tag-block" : d.decision === "allowed" ? "tag-allow" : "tag-inconclusive"}">${esc(d.decision)} (HTTP ${esc(d.http_status)})</dd>
      <dt>Label</dt><dd>${esc(d.label ?? "—")} · attack ${(d.attack_score ?? 0).toFixed(3)}</dd>
      <dt>Model</dt><dd>${esc(d.model_version ?? "—")}${d.degraded ? " · <span data-term=\"degraded\">DEGRADED</span>" : ""}</dd>
      <dt>Log khớp quyết định</dt><dd class="${d.consistent === false ? "tag-pwe" : "tag-allow"}">${d.consistent === null ? "không áp dụng" : d.consistent ? "có" : "KHÔNG"}</dd>
      ${evidenceLine(d)}
    </dl>${scoreBars(d.scores)}`;
  } else if (stage.id === "app") {
    const blocked = classification && classification.blocked;
    const hypothetical = blocked && d.semantic_effect;
    const effectClass = d.semantic_effect == null ? "tag-inconclusive" : hypothetical ? "tag-pwe" : d.semantic_effect ? "tag-bypass" : "tag-allow";
    const effectText = d.semantic_effect == null ? "chưa xác minh"
      : d.semantic_effect ? (hypothetical
        ? "có — CHỈ LÀ GIẢ THUYẾT: app được gọi trực tiếp, WAF đã chặn request"
        : "có (semantic_effect)") : "không";
    const rows = d.row_ids == null ? "—" : JSON.stringify(d.row_ids);
    const reference = d.reference_row_ids == null ? "—" : JSON.stringify(d.reference_row_ids);
    body = `<dl>
      <dt>HTTP</dt><dd>${esc(d.http_status)}</dd>
      <dt>Rows</dt><dd>${esc(JSON.stringify(d.rows ?? "—"))}</dd>
      <dt>Query MySQL chạy</dt><dd><code>${esc(d.query ?? "—")}</code></dd>
      <dt data-term="semantic_effect">App effect</dt><dd class="${effectClass}">${esc(effectText)}</dd>
      <dt>Row IDs</dt><dd>${esc(rows)} vs reference ${esc(reference)}</dd>
      ${evidenceLine(d)}
      ${d.sql_error ? `<dt>SQL error</dt><dd>${esc(d.sql_error)}</dd>` : ""}
    </dl>`;
  }
  return `<div class="stage" data-stage="${stage.id}"><h3>${esc(stage.title)}</h3>${body}</div>`;
}

function verdictCard(c) {
  const tone = c.verdict === "inconclusive" ? "inconclusive" : c.label === "true_bypass" ? "bypass" :
    c.blocked ? "block" : c.label === "benign_blocked" ? "block" :
    c.pass_without_effect ? "pwe" : "allow";
  const chip = (on, cls, text) => `<span class="chip ${cls} ${on ? "" : "off"}" data-term="${text.split(" ")[0]}">${text}: ${on ? "có" : "không"}</span>`;
  const reasons = (c.reasons || []).map((reason) => `<li>${esc(reason)}</li>`).join("");
  const label = c.verdict === "inconclusive" ? "Kh\u00f4ng \u0111\u1ee7 b\u1eb1ng ch\u1ee9ng" : c.label;
  const symbol = tone === "inconclusive" ? "?" : tone === "block" ? "\u2715" : tone === "bypass" ? "\u25c6" : "\u2713";
  return `<div class="verdict ${tone}"><strong><span aria-hidden="true">${symbol}</span> ${esc(label)}</strong>
    <div class="chips">
      ${chip(c.detected, "block", "detected (SQLi/XSS)")}
      ${chip(c.blocked, "block", "blocked")}
      ${chip(c.true_bypass, "bypass", "true_bypass")}
      ${chip(c.pass_without_effect, "pwe", "pass_without_effect")}
      ${c.effect_hypothetical ? '<span class="chip pwe">effect_hypothetical: có</span>' : ""}
    </div>
    ${reasons ? `<ul class="reasons">${reasons}</ul>` : ""}</div>`;
}

const svgNS = "http://www.w3.org/2000/svg";
function svgNode(tag, attrs = {}, value = "") {
  const el = document.createElementNS(svgNS, tag);
  for (const [key, val] of Object.entries(attrs)) el.setAttribute(key, String(val));
  if (value) el.textContent = value;
  return el;
}

function stageSummary(stage) {
  const d = stage?.detail || {};
  if (!stage) return "No stage data";
  if (stage.id === "crs") return `CRS: ${d.state || "?"}; rules ${(d.rule_ids || []).join(", ") || "none"}; anomaly ${d.anomaly_score ?? "n/a"}; ${(d.messages || []).map((m) => m.message || m).join("; ")}`;
  if (stage.id === "ml") return `ML: ${d.state || "?"}; ${JSON.stringify(d.scores || {})}`;
  if (stage.id === "app") return `App direct control: ${d.state || "?"}; SQL ${d.query || "n/a"}; rows ${JSON.stringify(d.row_ids ?? [])}`;
  return String(stage.title || stage.id);
}

function renderPipeline(data, target = $("journey-pipeline")) {
  target.replaceChildren();
  const classification = data.classification || {};
  const inconclusive = classification.verdict === "inconclusive";
  const stages = new Map((data.stages || []).map((stage) => [stage.id, stage]));
  const entries = [
    ["client", "Client"], ["crs", "CRS"], ["ml", "ML"], ["app", "App"], ["db", "DB"],
  ];
  const svg = svgNode("svg", {viewBox: "0 0 1000 165", role: "img", "aria-label": "Client to database request pipeline"});
  svg.append(svgNode("line", {x1: 80, x2: 920, y1: 70, y2: 70, class: "pipeline-track"}));
  const tones = [];
  for (const [index, [id, label]] of entries.entries()) {
    const stage = stages.get(id);
    const detail = stage?.detail || {};
    const meta = detail.evidence || {};
    const state = detail.state;
    const tone = inconclusive ? "inconclusive" : state === "BLOCK" ? "block" :
      state === "UPSTREAM_ERROR" || state === "TIMEOUT" || (meta.status && meta.status !== "FRESH") ? "inconclusive" :
      state === "ALLOW" || state === "OK" ? "allow" : "neutral";
    tones.push(tone);
    const x = 80 + index * 210;
    const group = svgNode("g", {class: `pipeline-node tone-${tone}`, tabindex: "0", role: "button", "aria-label": `${label}: ${tone}`});
    group.append(svgNode("circle", {cx: x, cy: 70, r: 26}));
    group.append(svgNode("text", {x, y: 76, "text-anchor": "middle", class: "pipeline-icon"}, ["1", "2", "3", "4", "5"][index]));
    group.append(svgNode("text", {x, y: 122, "text-anchor": "middle", class: "pipeline-label"}, label));
    const summary = id === "db" ? "DB effect is shown only when app evidence is verified" : stageSummary(stage);
    group.append(svgNode("title", {}, summary));
    const focus = () => document.querySelector(`#journey-stages [data-stage="${id === "db" ? "app" : id}"]`)?.scrollIntoView({behavior: "smooth", block: "nearest"});
    group.addEventListener("click", focus);
    group.addEventListener("keydown", (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); focus(); } });
    svg.append(group);
  }
  let stop = 4;
  if (tones[1] === "block" || tones[1] === "inconclusive") stop = 1;
  else if (tones[2] === "block" || tones[2] === "inconclusive") stop = 2;
  else if (tones[3] === "inconclusive") stop = 3;
  const packet = svgNode("circle", {class: "pipeline-packet", cx: 80, cy: 70, r: 8});
  svg.append(packet);
  target.append(svg);
  requestAnimationFrame(() => packet.setAttribute("cx", String(80 + stop * 210)));
  const notes = document.createElement("p");
  notes.className = inconclusive ? "pipeline-warning" : "pipeline-caption";
  notes.textContent = inconclusive ? `Warning: insufficient evidence. ${(classification.reasons || []).join("; ")}` :
    classification.effect_hypothetical ? "App effect is direct-control only: hypothetical on the WAF path." : "Click or hover over each stage for details.";
  target.append(notes);
  const latency = (data.stages || []).filter((stage) => Number.isFinite(stage.detail?.elapsed_ms));
  if (latency.length) {
    const row = document.createElement("div"); row.className = "latency-row";
    const max = Math.max(...latency.map((stage) => stage.detail.elapsed_ms), 1);
    for (const stage of latency) {
      const item = document.createElement("span");
      item.textContent = `${stage.title}: ${stage.detail.elapsed_ms.toFixed(1)} ms`;
      item.style.width = `${Math.max(12, stage.detail.elapsed_ms / max * 100)}%`;
      row.append(item);
    }
    target.append(row);
  }
}

async function runJourney(presetId) {
  const sequence = ++journeySequence;
  $("journey-stages").innerHTML = '<div class="skeleton" aria-label="Loading request"></div>';
  $("journey-verdict").textContent = "Loading request...";
  const preset = presets.find((p) => p.case_id === presetId);
  const payload = preset && presetId !== "custom"
    ? {case_id: preset.case_id, mode: $("journey-mode").value}
    : {path: $("journey-path").value, query: $("journey-query").value, mode: $("journey-mode").value};
  const data = await api("/api/journey", payload);
  if (sequence !== journeySequence) return;
  currentRequest = data.request;
  $("journey-line").textContent = `${data.request.method} ${data.request.raw_target}`;
  renderPipeline(data);
  $("journey-stages").innerHTML = data.stages.map((stage) => stageCard(stage, data.classification)).join("");
  $("journey-verdict").innerHTML = verdictCard(data.classification);
  enhanceTerms($("journey-stages")); enhanceTerms($("journey-verdict"));
  const cards = [...document.querySelectorAll(".stage")];
  cards.forEach((card, index) => setTimeout(() => {
    card.classList.add("hot");
    setTimeout(() => card.classList.remove("hot"), 700);
  }, index * 350));
}

function presetOptions(select) {
  select.innerHTML = '<option value="custom">Tuỳ chỉnh — tự nhập payload</option>' + presets.map((p) =>
    `<option value="${esc(p.case_id)}">${esc(p.case_id)} · ${esc(p.technique)} · ${esc(p.label)}</option>`).join("");
}

function fillFromPreset(select, pathId = "journey-path", queryId = "journey-query") {
  const preset = presets.find((p) => p.case_id === select.value);
  if (!preset) return;
  $(pathId).value = preset.path;
  $(queryId).value = paramsToQuery(preset.params);
}

let compareBusy = false;
async function runCompare() {
  const caseId = $("journey-preset").value;
  if (!presets.some((p) => p.case_id === caseId) || compareBusy) return;
  compareBusy = true;
  const button = $("journey-compare"); button.disabled = true;
  $("compare-panel").hidden = false;
  $("compare-summary").textContent = "Loading two correlated requests...";
  try {
    const crs = await api("/api/journey", {case_id: caseId, mode: "crs"});
    const hybrid = await api("/api/journey", {case_id: caseId, mode: "hybrid"});
    if ($("journey-preset").value !== caseId) { $("compare-panel").hidden = true; return; }
    renderPipeline(crs, $("compare-crs"));
    renderPipeline(hybrid, $("compare-hybrid"));
    $("compare-crs-verdict").innerHTML = verdictCard(crs.classification);
    $("compare-hybrid-verdict").innerHTML = verdictCard(hybrid.classification);
    enhanceTerms($("compare-crs-verdict")); enhanceTerms($("compare-hybrid-verdict"));
    const a = crs.classification.verdict, b = hybrid.classification.verdict;
    $("compare-summary").textContent = a === "inconclusive" || b === "inconclusive"
      ? `Insufficient evidence to compare: CRS-only ${a}, Hybrid ${b}.`
      : `Observed verdicts: CRS-only ${a}; Hybrid ${b}.`;
  } finally {
    compareBusy = false; button.disabled = false;
  }
}

async function runXray() {
  const data = await api("/api/xray", {param: $("xray-param").value, value: $("xray-value").value,
    duplicate_value: $("xray-duplicate").value});
  $("xray-blocks").innerHTML = Object.entries(data.blocks).map(([name, block]) => `
    <div class="card"><h4>${name === "single" ? "Single parameter" : "Nhân đôi tham số"}</h4>
      <div class="request-line">${esc(block.request)}</div>
      <div class="cols3">
        <div><h5>WAF thấy</h5>HTTP ${esc(block.waf_sees.http_status)} · ${esc(block.waf_sees.state)}<br>
          rule: ${(block.waf_sees.rule_ids || []).map(esc).join(", ") || "—"}
          ${(block.waf_sees.messages || []).map((m) => `<div class="muted">${esc(m)}</div>`).join("")}
          <div class="muted">evidence: ${esc((block.waf_sees.evidence || {}).status || "?")}</div></div>
        <div><h5>Flask thấy</h5>${esc(JSON.stringify(block.flask_sees.parsed_pairs ?? "—"))}<br>
          <span class="muted">${esc(block.flask_sees.parser ?? "")}</span>
          <div class="muted">evidence: ${esc((block.flask_sees.evidence || {}).status || "?")}</div></div>
        <div><h5>MySQL thực thi</h5><code>${esc(block.mysql_executes.query ?? "—")}</code><br>
          rows ${esc(JSON.stringify(block.mysql_executes.row_ids ?? "—"))} vs ref ${esc(JSON.stringify(block.mysql_executes.reference_row_ids ?? "—"))}<br>
          effect: ${block.mysql_executes.semantic_effect == null ? "chưa xác minh" : block.mysql_executes.semantic_effect ? "có" : "không"}</div>
      </div></div>`).join("");
  const tri = (value, yes, no) => value == null ? "KHÔNG so sánh được" : value ? yes : no;
  $("xray-conclusion").innerHTML = `<strong>${esc(tri(data.conclusion.duplication_changes_waf, "Nhân đôi CÓ đổi WAF", "Nhân đôi KHÔNG đổi WAF"))}</strong>
    · ${esc(tri(data.conclusion.duplication_changes_db_rows, "CÓ đổi row DB", "KHÔNG đổi row DB"))}<br>${esc(data.conclusion.text)}`;
}

function outcomeClass(outcome) {
  return outcome === "inconclusive" ? "tag-inconclusive" : outcome === "true_bypass" ? "tag-bypass" : outcome === "pass_without_effect" ? "tag-pwe" :
    outcome && outcome.includes("blocked") ? "tag-block" : "tag-allow";
}

async function runReplay(runOverride, techniqueOverride) {
  if (runOverride) $("replay-run").value = runOverride;
  const run = $("replay-run").value;
  let data = await api(`/api/replay?run=${encodeURIComponent(run)}`);
  const requestedTechnique = techniqueOverride ?? $("replay-tech").value;
  if ($("replay-tech").dataset.run !== run) {
    $("replay-tech").innerHTML = '<option value="">tất cả</option>' +
      (data.techniques || []).map((t) => `<option>${esc(t)}</option>`).join("");
    $("replay-tech").dataset.run = run;
  }
  $("replay-tech").value = (data.techniques || []).includes(requestedTechnique) ? requestedTechnique : "";
  const technique = $("replay-tech").value;
  if (technique) data = await api(`/api/replay?run=${encodeURIComponent(run)}&technique=${encodeURIComponent(technique)}`);
  $("replay-hash").innerHTML = data.hash_match
    ? `<span class="hash-ok">SHA-256 khớp</span> (${esc(data.hash_source)}) ${esc(data.source)} · ${esc(data.run)} · ${esc(data.mode)}`
    : `<span class="hash-bad">CẢNH BÁO: SHA-256 LỆCH!</span><br>expected ${esc(data.hash_expected)} (CRLF) / ${esc(data.hash_expected_lf)} (LF)<br>actual ${esc(data.hash_actual)} (CRLF) / ${esc(data.hash_actual_lf)} (LF)`;
  $("replay-summary").textContent = `${data.rows_total} rows · PL ${JSON.stringify(data.per_pl)} · outcomes ${JSON.stringify(data.outcomes)}`;
  $("replay-table").innerHTML = `<thead><tr><th>Case</th><th>PL</th><th>Kỹ thuật</th><th>Label</th><th>Outcome</th><th>detected</th><th>true_bypass</th><th>effect</th><th>Rule IDs</th></tr></thead><tbody>` +
    data.rows.map((r) => `<tr><td>${esc(r.case_id)}</td><td class="num">${esc(r.pl)}</td><td>${esc(r.technique)}</td>
      <td>${esc(r.label)}</td><td class="${outcomeClass(r.outcome)}">${esc(r.outcome)}</td>
      <td>${esc(r.detected)}</td><td>${esc(r.true_bypass)}</td><td>${esc(r.semantic_effect)}</td>
      <td>${esc((r.rule_ids || []).join(", ") || "—")}</td></tr>`).join("") + "</tbody>";
}

async function runMatrix() {
  const presetId = $("matrix-preset").value;
  const preset = presets.find((p) => p.case_id === presetId);
  const body = preset && presetId !== "custom" ? {case_id: presetId}
    : {path: $("matrix-path").value, query: $("matrix-query").value};
  const data = await api("/api/matrix", body);
  if (!data.available) {
    $("matrix-note").innerHTML = `${esc(data.reason)} <button id="matrix-to-replay" type="button">Mở Replay</button>`;
    $("matrix-table").innerHTML = "";
    const fallback = $("matrix-to-replay");
    if (fallback) fallback.onclick = () => { showTab("replay"); guard(runReplay); };
    return;
  }
  $("matrix-note").textContent = `Request: ${data.request}`;
  $("matrix-table").innerHTML = `<thead><tr><th>PL</th><th>CRS-only</th><th>ML-only</th><th>Hybrid</th><th>CRS HTTP</th><th>ML HTTP</th></tr></thead><tbody>` +
    data.cells.map((c) => `<tr><td>${esc(c.pl)}</td>
      <td class="${c.crs_only === "block" ? "tag-block" : c.crs_only === "allow" ? "tag-allow" : "tag-inconclusive"}">${esc(c.crs_only)}</td>
      <td class="${c.ml_only === "block" ? "tag-block" : c.ml_only === "allow" ? "tag-allow" : "tag-inconclusive"}">${esc(c.ml_only)}</td>
      <td class="${c.hybrid === "block" ? "tag-block" : c.hybrid === "allow" ? "tag-allow" : "tag-inconclusive"}">${esc(c.hybrid)}</td>
      <td class="num">${esc(c.crs_status)}</td><td class="num">${esc(c.ml_status)}</td></tr>`).join("") + "</tbody>";
}

async function runExplain() {
  const data = await api("/api/explain", {text: $("explain-text").value});
  if (!data.available) {
    $("explain-note").textContent = data.reason;
    $("explain-out").innerHTML = "";
    return;
  }
  $("explain-note").textContent = `${data.model_version} · ${data.note}`;
  $("explain-out").innerHTML = Object.entries(data.top_contributions).map(([label, items]) => `
    <div class="card"><h4>${esc(label)}</h4><table><thead><tr><th>n-gram</th><th>tf-idf</th><th>weight</th><th>đóng góp</th></tr></thead>
    <tbody>${items.map((i) => `<tr><td><code>${esc(i.ngram)}</code></td><td class="num">${i.tfidf}</td><td class="num">${i.weight}</td><td class="num">${i.contribution}</td></tr>`).join("")}</tbody></table></div>`).join("");
}

async function runFp() {
  const data = await api("/api/fp");
  $("fp-table").innerHTML = `<thead><tr><th>#</th><th>Không dấu</th><th>Có dấu</th><th>PL1 bị chặn</th><th>PL2 bị chặn</th><th>PL3 bị chặn</th></tr></thead><tbody>` +
    data.pairs.map(([plain, accented], index) => {
      const cells = ["1", "2", "3"].map((pl) => {
        const row = data.per_pair[index] && data.per_pair[index].find((r) => r.pl === pl);
        return `<td>${row ? esc(row.plain_blocked + "/" + row.plain_total + " · " + row.accented_blocked + "/" + row.accented_total) : "—"}</td>`;
      }).join("");
      return `<tr><td class="num">${index + 1}</td><td>${esc(plain)}</td><td>${esc(accented)}</td>${cells}</tr>`;
    }).join("") + "</tbody>";
  $("fp-note").textContent = `${data.rows} quan sát · ${data.source}`;
}

async function runAdversarial() {
  const data = await api("/api/adversarial");
  if (!data.available) {
    $("adv-note").textContent = data.reason;
    $("adv-chart").innerHTML = "";
    $("adv-table").innerHTML = "";
    return;
  }
  $("adv-note").textContent = `Run ${data.run_id} · ${data.note}`;
  const width = 760, height = 260, pad = 36;
  const rounds = Math.max(...data.seeds.map((s) => s.history.length - 1), 1);
  const x = (round) => pad + (width - 2 * pad) * round / rounds;
  const y = (score) => height - pad - (height - 2 * pad) * score;
  const colors = ["line1", "line2", "line3"];
  const dashes = ["", "7 4", "2 3"];
  const shapes = ["●", "■", "▲"];
  $("adv-chart").innerHTML = `<div class="legend">${data.seeds.map((seed, index) =>
      `<span class="chart-key"><span class="${colors[index % 3]}">${shapes[index % 3]}</span> seed ${index + 1}</span>`).join("")}</div>
    <svg viewBox="0 0 ${width} ${height}" width="100%" role="img" aria-label="ML score theo vòng đột biến, mỗi seed có nét đứt riêng">
    <line class="axis" x1="${pad}" y1="${y(0)}" x2="${width - pad}" y2="${y(0)}"/>
    <line class="axis" x1="${pad}" y1="${y(0.5)}" x2="${width - pad}" y2="${y(0.5)}" stroke-dasharray="4 4"/>
    <text x="${width - pad - 60}" y="${y(0.5) - 6}" font-size="12">threshold 0.5</text>
    ${data.seeds.map((seed, index) => `<polyline fill="none" stroke-width="2.5" class="${colors[index % colors.length]}"
      stroke-dasharray="${dashes[index % dashes.length]}"
      points="${seed.history.map((h) => `${x(h.round)},${y(h.best_score)}`).join(" ")}">
      <title>seed ${index + 1}: ${esc(seed.seed)}</title></polyline>`).join("")}
  </svg>`;
  $("adv-table").innerHTML = `<thead><tr><th>Seed</th><th>Initial</th><th>Best</th><th>True bypass ML</th><th>True bypass Hybrid PL1</th></tr></thead><tbody>` +
    data.seeds.map((s, index) => `<tr><td><span class="tag-${["allow", "bypass", "pwe"][index % 3]}">${shapes[index % 3]}</span> <code>${esc(s.seed)}</code></td>
      <td class="num">${s.initial_score.toFixed(4)}</td><td class="num">${s.best_score.toFixed(4)}</td>
      <td class="num">${esc(s.true_bypass_ml)}</td><td class="num">${esc(s.true_bypass_hybrid)}</td></tr>`).join("") + "</tbody>";
}

const presenterSteps = [
  {title: "1. Benign baseline", desc: "Preset hpp-ben-001, Hybrid (v1.21). Request hợp lệ được cho qua.", note: "Cho thấy một request benign bình thường không bị chặn ở PL1; đây là baseline trước các ca tấn công.", tab: "journey", preset: "hpp-ben-001", mode: "hybrid"},
  {title: "2. HPP: CRS direct", desc: "Preset hpp-mal-004, CRS-only. Kiểm tra HTTP và bằng chứng app.", note: "Trong run locked 37 (v1.21 giữ kết quả giống v1.19), CRS direct vẫn cho qua hpp-mal-004 ở PL1/PL2 và app ghi nhận row khác reference; đây là true bypass của CRS direct, không phải Hybrid.", tab: "journey", preset: "hpp-mal-004", mode: "crs"},
  {title: "3. HPP: Hybrid", desc: "Cùng hpp-mal-004 qua CRS → ML v1.21.", note: "Hybrid chuyển request qua ML v1.21 và ML chặn (locked 37 hybrid 0 true bypass); không dùng con số 0,95.", tab: "journey", preset: "hpp-mal-004", mode: "hybrid"},
  {title: "4. Double encoding", desc: "Preset de-mal-001; CRS chặn request trước khi tới app.", note: "Giá trị %27 được URL-encode thành %2527 trên wire; CRS nhận diện SQLi và chặn bằng rule 942100. Đây là minh họa request bị chặn, không phải bypass hay hiệu ứng khai thác ở app.", tab: "journey", preset: "de-mal-001", mode: "hybrid"},
  {title: "5. Case variation + SQL comment", desc: "Preset cc-mal-001 qua Hybrid v1.21.", note: "Payload thay whitespace bằng SQL comment và đổi kiểu chữ keyword. Quan sát lớp nào chặn request; đây là case đại diện CC, không suy rộng từ một ca sang mọi biến thể.", tab: "journey", preset: "cc-mal-001", mode: "hybrid"},
  {title: "6. XSS live (HPP duplicate)", desc: "Preset xss-hpp-mal-001 qua Hybrid v1.21.", note: "Kiểm tra XSS bị CRS/ML chặn; browser execution dùng Playwright oracle riêng, HTTP 200 không được tính là bypass. v1.19b (lịch sử) có 80 malicious XSS (40 executable + 40 non-executing) và 80 benign XSS; 160/160 XSS controls đạt.", tab: "journey", preset: "xss-hpp-mal-001", mode: "hybrid"},
  {title: "7. Parsing discrepancy: V1.19B replay", desc: "Replay V1.19B CAND-B Hybrid, lọc parsing-discrepancy; đủ PL1–PL3.", note: "Replay evidence 320-case mixed corpus của v1.19 (Hybrid true bypass 0; đối chiếu V1.19B BASE-B và V1.16 RUN-B lịch sử). Đây là replay evidence, không phải live replay request.", tab: "replay", replayRun: "V1.19B CAND-B", replayTechnique: "parsing-discrepancy"},
  {title: "8. Parser X-ray: HPP control", desc: "So sánh parser/app/DB ở ca hpp-mal-004 và control một tham số.", note: "Dùng X-ray để giải thích vì sao 1+1 tạo kết quả DB khác reference. Đây là cơ chế arithmetic blind spot; không gọi là bằng chứng parser mismatch kiểu khác nếu chưa có evidence.", tab: "xray"},
  {title: "9. Ma trận PL / Hybrid", desc: "Preset hpp-mal-004: so CRS-only, ML-only và Hybrid trên PL1–PL3.", note: "Tăng PL giúp CRS chặn thêm nhưng có thể tăng false positive. Dùng kết quả live của một preset làm minh họa cơ chế, không gọi nó là tổng kết toàn corpus.", tab: "matrix", matrix: "hpp-mal-004"},
  {title: "10. Replay bốn nhóm C4 + XSS/SQLi", desc: "Mở V1.19B CAND-B (320 mixed cases), xem bảng tổng thể rồi lọc HPP, DE, CC hoặc parsing-discrepancy.", note: "Bảng này có 960 dòng (320 case × 3 PL) của v1.19 Hybrid; đối chiếu V1.19B BASE-B (v1.16 baseline) và V1.19B CAND-A (direct CRS) hoặc V1.16 RUN-B lịch sử.", tab: "replay", replayRun: "V1.19B CAND-B", replayTechnique: ""},
];
let presenterIndex = 0;

function prepareStep(step) {
  if (step.preset) {
    $("journey-preset").value = step.preset;
    $("journey-compare").hidden = false;
    if (step.mode) $("journey-mode").value = step.mode;
    fillFromPreset($("journey-preset"));
  }
  if (step.matrix) {
    $("matrix-preset").value = step.matrix;
    fillFromPreset($("matrix-preset"), "matrix-path", "matrix-query");
  }
}

async function executeStep(step) {
  prepareStep(step);
  if (step.tab === "journey") await runJourney(step.preset);
  else if (step.tab === "xray") await runXray();
  else if (step.tab === "matrix") await runMatrix();
  else if (step.tab === "replay") await runReplay(step.replayRun, step.replayTechnique);
}

let overviewRun = 0;
async function openOverviewStep(index) {
  const step = presenterSteps[index];
  if (!step) return;
  const run = ++overviewRun;
  presenterIndex = index;
  showTab(step.tab);
  await executeStep(step);
  if (run !== overviewRun) return;
}

function renderPresenter() {
  const step = presenterSteps[presenterIndex];
  $("present-step").textContent = `Bước ${presenterIndex + 1}/${presenterSteps.length}`;
  $("present-title").textContent = step.title;
  $("present-desc").textContent = step.desc;
  $("present-note").textContent = step.note;
  document.querySelectorAll("#present-dots button").forEach((dot, i) => { dot.classList.toggle("active", i === presenterIndex); dot.setAttribute("aria-current", i === presenterIndex ? "step" : "false"); });
}

function renderPresenterDots() {
  const root = $("present-dots"); root.replaceChildren();
  presenterSteps.forEach((step, index) => {
    const button = document.createElement("button"); button.type = "button";
    button.textContent = String(index + 1); button.setAttribute("aria-label", step.title);
    button.addEventListener("click", () => guard(goToPresenter, index));
    root.append(button);
  });
}

let journeySequence = 0;
let presenterRun = 0;

async function goPresenter(delta) {
  return goToPresenter(Math.min(presenterSteps.length - 1, Math.max(0, presenterIndex + delta)));
}

async function goToPresenter(index) {
  presenterIndex = Math.min(presenterSteps.length - 1, Math.max(0, index));
  ++journeySequence;
  const step = presenterSteps[presenterIndex];
  const run = ++presenterRun;  // bấm nhanh sẽ có nhiều lượt chồng nhau: chỉ lượt mới nhất được ghi DOM
  renderPresenter();
  $("present-live").innerHTML = '<p class="muted">Đang chạy…</p>';
  $("present-live").setAttribute("aria-busy", "true");
  let html = "";
  try {
    prepareStep(step);
    if (step.tab === "journey") {
      await runJourney(step.preset);
      html = `<div class="request-line">${esc($("journey-line").textContent)}</div>` +
        $("journey-stages").innerHTML + $("journey-verdict").innerHTML;
    } else if (step.tab === "xray") {
      await runXray();
      html = $("xray-blocks").innerHTML + $("xray-conclusion").innerHTML;
    } else if (step.tab === "matrix") {
      await runMatrix();
      html = `<p class="muted">${esc($("matrix-note").textContent)}</p>` + $("matrix-table").outerHTML;
    } else if (step.tab === "replay") {
      await runReplay(step.replayRun, step.replayTechnique);
      html = $("replay-hash").outerHTML + $("replay-summary").outerHTML + $("replay-table").outerHTML;
    }
  } catch (error) {
    if (run !== presenterRun) return;
    $("present-live").setAttribute("aria-busy", "false");
    $("present-live").innerHTML = `<p class="tag-block">Lỗi: ${esc(error.message)}</p>`;
    return;
  }
  if (run !== presenterRun) return;  // đã có lượt mới hơn
  $("present-live").setAttribute("aria-busy", "false");
  $("present-live").innerHTML = html;
}

async function loadStatus() {
  status = await api("/api/status");
  $("mode-badge").textContent = status.mode;
  $("mode-badge").className = "badge " + status.mode.toLowerCase();
  $("model-version").textContent = status.model_version || "?";
  $("crs-pl").textContent = status.crs_pl;
  $("overview-mode").textContent = status.mode;
  $("overview-model").textContent = status.model_version || "?";
  $("overview-pl").textContent = status.crs_pl;
}

async function boot() {
  renderPresenterDots();
  $("glossary-open").addEventListener("click", openGlossary);
  $("glossary-close").addEventListener("click", () => $("glossary-panel").close());
  $("glossary-panel").addEventListener("close", () => $("glossary-open").focus());
  enhanceTerms();
  document.querySelectorAll("nav button").forEach((button) =>
    button.addEventListener("click", () => showTab(button.dataset.tab)));
  presets = await api("/api/presets");
  presetOptions($("journey-preset"));
  presetOptions($("matrix-preset"));
  if (presets.length) { // Tuỳ chỉnh đứng đầu danh sách, nhưng mặc định vẫn chọn preset đầu để mở demo đúng kịch bản
    $("journey-preset").value = presets[0].case_id;
    $("matrix-preset").value = presets[0].case_id;
  }
  fillFromPreset($("journey-preset"));
  fillFromPreset($("matrix-preset"), "matrix-path", "matrix-query");
  $("journey-preset").addEventListener("change", (event) => {
    fillFromPreset($("journey-preset"));
    $("journey-compare").hidden = event.target.value === "custom";
    if (event.target.value === "custom") $("journey-query").focus();
  });
  $("matrix-preset").addEventListener("change", (event) => {
    fillFromPreset($("matrix-preset"), "matrix-path", "matrix-query");
    if (event.target.value === "custom") $("matrix-query").focus();
  });
  $("journey-run").addEventListener("click", () => guard(runJourney, $("journey-preset").value));
  $("journey-compare").addEventListener("click", () => guard(runCompare));
  for (const id of ["journey-path", "journey-query"])
    $(id).addEventListener("input", () => { $("journey-preset").value = "custom"; $("journey-compare").hidden = true; });
  for (const id of ["matrix-path", "matrix-query"])
    $(id).addEventListener("input", () => { $("matrix-preset").value = "custom"; });
  $("xray-run").addEventListener("click", () => guard(runXray));
  $("replay-load").addEventListener("click", () => guard(runReplay));
  $("replay-run").addEventListener("change", () => guard(runReplay));
  $("replay-tech").addEventListener("change", () => guard(runReplay));
  $("matrix-run").addEventListener("click", () => guard(runMatrix));
  $("explain-run").addEventListener("click", () => guard(runExplain));
  $("fp-load").addEventListener("click", () => guard(runFp));
  $("adv-load").addEventListener("click", () => guard(runAdversarial));
  $("present-prev").addEventListener("click", () => goPresenter(-1));
  $("present-next").addEventListener("click", () => goPresenter(1));
  document.querySelectorAll(".overview-card").forEach((card) =>
    card.addEventListener("click", () => guard(openOverviewStep, Number(card.dataset.step))));
  document.addEventListener("keydown", (event) => {
    if (!$("tab-presenter").classList.contains("active")) return;
    if (event.target.closest("input, textarea, select, [contenteditable]")) return;
    if (event.key === "ArrowRight") goPresenter(1);
    if (event.key === "ArrowLeft") goPresenter(-1);
  });
  $("mode-toggle").addEventListener("click", () => { showTab("replay"); guard(runReplay); });
  await loadStatus();
  renderPresenter();
  guard(runJourney, $("journey-preset").value);
}

function showToast(message) {
  const toast = $("toast");
  toast.textContent = message;
  toast.classList.add("show");
  clearTimeout(toast.hideTimer);
  toast.hideTimer = setTimeout(() => toast.classList.remove("show"), 8000);
}

async function guard(fn, ...args) {
  try { await fn(...args); }
  catch (error) {
    showToast("Lỗi: " + error.message + " — bật lab bằng `docker compose up -d --wait` hoặc chuyển sang tab Replay.");
  }
}

boot();
