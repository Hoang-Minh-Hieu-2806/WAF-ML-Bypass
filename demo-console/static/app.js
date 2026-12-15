const $ = (id) => document.getElementById(id);
const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (c) => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));

// Định nghĩa lấy từ report/final-report-t03.md §3 và report/DEMO.md, viết ngắn cho demo.
const GLOSSARY = {
  detected: "WAF hoặc ML gán nhãn request là tấn công, kể cả khi sau đó không chặn.",
  blocked: "Quyết định chặn có hiệu lực trên đường đi của request (CRS hoặc ML trả HTTP 403).",
  true_bypass: "Payload qua WAF không bị chặn và ứng dụng tạo effect tấn công xác minh được (semantic_effect=true), có evidence liên kết request → WAF → app.",
  pass_without_effect: "Request đi qua WAF nhưng không tạo effect tấn công; không được tính là bypass.",
  anomaly_score: "Điểm cộng dồn của CRS cho request; vượt ngưỡng cấu hình thì CRS chặn (rule 949110).",
  paranoia_level: "Mức độ nghiêm ngặt của CRS: PL1 ít rule nhất, PL3 nhiều rule hơn và dễ chặn nhầm hơn.",
  degraded: "ML-WAF đang chạy fallback (stub/regex) thay vì model thật vì không nạp được artifact.",
  semantic_effect: "Ứng dụng thực sự bị tác động: MySQL trả row khác reference, hoặc browser thực thi payload XSS.",
};

function enhanceTerms(root = document) {
  root.querySelectorAll("[data-term]").forEach((element) => {
    if (element.dataset.enhanced || !GLOSSARY[element.dataset.term]) return;
    element.dataset.enhanced = "1";
    element.classList.add("term");
    if (!element.hasAttribute("tabindex")) element.tabIndex = 0;
    const mark = document.createElement("span");
    mark.className = "term-q";
    mark.setAttribute("aria-hidden", "true");
    mark.textContent = "?";
    const tip = document.createElement("span");
    tip.className = "term-tip";
    tip.setAttribute("role", "tooltip");
    tip.textContent = GLOSSARY[element.dataset.term];
    element.append(mark, tip);
  });
}

function openGlossary() {
  $("glossary-list").innerHTML = Object.entries(GLOSSARY).map(([term, definition]) =>
    `<div class="glossary-entry"><h3><code>${esc(term)}</code></h3><p>${esc(definition)}</p></div>`).join("");
  $("glossary-panel").hidden = false;
  $("glossary-backdrop").hidden = false;
  $("glossary-open").setAttribute("aria-expanded", "true");
  $("glossary-close").focus();
}

function closeGlossary() {
  $("glossary-panel").hidden = true;
  $("glossary-backdrop").hidden = true;
  $("glossary-open").setAttribute("aria-expanded", "false");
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
let currentJourney = null;
let journeyRun = 0;
let presenterIndex = 0;

function paramsToQuery(params) {
  const search = new URLSearchParams();
  for (const [key, value] of params) search.append(key, value);
  return search.toString();
}

function showTab(name) {
  document.querySelectorAll("nav button").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.id === "tab-" + name));
  if (name === "presenter") renderPresenter();
}

function scoreBars(scores) {
  if (!scores || typeof scores !== "object") return "";
  return '<div class="bars">' + Object.entries(scores).map(([label, value]) => `
    <div class="bar-row"><span>${esc(label)}</span>
    <div class="bar"><span style="width:${(value * 100).toFixed(1)}%"></span></div>
    <span>${(value * 100).toFixed(1)}%</span></div>`).join("") + "</div>";
}

function stageCard(stage) {
  const d = stage.detail || {};
  const elapsed = typeof stage.elapsed_ms === "number" ? ` · ${formatMs(stage.elapsed_ms)}` : "";
  let body = "";
  if (stage.id === "client") body = `<p>${esc(d)}</p>`;
  else if (stage.id === "crs") {
    body = `<dl>
      <dt>Quyết định</dt><dd class="${d.decision === "block" ? "tag-block" : "tag-allow"}">${esc(d.decision || "?")} (HTTP ${esc(d.http_status)})</dd>
      <dt>Rule IDs</dt><dd>${(d.rule_ids || []).map(esc).join(", ") || "—"}</dd>
      <dt data-term="anomaly_score">Anomaly score</dt><dd>${esc(d.anomaly_score ?? "—")}</dd>
      ${(d.messages || []).slice(0, 3).map((m) => `<dt>${esc(m.id)}</dt><dd>${esc(m.message)}</dd>`).join("")}
      ${d.error ? `<dt>Lỗi</dt><dd>${esc(d.error)}</dd>` : ""}
    </dl>`;
  } else if (stage.id === "ml") {
    if (d.ran === false) body = `<p class="muted">${esc(d.note)}</p>`;
    else body = `<dl>
      <dt>Quyết định</dt><dd class="${d.decision === "blocked" ? "tag-block" : "tag-allow"}">${esc(d.decision)} (HTTP ${esc(d.http_status)})</dd>
      <dt>Label</dt><dd>${esc(d.label ?? "—")} · attack ${(d.attack_score ?? 0).toFixed(3)}</dd>
      <dt>Model</dt><dd>${esc(d.model_version ?? "—")}${d.degraded ? ' · <span data-term="degraded">DEGRADED</span>' : ""}</dd>
    </dl>${scoreBars(d.scores)}`;
  } else if (stage.id === "app") {
    body = `<dl>
      <dt>HTTP</dt><dd>${esc(d.http_status)}</dd>
      <dt>Rows</dt><dd>${esc(JSON.stringify(d.rows ?? "—"))}</dd>
      <dt>Query MySQL chạy</dt><dd><code>${esc(d.query ?? "—")}</code></dd>
      <dt data-term="semantic_effect">App effect</dt><dd class="${d.semantic_effect ? "tag-bypass" : "tag-allow"}">${d.semantic_effect ? "có (semantic_effect)" : "không"}</dd>
      <dt>Row IDs</dt><dd>${esc(JSON.stringify(d.row_ids ?? []))} vs reference ${esc(JSON.stringify(d.reference_row_ids ?? []))}</dd>
      ${d.sql_error ? `<dt>SQL error</dt><dd>${esc(d.sql_error)}</dd>` : ""}
    </dl>`;
  }
  return `<div class="stage"><h3>${esc(stage.title)}<span class="muted">${esc(elapsed)}</span></h3>${body}</div>`;
}

function formatMs(value) {
  if (typeof value !== "number") return "—";
  return value >= 1000 ? (value / 1000).toFixed(2) + " s" : value.toFixed(1) + " ms";
}

function pipelineNodes(data) {
  const stages = Object.fromEntries((data.stages || []).map((stage) => [stage.id, stage]));
  const nodes = [];
  const skipped = [];
  for (const id of ["client", "crs", "ml", "app"]) {
    const stage = stages[id];
    if (!stage) {
      if (id === "crs") skipped.push("CRS không bật trong mode ML-only.");
      if (id === "ml") {
        skipped.push(data.mode === "crs" ? "ML-WAF không bật trong mode CRS-only."
          : "ML-WAF không chạy ở lần này.");
      }
      continue;
    }
    if (stage.detail && stage.detail.ran === false) {
      skipped.push(`${stage.title}: ${stage.detail.note || "không chạy"}.`);
      continue; // stage không chạy thì không vẽ node
    }
    nodes.push({id, title: stage.title, stage, select: id});
  }
  const app = stages.app;
  if (app && app.detail && app.detail.query) {
    nodes.push({id: "db", title: "MySQL", stage: app, select: "app"});
  }
  for (const node of nodes) {
    const d = node.stage.detail || {};
    if (node.id === "client") {
      node.label = "Client";
      node.sub = "GET";
      node.state = "allow";
    } else if (node.id === "crs") {
      node.label = "CRS";
      node.state = d.decision === "block" ? "block" : "allow";
      node.sub = `${d.decision} · HTTP ${d.http_status}`;
    } else if (node.id === "ml") {
      node.label = "ML-WAF";
      node.state = d.decision === "blocked" ? "block" : "allow";
      node.sub = d.label ? `${d.label} · HTTP ${d.http_status}` : `allowed · HTTP ${d.http_status}`;
    } else if (node.id === "app") {
      node.label = "App";
      node.state = data.classification.blocked ? "direct"
        : data.classification.true_bypass ? "bypass" : "allow";
      node.sub = data.classification.blocked ? `direct · HTTP ${d.http_status}` : `HTTP ${d.http_status}`;
    } else {
      node.label = "MySQL";
      node.state = data.classification.blocked ? "direct"
        : data.classification.true_bypass ? "bypass" : "allow";
      node.sub = "query thật";
    }
  }
  const blockedIndex = nodes.findIndex((node) =>
    (node.id === "crs" && node.stage.detail.decision === "block") ||
    (node.id === "ml" && node.stage.detail.decision === "blocked"));
  return {nodes, skipped, blockedIndex};
}

function pipelineMarkup(data, animated = false) {
  const {nodes, skipped, blockedIndex} = pipelineNodes(data);
  const width = 1000, height = 190, nodeWidth = 150, nodeHeight = 80, top = 44, margin = 24;
  const gap = nodes.length > 1 ? (width - margin * 2 - nodes.length * nodeWidth) / (nodes.length - 1) : 0;
  const x = (index) => margin + index * (nodeWidth + gap);
  const stop = blockedIndex >= 0 ? blockedIndex : nodes.length - 1;
  const parts = [];
  for (let index = 1; index < nodes.length; index += 1) {
    const x1 = x(index - 1) + nodeWidth, x2 = x(index);
    const y = top + nodeHeight / 2;
    const linkState = index > stop ? "direct" : "lit";
    parts.push(`<line class="plink ${linkState}" x1="${x1}" y1="${y}" x2="${x2 - 9}" y2="${y}"/>`);
    parts.push(`<polygon class="plink-head ${linkState}" points="${x2 - 9},${y - 5} ${x2},${y} ${x2 - 9},${y + 5}"/>`);
  }
  const svgNodes = nodes.map((node, index) => {
    const nodeX = x(index), center = nodeX + nodeWidth / 2;
    const position = index < stop ? "lit" : index === stop ? "lit" : "after";
    const initial = animated ? "pending" : position;
    const hit = index === blockedIndex ? "hit" : "";
    return `<g class="pnode state-${node.state} ${initial} ${hit}" data-stage="${esc(node.select)}" data-order="${index}"
      tabindex="0" role="button" aria-label="${esc(node.label)}: ${esc(node.sub)}">
      <rect x="${nodeX}" y="${top}" width="${nodeWidth}" height="${nodeHeight}" rx="12"/>
      <circle class="pdot" cx="${nodeX + 16}" cy="${top + 16}" r="5"/>
      <text class="pnode-title" x="${center}" y="${top + 30}" text-anchor="middle">${esc(node.label)}</text>
      <text class="pnode-sub" x="${center}" y="${top + 52}" text-anchor="middle">${esc(node.sub)}</text>
      <text class="pnode-hint" x="${center}" y="${top + 68}" text-anchor="middle">bấm để xem chi tiết</text>
    </g>`;
  }).join("");
  const notes = [...skipped];
  if (blockedIndex >= 0) {
    notes.push(`Dừng tại ${nodes[blockedIndex].label}: node phía sau không nằm trên đường request bị chặn.`);
  }
  notes.push("App/DB là lời gọi trực tiếp để đọc effect, không phải đường request qua WAF.");
  return `<div class="pipeline" data-stop="${stop}">
    <svg viewBox="0 0 ${width} ${height}" role="img" aria-label="Sơ đồ pipeline Client → CRS → ML → App → MySQL">
      ${parts.join("")}${svgNodes}
    </svg></div>
    <p class="pipeline-note muted">${notes.map(esc).join(" ")}</p>`;
}

function latencyMarkup(data) {
  const measured = (data.stages || []).filter((stage) => typeof stage.elapsed_ms === "number");
  if (!measured.length) return '<p class="muted">API không trả elapsed_ms cho lần chạy này.</p>';
  const max = Math.max(...measured.map((stage) => stage.elapsed_ms), 0.001);
  return measured.map((stage) => `<div class="lat-row">
    <span class="lat-label">${esc(stage.title)}</span>
    <div class="lat-track"><span style="width:${(stage.elapsed_ms / max * 100).toFixed(1)}%"></span></div>
    <span class="lat-value">${esc(formatMs(stage.elapsed_ms))}</span></div>`).join("");
}

function selectStage(data, stageId) {
  const stage = (data.stages || []).find((item) => item.id === stageId)
    || (data.stages || [])[(data.stages || []).length - 1];
  if (!stage) return;
  $("journey-detail").innerHTML = stageCard(stage);
  document.querySelectorAll("#journey-pipeline .pnode").forEach((node) =>
    node.classList.toggle("selected", node.dataset.stage === stageId));
}

function animatePipeline(data) {
  const host = $("journey-pipeline");
  const stop = Number(host.querySelector(".pipeline").dataset.stop);
  const token = ++journeyRun;
  host.querySelectorAll(".pnode").forEach((node, index) => {
    setTimeout(() => {
      if (token !== journeyRun) return;
      node.classList.remove("pending");
      node.classList.add(index <= stop ? "lit" : "after");
      if (node.classList.contains("hit")) node.classList.add("blocked-flash");
    }, 120 + index * 180);
  });
}

function defaultStage(data) {
  return (data.stages || []).find((stage) =>
    (stage.id === "crs" && stage.detail.decision === "block") ||
    (stage.id === "ml" && stage.detail.decision === "blocked"))
    || (data.stages || []).find((stage) => stage.id === "app")
    || (data.stages || [])[(data.stages || []).length - 1];
}

function stageDecision(data, id) {
  const stage = (data.stages || []).find((item) => item.id === id);
  if (!stage) return "không bật";
  if (stage.detail.ran === false) return "không chạy";
  return stage.detail.decision ?? "—";
}

function compareConclusion(first, second) {
  const fields = [
    ["nhãn", first.classification.label, second.classification.label],
    ["detected", first.classification.detected, second.classification.detected],
    ["blocked", first.classification.blocked, second.classification.blocked],
    ["true_bypass", first.classification.true_bypass, second.classification.true_bypass],
    ["app effect", first.classification.semantic_effect, second.classification.semantic_effect],
    ["CRS", stageDecision(first, "crs"), stageDecision(second, "crs")],
    ["ML", stageDecision(first, "ml"), stageDecision(second, "ml")],
  ];
  const show = (value) => typeof value === "boolean" ? (value ? "có" : "không") : String(value);
  const diffs = fields.filter(([, left, right]) => left !== right)
    .map(([name, left, right]) => `${name}: ${show(left)} → ${show(right)}`);
  return diffs.length
    ? `Khác nhau ở ${diffs.length} trường, đọc trực tiếp từ 2 response: ${diffs.join("; ")}.`
    : "Hai lần chạy giống nhau ở nhãn, detected, blocked, true_bypass, app effect, CRS và ML.";
}

function updateCompareVisibility() {
  const presetId = $("journey-preset").value;
  const show = presetId !== "custom" && presets.some((preset) => preset.case_id === presetId);
  $("journey-compare").hidden = !show;
  if (!show) $("journey-compare-out").innerHTML = "";
}

let compareRun = 0;

async function runCompare() {
  const presetId = $("journey-preset").value;
  if (!presetId || presetId === "custom") {
    throw new Error("Chọn một preset có case_id để so sánh CRS-only với Hybrid.");
  }
  const run = ++compareRun;
  $("journey-compare-out").innerHTML = '<p class="muted">Đang chạy cùng payload 2 lần…</p>';
  const [crs, hybrid] = await Promise.all([
    api("/api/journey", {case_id: presetId, mode: "crs"}),
    api("/api/journey", {case_id: presetId, mode: "hybrid"}),
  ]);
  if (run !== compareRun) return;
  const column = (title, data) => `<div class="compare-col">
    <h3>${esc(title)} <span class="chip ${toneClass(data.classification)}">${esc(data.classification.label)}</span></h3>
    ${pipelineMarkup(data, false)}
    <div class="stage-detail">${stageCard(defaultStage(data))}</div></div>`;
  $("journey-compare-out").innerHTML = `<div class="compare-grid">${column("CRS-only", crs)}${column("Hybrid", hybrid)}</div>
    <div class="verdict ${toneClass(hybrid.classification)} compare-summary"><strong>Kết luận</strong>
      <p>${esc(compareConclusion(crs, hybrid))}</p></div>`;
  syncCompareScroll();
  enhanceTerms();
}

function syncCompareScroll() {
  const panes = [...document.querySelectorAll("#journey-compare-out .pipeline")];
  panes.forEach((pane) => pane.addEventListener("scroll", () => {
    panes.forEach((other) => { if (other !== pane) other.scrollLeft = pane.scrollLeft; });
  }, {passive: true}));
}

function renderJourney(data, animated = true) {
  currentJourney = data;
  $("journey-line").textContent = `${data.request.method} ${data.request.raw_target}`;
  $("journey-pipeline").innerHTML = pipelineMarkup(data, animated);
  $("journey-latency").innerHTML = latencyMarkup(data);
  const measured = data.stages.filter((stage) => typeof stage.elapsed_ms === "number");
  $("journey-latency-total").textContent = measured.length
    ? `· tổng ${formatMs(measured.reduce((sum, stage) => sum + stage.elapsed_ms, 0))}` : "";
  $("journey-verdict").innerHTML = verdictCard(data.classification);
  selectStage(data, defaultStage(data).id);
  enhanceTerms();
  if (animated) animatePipeline(data);
}

function toneClass(classification) {
  return classification.label === "true_bypass" ? "bypass" : classification.blocked ? "block"
    : classification.label === "benign_blocked" ? "block"
    : classification.pass_without_effect ? "pwe" : "allow";
}

function verdictCard(c) {
  const tone = toneClass(c);
  const chip = (on, cls, text, term) => `<span class="chip ${cls} ${on ? "" : "off"}" data-term="${term}">${text}: ${on ? "có" : "không"}</span>`;
  return `<div class="verdict ${tone}"><strong>${esc(c.label)}</strong>
    <div class="chips">
      ${chip(c.detected, "block", "detected", "detected")}
      ${chip(c.blocked, "block", "blocked", "blocked")}
      ${chip(c.true_bypass, "bypass", "true_bypass", "true_bypass")}
      ${chip(c.pass_without_effect, "pwe", "pass_without_effect", "pass_without_effect")}
    </div></div>`;
}

async function runJourney(presetId) {
  const preset = presets.find((p) => p.case_id === presetId);
  const payload = preset && presetId !== "custom"
    ? {case_id: preset.case_id, mode: $("journey-mode").value}
    : {path: $("journey-path").value, query: $("journey-query").value, mode: $("journey-mode").value};
  const data = await api("/api/journey", payload);
  currentRequest = data.request;
  renderJourney(data);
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

async function runXray() {
  const data = await api("/api/xray", {param: $("xray-param").value, value: $("xray-value").value,
    duplicate_value: $("xray-duplicate").value});
  $("xray-blocks").innerHTML = Object.entries(data.blocks).map(([name, block]) => `
    <div class="card"><h4>${name === "single" ? "Single parameter" : "Nhân đôi tham số"}</h4>
      <div class="request-line">${esc(block.request)}</div>
      <div class="cols3">
        <div><h5>WAF thấy</h5>HTTP ${esc(block.waf_sees.http_status)}<br>
          rule: ${(block.waf_sees.rule_ids || []).map(esc).join(", ") || "—"}
          ${(block.waf_sees.messages || []).map((m) => `<div class="muted">${esc(m)}</div>`).join("")}</div>
        <div><h5>Flask thấy</h5>${esc(JSON.stringify(block.flask_sees.parsed_pairs ?? "—"))}<br>
          <span class="muted">${esc(block.flask_sees.parser ?? "")}</span></div>
        <div><h5>MySQL thực thi</h5><code>${esc(block.mysql_executes.query ?? "—")}</code><br>
          rows ${esc(JSON.stringify(block.mysql_executes.row_ids ?? []))} vs ref ${esc(JSON.stringify(block.mysql_executes.reference_row_ids ?? []))}<br>
          <span data-term="semantic_effect">effect</span>: ${block.mysql_executes.semantic_effect ? "có" : "không"}</div>
      </div></div>`).join("");
  $("xray-conclusion").innerHTML = `<strong>${data.conclusion.duplication_changes_waf ? "Nhân đôi CÓ đổi WAF" : "Nhân đôi KHÔNG đổi WAF"}</strong>
    · ${data.conclusion.duplication_changes_db_rows ? "CÓ đổi row DB" : "KHÔNG đổi row DB"}<br>${esc(data.conclusion.text)}`;
  enhanceTerms();
}

function outcomeClass(outcome) {
  return outcome === "true_bypass" ? "tag-bypass" : outcome === "pass_without_effect" ? "tag-pwe" :
    outcome && outcome.includes("blocked") ? "tag-block" : "tag-allow";
}

async function runReplay() {
  const run = $("replay-run").value;
  const technique = $("replay-tech").value;
  const data = await api(`/api/replay?run=${encodeURIComponent(run)}&technique=${encodeURIComponent(technique)}`);
  $("replay-hash").innerHTML = data.hash_match
    ? `<span class="hash-ok">SHA-256 khớp</span> (${esc(data.hash_source)}) ${esc(data.source)} · ${esc(data.run)} · ${esc(data.mode)}`
    : `<span class="hash-bad">CẢNH BÁO: SHA-256 LỆCH!</span><br>expected ${esc(data.hash_expected)} (CRLF) / ${esc(data.hash_expected_lf)} (LF)<br>actual ${esc(data.hash_actual)} (CRLF) / ${esc(data.hash_actual_lf)} (LF)`;
  $("replay-summary").textContent = `${data.rows_total} rows · PL ${esc(JSON.stringify(data.per_pl))} · outcomes ${esc(JSON.stringify(data.outcomes))}`;
  if (!$("replay-tech").dataset.filled) {
    $("replay-tech").innerHTML = '<option value="">tất cả</option>' +
      data.techniques.map((t) => `<option>${esc(t)}</option>`).join("");
    $("replay-tech").dataset.filled = "1";
  }
  $("replay-table").innerHTML = `<thead><tr><th>Case</th><th>PL</th><th>Kỹ thuật</th><th>Label</th><th>Outcome</th><th>detected</th><th>true_bypass</th><th>effect</th><th>Rule IDs</th></tr></thead><tbody>` +
    data.rows.map((r) => `<tr><td>${esc(r.case_id)}</td><td class="num">${esc(r.pl)}</td><td>${esc(r.technique)}</td>
      <td>${esc(r.label)}</td><td class="${outcomeClass(r.outcome)}">${esc(r.outcome)}</td>
      <td>${esc(r.detected)}</td><td>${esc(r.true_bypass)}</td><td>${esc(r.semantic_effect)}</td>
      <td>${esc((r.rule_ids || []).join(", ") || "—")}</td></tr>`).join("") + "</tbody>";
  enhanceTerms();
}

async function runMatrix() {
  const presetId = $("matrix-preset").value;
  const preset = presets.find((p) => p.case_id === presetId);
  const body = preset && presetId !== "custom" ? {case_id: presetId}
    : {path: $("matrix-path").value, query: $("matrix-query").value};
  const data = await api("/api/matrix", body);
  if (!data.available) {
    $("matrix-note").textContent = data.reason;
    $("matrix-table").innerHTML = "";
    return;
  }
  $("matrix-note").textContent = `Request: ${data.request}`;
  $("matrix-table").innerHTML = `<thead><tr><th>PL</th><th>CRS-only</th><th>ML-only</th><th>Hybrid</th><th>CRS HTTP</th><th>ML HTTP</th></tr></thead><tbody>` +
    data.cells.map((c) => `<tr><td>${esc(c.pl)}</td>
      <td class="${c.crs_only === "block" ? "tag-block" : "tag-allow"}">${esc(c.crs_only)}</td>
      <td class="${c.ml_only === "block" ? "tag-block" : "tag-allow"}">${esc(c.ml_only)}</td>
      <td class="${c.hybrid === "block" ? "tag-block" : "tag-allow"}">${esc(c.hybrid)}</td>
      <td class="num">${esc(c.crs_status)}</td><td class="num">${esc(c.ml_status)}</td></tr>`).join("") + "</tbody>";
  enhanceTerms();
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
    <tbody>${items.map((i) => `<tr><td><code>${esc(i.ngram)}</code></td><td class="num">${esc(i.tfidf)}</td><td class="num">${esc(i.weight)}</td><td class="num">${esc(i.contribution)}</td></tr>`).join("")}</tbody></table></div>`).join("");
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
  $("adv-chart").innerHTML = `<svg viewBox="0 0 ${width} ${height}" width="100%" role="img" aria-label="ML score theo vòng đột biến">
    <line class="axis" x1="${pad}" y1="${y(0)}" x2="${width - pad}" y2="${y(0)}"/>
    <line class="axis" x1="${pad}" y1="${y(0.5)}" x2="${width - pad}" y2="${y(0.5)}" stroke-dasharray="4 4"/>
    <text x="${width - pad - 60}" y="${y(0.5) - 6}" font-size="12">threshold 0.5</text>
    ${data.seeds.map((seed, index) => `<polyline fill="none" stroke-width="2.5" class="${colors[index % colors.length]}"
      points="${seed.history.map((h) => `${x(h.round)},${y(h.best_score)}`).join(" ")}"/>`).join("")}
  </svg>`;
  $("adv-table").innerHTML = `<thead><tr><th>Seed</th><th>Initial</th><th>Best</th><th>True bypass ML</th><th>True bypass Hybrid PL1</th></tr></thead><tbody>` +
    data.seeds.map((s, index) => `<tr><td><span class="tag-${["allow", "bypass", "pwe"][index % 3]}">■</span> <code>${esc(s.seed)}</code></td>
      <td class="num">${s.initial_score.toFixed(4)}</td><td class="num">${s.best_score.toFixed(4)}</td>
      <td class="num">${esc(s.true_bypass_ml)}</td><td class="num">${esc(s.true_bypass_hybrid)}</td></tr>`).join("") + "</tbody>";
}

const presenterSteps = [
  {title: "1. Benign đi qua", desc: "Preset hpp-ben-001, mode Hybrid. Kỳ vọng: allow, không app effect.",
    note: "Benign: CRS cho qua ở PL1, ML gán benign. Không có app effect nên kết luận là pass_without_effect, không phải bypass.",
    tab: "journey", preset: "hpp-ben-001", mode: "hybrid"},
  {title: "2. SQLi bị chặn", desc: "Preset hpp-mal-001, mode Hybrid. Kỳ vọng: block ở CRS (942100) hoặc ML.",
    note: "SQLi/XSS bị CRS chặn ở PL1 — đúng cấu hình lab đang nộp. Request dừng ở CRS nên ML không nhìn thấy payload.",
    tab: "journey", preset: "hpp-mal-001", mode: "hybrid"},
  {title: "3. hpp-mal-004 lọt CRS", desc: "Preset hpp-mal-004, mode CRS-only. Kỳ vọng: allowed + app effect = true_bypass (CRS blind spot trên 1+1).",
    note: "CRS-only cho qua 1+1; MySQL trả row khác reference nên đây là true_bypass, không chỉ là request bị bỏ sót.",
    tab: "journey", preset: "hpp-mal-004", mode: "crs"},
  {title: "4. Cùng payload, Hybrid chặn", desc: "Preset hpp-mal-004, mode Hybrid. v1.16 ML chặn → blocked, minh hoạ phòng thủ nhiều lớp.",
    note: "Cùng payload, ML v1.16 nhận diện sqli và chặn — đây là giá trị của phòng thủ nhiều lớp.",
    tab: "journey", preset: "hpp-mal-004", mode: "hybrid"},
  {title: "5. Parser X-ray", desc: "Giải thích: WAF / Flask / MySQL nhìn thấy gì; duplication không đổi quyết định.",
    note: "WAF thấy 1+1; Flask lấy giá trị đầu tiên; MySQL nhận 1+1=2 và trả row khác reference. Nhân đôi tham số không đổi quyết định WAF.",
    tab: "xray"},
  {title: "6. Ma trận PL / Hybrid", desc: "Preset hpp-mal-004: so CRS-only, ML-only, Hybrid ở PL1–3 (fallback Replay nếu chưa có compose demo).",
    note: "CRS tăng PL chặn được nhiều hơn nhưng cũng dễ false positive hơn. Nếu chưa bật compose demo thì dùng Replay làm fallback.",
    tab: "matrix", matrix: "hpp-mal-004"},
];

function prepareStep(step) {
  if (step.preset) {
    $("journey-preset").value = step.preset;
    if (step.mode) $("journey-mode").value = step.mode;
    fillFromPreset($("journey-preset"));
    updateCompareVisibility();
  }
  if (step.matrix) {
    $("matrix-preset").value = step.matrix;
    fillFromPreset($("matrix-preset"), "matrix-path", "matrix-query");
  }
}

// Dùng chung cho Presenter và card ở tab Tổng quan: điền preset rồi chạy đúng tab.
async function runStep(step) {
  prepareStep(step);
  if (step.tab === "journey") await runJourney(step.preset);
  else if (step.tab === "xray") await runXray();
  else if (step.tab === "matrix") await runMatrix();
}

async function openOverviewStep(index) {
  presenterIndex = index;
  const step = presenterSteps[index];
  if (!step) return;
  showTab(step.tab);
  await runStep(step);
}

function renderPresenter() {
  const step = presenterSteps[presenterIndex];
  $("present-step").textContent = `Bước ${presenterIndex + 1}/${presenterSteps.length}`;
  $("present-title").textContent = step.title;
  $("present-desc").textContent = step.desc;
  $("present-note").textContent = step.note;
  document.querySelectorAll("#present-dots button").forEach((dot, index) => {
    dot.classList.toggle("active", index === presenterIndex);
    dot.setAttribute("aria-current", index === presenterIndex ? "step" : "false");
  });
}

function renderPresenterDots() {
  $("present-dots").innerHTML = presenterSteps.map((step, index) =>
    `<button type="button" aria-label="Bước ${index + 1}: ${esc(step.title)}">${index + 1}</button>`).join("");
  $("present-dots").addEventListener("click", (event) => {
    const dot = event.target.closest("button");
    if (!dot) return;
    goToPresenter([...dot.parentNode.children].indexOf(dot));
  });
}

let presenterRun = 0;

async function goPresenter(delta) {
  const next = Math.min(presenterSteps.length - 1, Math.max(0, presenterIndex + delta));
  if (next === presenterIndex) return;
  await goToPresenter(next);
}

async function goToPresenter(index) {
  presenterIndex = Math.min(presenterSteps.length - 1, Math.max(0, index));
  const step = presenterSteps[presenterIndex];
  const run = ++presenterRun;  // bấm nhanh sẽ có nhiều lượt chồng nhau: chỉ lượt mới nhất được ghi DOM
  renderPresenter();
  $("present-live").innerHTML = '<p class="muted">Đang chạy…</p>';
  let html = "";
  try {
    await runStep(step);
    if (step.tab === "journey") {
      html = `<div class="request-line">${esc($("journey-line").textContent)}</div>` +
        `<div class="pipeline-host">${pipelineMarkup(currentJourney, false)}</div>` +
        `<div class="latency"><h4>Latency từng stage</h4>${latencyMarkup(currentJourney)}</div>` +
        `<div class="stage-detail">${stageCard(defaultStage(currentJourney))}</div>` +
        $("journey-verdict").innerHTML;
    } else if (step.tab === "xray") {
      html = $("xray-blocks").innerHTML + $("xray-conclusion").innerHTML;
    } else if (step.tab === "matrix") {
      html = `<p class="muted">${esc($("matrix-note").textContent)}</p>` + $("matrix-table").outerHTML;
    }
  } catch (error) {
    if (run !== presenterRun) return;
    $("present-live").innerHTML = `<p class="tag-block">Lỗi: ${esc(error.message)}</p>`;
    return;
  }
  if (run !== presenterRun) return;  // đã có lượt mới hơn
  $("present-live").innerHTML = html;
}

async function loadStatus() {
  status = await api("/api/status");
  $("mode-badge").textContent = status.mode;
  $("mode-badge").className = "badge " + status.mode.toLowerCase();
  $("model-version").textContent = status.model_version || "?";
  $("crs-pl").textContent = status.crs_pl;
  $("overview-mode").textContent = status.mode;
  $("overview-mode").className = "badge " + status.mode.toLowerCase();
  $("overview-model").textContent = status.model_version || "?";
  $("overview-pl").textContent = status.crs_pl;
}

async function boot() {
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
  updateCompareVisibility();
  $("journey-preset").addEventListener("change", (event) => {
    fillFromPreset($("journey-preset"));
    updateCompareVisibility();
    if (event.target.value === "custom") $("journey-query").focus();
  });
  $("matrix-preset").addEventListener("change", (event) => {
    fillFromPreset($("matrix-preset"), "matrix-path", "matrix-query");
    if (event.target.value === "custom") $("matrix-query").focus();
  });
  $("journey-run").addEventListener("click", () => guard(runJourney, $("journey-preset").value));
  $("journey-compare").addEventListener("click", () => guard(runCompare));
  for (const id of ["journey-path", "journey-query"])
    $(id).addEventListener("input", () => {
      $("journey-preset").value = "custom";
      updateCompareVisibility();
    });
  for (const id of ["matrix-path", "matrix-query"])
    $(id).addEventListener("input", () => { $("matrix-preset").value = "custom"; });
  $("xray-run").addEventListener("click", () => guard(runXray));
  $("journey-pipeline").addEventListener("click", (event) => {
    const node = event.target.closest(".pnode");
    if (node && currentJourney) selectStage(currentJourney, node.dataset.stage);
  });
  $("journey-pipeline").addEventListener("keydown", (event) => {
    if (event.key !== "Enter" && event.key !== " ") return;
    const node = event.target.closest(".pnode");
    if (!node || !currentJourney) return;
    event.preventDefault();
    selectStage(currentJourney, node.dataset.stage);
  });
  $("replay-load").addEventListener("click", () => guard(runReplay));
  $("replay-run").addEventListener("change", () => guard(runReplay));
  $("matrix-run").addEventListener("click", () => guard(runMatrix));
  $("explain-run").addEventListener("click", () => guard(runExplain));
  $("fp-load").addEventListener("click", () => guard(runFp));
  $("adv-load").addEventListener("click", () => guard(runAdversarial));
  $("present-prev").addEventListener("click", () => goPresenter(-1));
  $("present-next").addEventListener("click", () => goPresenter(1));
  document.querySelectorAll(".overview-card").forEach((card) =>
    card.addEventListener("click", () => guard(openOverviewStep, Number(card.dataset.step))));
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeGlossary();
    if (!$("tab-presenter").classList.contains("active")) return;
    if (event.key === "ArrowRight") goPresenter(1);
    if (event.key === "ArrowLeft") goPresenter(-1);
  });
  $("mode-toggle").addEventListener("click", () => showTab("replay"));
  $("glossary-open").addEventListener("click", openGlossary);
  $("glossary-close").addEventListener("click", closeGlossary);
  $("glossary-backdrop").addEventListener("click", closeGlossary);
  enhanceTerms();
  await loadStatus();
  renderPresenterDots();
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
