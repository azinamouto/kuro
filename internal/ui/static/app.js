"use strict";

const $ = selector => document.querySelector(selector);
const levels = {high: "High", medium: "Medium", low: "Low", informational: "Info"};
const demo = location.origin + "/demo";
const target = $("#target");
const filter = $("select");
const query = $("#query");
const error = $('[role="alert"]');
let report, visible, shown, busy = false;
let remaining = Infinity;

function setTheme(dark) {
  document.documentElement.classList.toggle("dark", dark);
  $("#theme use").setAttribute("href", dark ? "#sun" : "#moon");
  $("#theme").setAttribute("aria-pressed", dark);
  landscape();
}
setTheme(matchMedia("(prefers-color-scheme: dark)").matches);
$("#theme").onclick = () => setTheme(!document.documentElement.classList.contains("dark"));

function showError(message = "") {
  error.textContent = message;
  error.hidden = !message;
}

function isReport(r) {
  const text = v => typeof v === "string" && v.trim() !== "";
  const count = n => Number.isSafeInteger(n) && n >= 0;
  return r && text(r.checked_at) && Number.isFinite(Date.parse(r.checked_at)) &&
    (r.target !== undefined
      ? text(r.target) && count(r.status) && r.status >= 100 && r.status <= 999
      : text(r.source) && count(r.files_scanned) && count(r.files_total)) &&
    Array.isArray(r.findings) && r.findings.every(f => f && text(f.id) && text(f.title) &&
      text(f.severity) && Object.hasOwn(levels, f.severity) && text(f.recommendation) &&
      [f.file, f.evidence, f.confidence].every(v => v === undefined || typeof v === "string") &&
      (f.line === undefined || count(f.line)));
}

function showReport(r) {
  if (!isReport(r)) throw new Error("Choose a Kuro HTTP or repository JSON report.");
  report = r;
  showError();
  $("#empty").hidden = true;
  $("#report").hidden = false;
  const status = $("#status");
  status.className = !r.target ? "neutral" : r.status >= 400 ? "warning" : r.status >= 300 ? "neutral" : "";
  status.textContent = r.target ? "HTTP " + r.status : r.files_scanned + " of " + r.files_total + " files";
  status.prepend(document.createElement("i"));
  $("#source").textContent = r.target || r.source;
  const date = new Date(r.checked_at);
  $("time").dateTime = date.toISOString();
  $("time").textContent = date.toLocaleString(undefined, {dateStyle:"medium", timeStyle:"medium"});
  query.value = "";
  $(".search").hidden = !r.findings.length;
  filter.replaceChildren(new Option("All severities", ""));
  const counts = new Map();
  for (const f of r.findings) counts.set(f.severity, (counts.get(f.severity) || 0) + 1);
  for (const [key, label] of Object.entries(levels)) {
    if (counts.has(key)) filter.add(new Option(label + " (" + counts.get(key) + ")", key));
  }
  $("#severity").hidden = counts.size < 2;
  updateList();
}

function updateList() {
  const term = query.value.trim().toLowerCase();
  visible = report.findings.filter(f => {
    if (filter.value && f.severity !== filter.value) return false;
    return !term || [f.id, f.title, f.file, f.evidence, f.recommendation]
      .some(value => value && value.toLowerCase().includes(term));
  });
  $("#severity span").textContent = levels[filter.value] || "All severities";
  $("#severity").classList.toggle("filtered", !!filter.value);
  $("#count").textContent = term || filter.value ? visible.length + " of " + report.findings.length : visible.length;
  const label = visible.length === 1 ? " finding" : " findings";
  $('[role="status"]').textContent = visible.length + label + " for " + (report.target || report.source);
  $("#list").replaceChildren();
  $(".columns").hidden = !visible.length;
  if (!visible.length) {
    const note = document.createElement("p");
    note.textContent = report.findings.length ? "No matches. Try another search or severity." : "No findings for these checks.";
    $("#list").append(note);
  }
  shown = 0;
  appendRows();
}

function appendRows() {
  const batch = document.createDocumentFragment();
  for (const f of visible.slice(shown, shown + 50)) {
    const row = $("#finding").content.firstElementChild.cloneNode(true);
    row.querySelector(".badge").classList.add(f.severity);
    row.querySelector(".badge span").textContent = levels[f.severity];
    row.querySelector(".title").textContent = f.title;
    row.querySelector("code").textContent = f.id;
    const detail = (label, value) => {
      if (!value) return;
      const dt = document.createElement("dt"), dd = document.createElement("dd");
      dt.textContent = label;
      dd.textContent = value;
      if (label === "Evidence") dd.className = "evidence";
      row.querySelector("dl").append(dt, dd);
    };
    if (f.file) detail("Location", f.file + (f.line ? ":" + f.line : ""));
    detail("Evidence", f.evidence);
    detail("Recommendation", f.recommendation);
    if (!report.target) detail("Confidence", f.confidence);
    batch.append(row);
    shown++;
  }
  $("#list").append(batch);
  $("#more").hidden = shown >= visible.length;
}
filter.onchange = updateList;
query.oninput = updateList;
$("#more").onclick = appendRows;

function updateRunButton() {
  const exhausted = remaining === 0;
  $("#run").disabled = busy || exhausted;
  $("#run").classList.toggle("exhausted", exhausted);
  $("#run span").textContent = busy ? "Checking…" : exhausted ? "Limit reached" : "Run check";
}

function updateBudget(res) {
  const value = res.headers.get("Kuro-Requests-Remaining");
  if (value === null) return;
  // A delayed config response must never restore a spent request.
  remaining = Math.min(remaining, Number(value));
  const meter = $("#budget progress");
  meter.value = remaining;
  const count = meter.max === 1 ? "1 request" : remaining + " of " + meter.max + " requests";
  $("#budget span").textContent = remaining
    ? count + " left in this session"
    : "Session limit reached. Restart Kuro to run more checks.";
  $("#budget").hidden = false;
  if (!remaining) $("#empty").textContent = "Open a Kuro JSON report to review it here.";
  updateRunButton();
}

async function check() {
  if (busy || remaining === 0) return;
  busy = true;
  showError();
  updateRunButton();
  $("#open").disabled = $("#demo").disabled = target.readOnly = true;
  try {
    const res = await fetch("/check", {
      method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(target.value.trim())
    });
    updateBudget(res);
    if (!res.ok) throw new Error(await res.text());
    showReport(await res.json());
  } catch (err) {
    showError(err instanceof TypeError ? "Inspector disconnected. Restart Kuro and use the new address." : err.message);
  } finally {
    busy = false;
    $("#open").disabled = $("#demo").disabled = target.readOnly = false;
    updateRunButton();
  }
}

$("#inspect").onsubmit = event => {
  event.preventDefault();
  check();
};
$("#demo").onclick = () => {
  target.value = demo;
  $("#demo").hidden = true;
  check();
};
target.onfocus = () => { if (target.value === demo) target.select(); };
$("#open").onclick = () => $("#file").click();
$("#file").onchange = async event => {
  const file = event.target.files[0];
  event.target.value = "";
  if (!file) return;
  if (file.size > 32 * 1024 * 1024) return showError("Choose a report smaller than 32 MB.");
  try {
    showReport(JSON.parse(await file.text()));
  } catch {
    showError("Could not open this file. Choose a Kuro HTTP or repository JSON report.");
  }
};
$("#export").onclick = () => {
  const blob = new Blob([JSON.stringify(report, null, 2) + "\n"], {type:"application/json"});
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = report.target ? "report.json" : "repo-report.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
};

async function start() {
  try {
    const res = await fetch("/config");
    if (!res.ok) throw new Error();
    const policy = await res.json();
    if (policy) {
      $("#scope").textContent = "Scope locked to " + new URL(policy.origin).origin;
      target.value = policy.origin;
      $("#budget progress").max = policy.max_requests;
      updateBudget(res);
      window.addEventListener("focus", async () => {
        if (!remaining || busy) return;
        try {
          const config = await fetch("/config");
          if (config.ok) updateBudget(config);
        } catch {
          // The next check will report a disconnected inspector.
        }
      });
      $("#empty").hidden = !!report;
    } else {
      target.value = demo;
      target.oninput = () => { $("#demo").hidden = target.value === demo; };
      await check();
    }
  } catch {
    showError("Could not load the local scope. Restart Kuro and use the new address.");
  }
}
start();
