function el(id) { return document.getElementById(id); }
const THEME_KEY = "steganotool-theme";
function currentTheme() { return document.documentElement.dataset.theme === "light" ? "light" : "dark"; }
function applyTheme(theme, persist) {
  theme = theme === "light" ? "light" : "dark";
  document.documentElement.dataset.theme = theme;
  if (persist) { try { localStorage.setItem(THEME_KEY, theme); } catch (e) { /* storage unavailable */ } }
  const b = el("theme-toggle");
  if (!b) return;
  const dark = theme === "dark";
  b.setAttribute("aria-pressed", String(dark));
  b.setAttribute("aria-label", dark ? "Switch to light theme" : "Switch to dark theme");
  const label = b.querySelector(".theme-toggle-label");
  if (label) label.textContent = dark ? "Dark" : "Light";
}
function initTheme() {
  applyTheme(currentTheme(), false);
  const b = el("theme-toggle");
  if (!b || b.dataset.wired) return;
  b.dataset.wired = "1";
  b.addEventListener("click", () => applyTheme(currentTheme() === "dark" ? "light" : "dark", true));
  window.addEventListener("storage", (e) => {
    if (e.key === THEME_KEY && (e.newValue === "light" || e.newValue === "dark")) applyTheme(e.newValue, false);
  });
}
function workspaceEl() { return el("workspace"); }
function reducedMotion() { return window.matchMedia("(prefers-reduced-motion: reduce)").matches; }
function formatSize(bytes) {
  if (!Number.isFinite(bytes)) return "";
  if (bytes < 1024) return bytes + " B";
  return (bytes / 1024).toFixed(1) + " KB";
}
function hideResult() {
  const p = el("result");
  if (!p) return;
  p.hidden = true;
  ["result-title", "result-body", "result-actions"].forEach((id) => { const n = el(id); if (n) n.textContent = ""; });
}
function showResult(title) {
  const p = el("result"), t = el("result-title"), b = el("result-body"), a = el("result-actions");
  if (!p || !t || !b || !a) return null;
  [b, a].forEach((n) => { n.textContent = ""; });
  t.textContent = title || "Result";
  p.hidden = false;
  p.scrollIntoView({ behavior: reducedMotion() ? "auto" : "smooth", block: "start" });
  return { panel: p, titleEl: t, body: b, actions: a };
}
function showError(message) {
  const ws = workspaceEl();
  if (!ws) return;
  const existing = ws.querySelector(".alert-error");
  if (existing) existing.remove();
  const tpl = el("error-template");
  let node = null;
  if (tpl && tpl.content && tpl.content.firstElementChild) node = tpl.content.firstElementChild.cloneNode(true);
  else { node = document.createElement("div"); node.className = "alert alert-error"; node.setAttribute("role", "alert"); }
  node.textContent = message || "Something went wrong. Please try again.";
  ws.insertBefore(node, ws.firstChild);
  node.scrollIntoView({ behavior: reducedMotion() ? "auto" : "smooth", block: "start" });
}
function clearError() {
  const ws = workspaceEl();
  const n = ws ? ws.querySelector(".alert-error") : null;
  if (n) n.remove();
}
function downloadButton(name, blob, label) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.className = "btn-primary";
  a.textContent = label || "Download";
  a.addEventListener("click", () => setTimeout(() => URL.revokeObjectURL(a.href), 1000));
  return a;
}
function copyButton(text) {
  const b = document.createElement("button");
  b.type = "button";
  b.className = "btn-secondary";
  b.textContent = "Copy";
  b.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(text);
    } catch (e) {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand("copy"); } catch (err) { /* clipboard unavailable */ }
      ta.remove();
    }
    b.textContent = "Copied";
    setTimeout(() => { b.textContent = "Copy"; }, 1500);
  });
  return b;
}
function decodeBase64(b64) {
  const bin = atob(b64.replace(/\s/g, ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function renderJsonResult(data) {
  clearError();
  const r = showResult(data.title || "Result");
  if (!r) return;
  if (typeof data.text === "string") {
    const pre = document.createElement("pre");
    pre.textContent = data.text;
    r.body.appendChild(pre);
    r.actions.appendChild(copyButton(data.text));
    r.actions.appendChild(downloadButton("secret.txt", new Blob([data.text], { type: "text/plain" }), "Download secret.txt"));
    return;
  }
  if (typeof data.binary_base64 === "string") {
    const bytes = decodeBase64(data.binary_base64);
    const p = document.createElement("p");
    p.textContent = formatSize(bytes.length);
    r.body.appendChild(p);
    r.actions.appendChild(downloadButton("secret.bin", new Blob([bytes], { type: "application/octet-stream" }), "Download secret.bin"));
    return;
  }
  if (data.unavailable) {
    const p = document.createElement("p");
    p.textContent = data.message || data.error || "This operation is unavailable.";
    r.body.appendChild(p);
    return;
  }
  const obj = data.result !== undefined ? data.result : data;
  if (obj && typeof obj === "object" && !Array.isArray(obj)) {
    const dl = document.createElement("dl");
    Object.entries(obj).forEach(([k, v]) => {
      const dt = document.createElement("dt");
      dt.textContent = k;
      const dd = document.createElement("dd");
      dd.textContent = typeof v === "string" ? v : JSON.stringify(v);
      dl.appendChild(dt);
      dl.appendChild(dd);
    });
    r.body.appendChild(dl);
  } else if (typeof obj === "string") {
    const pre = document.createElement("pre");
    pre.textContent = obj;
    r.body.appendChild(pre);
  }
  const pre = document.createElement("pre");
  pre.textContent = JSON.stringify(obj, null, 2);
  r.body.appendChild(pre);
  if (typeof obj === "string") r.actions.appendChild(copyButton(obj));
}
async function renderBlobResult(res, blob) {
  clearError();
  const disp = res.headers.get("Content-Disposition") || "";
  let name = "result.bin";
  const star = disp.match(/filename\*=(?:UTF-8'')?([^;]+)/i);
  const plain = disp.match(/filename="?([^";]+)"?/i);
  if (star) { try { name = decodeURIComponent(star[1]); } catch (e) { name = star[1]; } }
  else if (plain) name = plain[1];
  const r = showResult(name);
  if (!r) return;
  const info = document.createElement("p");
  info.textContent = name + " (" + formatSize(blob.size) + ")";
  r.body.appendChild(info);
  const url = URL.createObjectURL(blob);
  const type = blob.type || "";
  if (type.startsWith("image/")) {
    const img = document.createElement("img");
    img.src = url;
    img.alt = name;
    r.body.appendChild(img);
  } else if (type.startsWith("audio/")) {
    const audio = document.createElement("audio");
    audio.controls = true;
    audio.src = url;
    r.body.appendChild(audio);
  } else if (type === "application/pdf") {
    const frame = document.createElement("iframe");
    frame.src = url;
    frame.title = name;
    r.body.appendChild(frame);
  } else if (type.startsWith("text/") || type === "application/json") {
    const pre = document.createElement("pre");
    pre.textContent = await blob.text();
    r.body.appendChild(pre);
  }
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.className = "btn-primary";
  a.textContent = "Download";
  r.actions.appendChild(a);
  if (type.startsWith("text/")) {
    r.actions.appendChild(copyButton(await blob.text()));
  }
}
function previewForFile(input, preview) {
  const file = input.files && input.files[0];
  if (preview._url) { URL.revokeObjectURL(preview._url); preview._url = ""; }
  preview.textContent = "";
  if (!file) return;
  const name = document.createElement("span");
  name.textContent = file.name + " (" + formatSize(file.size) + ")";
  preview.appendChild(name);
  if (file.type.startsWith("image/")) {
    const url = URL.createObjectURL(file);
    preview._url = url;
    const img = document.createElement("img");
    img.src = url;
    img.alt = file.name;
    preview.appendChild(img);
  } else if (file.type.startsWith("audio/")) {
    const url = URL.createObjectURL(file);
    preview._url = url;
    const audio = document.createElement("audio");
    audio.controls = true;
    audio.src = url;
    preview.appendChild(audio);
  }
}
function initForm() {
  initTheme();
  const form = el("op-form");
  if (!form || form.dataset.wired) return;
  form.dataset.wired = "1";
  form.querySelectorAll('input[type="file"]').forEach((input) => {
    let preview = input.parentElement && input.nextElementSibling && input.nextElementSibling.classList.contains("file-preview")
      ? input.nextElementSibling : null;
    if (!preview) {
      preview = document.createElement("div");
      preview.className = "file-preview";
      input.after(preview);
    }
    input.addEventListener("change", () => previewForFile(input, preview));
    if (input.files && input.files.length) previewForFile(input, preview);
  });
  form.addEventListener("dragover", (e) => { e.preventDefault(); form.classList.add("drag-over"); });
  form.addEventListener("dragleave", () => form.classList.remove("drag-over"));
  form.addEventListener("drop", (e) => {
    e.preventDefault();
    form.classList.remove("drag-over");
    const target = form.querySelector('input[type="file"]');
    if (!target || !e.dataTransfer || !e.dataTransfer.files.length) return;
    const dt = new DataTransfer();
    Array.from(e.dataTransfer.files).forEach((f) => dt.items.add(f));
    target.files = dt.files;
    target.dispatchEvent(new Event("change", { bubbles: true }));
  });
  form.querySelectorAll('input[name="password"]').forEach((input) => {
    if (input.nextElementSibling && input.nextElementSibling.classList.contains("password-toggle")) return;
    const parent = input.parentElement;
    const wrap = document.createElement("div");
    wrap.className = "password-wrap";
    input.before(wrap);
    wrap.appendChild(input);
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn-secondary password-toggle";
    btn.textContent = "Show";
    btn.setAttribute("aria-pressed", "false");
    btn.addEventListener("click", () => {
      const showing = input.type === "text";
      input.type = showing ? "password" : "text";
      btn.textContent = showing ? "Show" : "Hide";
      btn.setAttribute("aria-pressed", showing ? "false" : "true");
      input.focus();
    });
    wrap.appendChild(btn);
  });
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = el("submit-btn") || form.querySelector('button[type="submit"]');
    const original = btn ? btn.textContent : "";
    if (btn) { btn.disabled = true; btn.textContent = "Working…"; }
    try {
      const res = await fetch(form.action, { method: "POST", body: new FormData(form), headers: { "X-Stego-Api": "1" } });
      const ctype = res.headers.get("Content-Type") || "";
      const disp = res.headers.get("Content-Disposition") || "";
      if (ctype.includes("application/json")) {
        let data = null;
        try { data = await res.json(); } catch (err) { data = null; }
        if (!data) { showError("The server returned an unreadable response."); return; }
        if (!res.ok || data.error) { showError(data.error || ("Request failed (" + res.status + ").")); return; }
        renderJsonResult(data);
      } else if (/attachment/i.test(disp)) {
        if (!res.ok) { showError("Request failed (" + res.status + ")."); return; }
        await renderBlobResult(res, await res.blob());
      } else if (res.ok) {
        const text = await res.text();
        showError(text ? "Unexpected response from the server." : "Unexpected response from the server.");
      } else {
        const text = await res.text().catch(() => "");
        showError(text.trim() || ("Request failed (" + res.status + ")."));
      }
    } catch (err) {
      showError("Network error. Please check your connection and try again.");
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = original; }
    }
  });
}
function updateActive(url) {
  const params = new URL(url, location.origin).searchParams;
  const fmt = params.get("fmt"), mode = params.get("mode");
  document.querySelectorAll("[data-nav]").forEach((a) => {
    const on = a.dataset.fmt === fmt && a.dataset.mode === mode;
    a.classList.toggle("active", on);
    if (on) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
}
async function loadPartial(href, push) {
  const ws = workspaceEl();
  if (!ws) return;
  const url = new URL(href, location.origin);
  if (!url.searchParams.has("partial")) url.searchParams.set("partial", "1");
  try {
    const res = await fetch(url.toString());
    const html = await res.text();
    const doc = new DOMParser().parseFromString(html, "text/html");
    const fragWs = doc.querySelector("#workspace");
    ws.replaceChildren(...(fragWs ? fragWs.childNodes : doc.body.childNodes));
    const heading = ws.querySelector("h2");
    if (heading && heading.textContent.trim()) document.title = heading.textContent.trim() + " · steganotool";
    if (push) history.pushState({}, "", href);
    updateActive(href);
    hideResult();
    delete ws.dataset.wired;
    initForm();
    const h = ws.querySelector("h2");
    if (h) { h.setAttribute("tabindex", "-1"); h.focus({ preventScroll: true }); ws.scrollIntoView({ behavior: reducedMotion() ? "auto" : "smooth", block: "start" }); }
  } catch (e) {
    showError("Could not load that page. Please try again.");
  }
}
document.addEventListener("click", (e) => {
  const link = e.target.closest ? e.target.closest("[data-nav]") : null;
  if (!link) return;
  e.preventDefault();
  loadPartial(link.getAttribute("href") || link.href, true);
});
window.addEventListener("popstate", () => loadPartial(location.href, false));
if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initForm);
else initForm();
