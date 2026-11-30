/* Shared helpers.
 * Security notes:
 *  - The session token lives in an HttpOnly cookie; JavaScript never sees it.
 *  - The CSRF token is kept only in memory and sent as X-CSRF-Token on every
 *    state-changing request.
 *  - All user-controlled data is rendered with textContent (never innerHTML),
 *    so file names, usernames and audit details cannot inject script.
 */
"use strict";

const SD = {
  csrf: null,

  async api(path, { method = "GET", json, form, raw = false } = {}) {
    const headers = {};
    const opts = { method, headers, credentials: "same-origin" };
    if (method !== "GET" && SD.csrf) headers["X-CSRF-Token"] = SD.csrf;
    if (json !== undefined) { headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(json); }
    if (form !== undefined) opts.body = form;
    const res = await fetch(path, opts);
    if (raw) return res;
    let body = null;
    try { body = await res.json(); } catch (_) { body = null; }
    if (!res.ok) {
      const err = new Error(SD.errorText(body, res.status));
      err.status = res.status; err.body = body;
      throw err;
    }
    return body;
  },

  errorText(body, status) {
    if (!body) return `Request failed (HTTP ${status})`;
    const d = body.detail;
    if (typeof d === "string") return d;
    if (d && typeof d.message === "string") return d.message;
    if (Array.isArray(body.errors) && body.errors.length) return body.errors.map(e => `${e.field}: ${e.msg}`).join("; ");
    return `Request failed (HTTP ${status})`;
  },

  /* el("tag", {class, text, attrs, on:{click}}, children...) */
  el(tag, props = {}, ...children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (v === undefined || v === null) continue;
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = String(v);
      else if (k === "on") for (const [ev, fn] of Object.entries(v)) node.addEventListener(ev, fn);
      else if (k === "dataset") Object.assign(node.dataset, v);
      else node.setAttribute(k, v);
    }
    for (const c of children.flat()) {
      if (c === null || c === undefined || c === false) continue;
      node.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return node;
  },

  clear(node) { while (node.firstChild) node.removeChild(node.firstChild); return node; },

  showMsg(node, text, kind = "error") {
    node.textContent = text;
    node.className = `msg ${kind}`;
    node.hidden = !text;
  },

  toast(text, kind = "ok") {
    const t = SD.el("div", { class: `toast ${kind}`, text, role: "status" });
    document.body.append(t);
    setTimeout(() => t.remove(), 4000);
  },

  fmtDate(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    return isNaN(d) ? iso : d.toLocaleString();
  },

  fmtSize(n) {
    if (n < 1024) return `${n} B`;
    if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / 1048576).toFixed(1)} MB`;
  },

  chip(text, kind = "") { return SD.el("span", { class: `chip ${kind}`, text }); },
};
