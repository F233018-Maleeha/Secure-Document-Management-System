"use strict";
(function () {
  const $ = (id) => document.getElementById(id);
  const { el, clear, chip, api, fmtDate, fmtSize, toast } = SD;
  let me = null;
  let currentDoc = null;

  // ------------------------------------------------------------------ boot
  async function boot() {
    try {
      const r = await api("/api/auth/me");
      me = r.user; SD.csrf = r.csrf_token;
    } catch (_) { location.replace("/"); return; }
    $("whoName").textContent = me.username;
    clear($("whoRole")).append(chip(me.role, me.role === "admin" ? "warn" : ""));
    $("navAdmin").hidden = me.role !== "admin";
    if (me.must_change_password) {
      $("pwBanner").hidden = false;
      for (const b of $("nav").querySelectorAll("button")) b.disabled = b.dataset.page !== "account";
      show("account");
    } else {
      show("docs");
    }
  }

  // ------------------------------------------------------------ navigation
  const loaders = { docs: loadDocs, shared: loadShared, activity: loadActivity, account: loadAccount, admin: loadAdmin };
  function show(page) {
    for (const b of $("nav").querySelectorAll("button")) b.classList.toggle("active", b.dataset.page === page);
    for (const p of Object.keys(loaders)) $(`page-${p}`).hidden = p !== page;
    loaders[page]().catch(handleErr);
  }
  $("nav").addEventListener("click", (e) => { const p = e.target.dataset.page; if (p) show(p); });

  function handleErr(err) {
    if (err.status === 401) { location.replace("/"); return; }
    toast(err.message, "error");
  }

  $("logoutBtn").addEventListener("click", async () => {
    try { await api("/api/auth/logout", { method: "POST" }); } catch (_) { /* ignore */ }
    location.replace("/");
  });

  const emptyRow = (cols, text) => el("tr", {}, el("td", { class: "empty", colspan: cols, text }));

  // -------------------------------------------------------------- my docs
  async function loadDocs() {
    const docs = await api("/api/documents");
    const body = clear($("docsBody"));
    if (!docs.length) { body.append(emptyRow(6, "No documents yet – upload one above.")); return; }
    for (const d of docs) {
      body.append(el("tr", {},
        el("td", {}, el("button", { class: "link", text: d.filename, on: { click: () => openDoc(d.id) } })),
        el("td", { text: fmtSize(d.size) }),
        el("td", { text: `v${d.version}` }),
        el("td", {}, d.active_shares ? chip(`${d.active_shares} user(s)`) : chip("private", "grey")),
        el("td", { text: fmtDate(d.updated_at) }),
        el("td", {}, el("div", { class: "actions" },
          el("button", { class: "btn small", text: "Download", on: { click: () => download(d) } }),
          el("button", { class: "btn small", text: "Details", on: { click: () => openDoc(d.id) } })))));
    }
  }

  $("uploadForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = $("uploadFile").files[0];
    if (!f) return;
    const form = new FormData(); form.append("file", f);
    try {
      await api("/api/documents", { method: "POST", form });
      $("uploadForm").reset();
      toast(`"${f.name}" encrypted and stored`);
      loadDocs();
    } catch (err) { handleErr(err); }
  });

  async function download(d) {
    const res = await api(`/api/documents/${encodeURIComponent(d.id)}/download`, { raw: true });
    if (!res.ok) {
      let body = null; try { body = await res.json(); } catch (_) {}
      toast(SD.errorText(body, res.status), "error");
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = el("a", { href: url, download: d.filename });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }

  // ---------------------------------------------------------- shared with me
  async function loadShared() {
    const docs = await api("/api/documents/shared-with-me");
    const body = clear($("sharedBody"));
    if (!docs.length) { body.append(emptyRow(6, "Nothing has been shared with you.")); return; }
    for (const d of docs) {
      body.append(el("tr", {},
        el("td", {}, el("button", { class: "link", text: d.filename, on: { click: () => openDoc(d.id) } })),
        el("td", { text: d.owner }),
        el("td", {}, chip(d.my_role, d.my_role === "editor" ? "warn" : "")),
        el("td", { text: d.expires_at ? fmtDate(d.expires_at) : "never" }),
        el("td", { text: fmtDate(d.updated_at) }),
        el("td", {}, el("button", { class: "btn small", text: "Download", on: { click: () => download(d) } }))));
    }
  }

  // ------------------------------------------------------------- activity
  function outcomeChip(o) { return chip(o, o === "success" ? "ok" : o === "denied" ? "bad" : "warn"); }
  function detailsText(d) {
    return Object.entries(d || {}).map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : v}`).join(", ");
  }

  async function loadActivity() {
    const rows = await api("/api/audit/me?limit=200");
    const body = clear($("activityBody"));
    if (!rows.length) { body.append(emptyRow(6, "No activity yet.")); return; }
    for (const r of rows) {
      body.append(el("tr", {},
        el("td", { class: "num", text: r.seq }), el("td", { text: fmtDate(r.timestamp) }),
        el("td", {}, el("code", { text: r.action })), el("td", {}, outcomeChip(r.outcome)),
        el("td", {}, el("code", { text: r.target_id || "" })), el("td", { text: r.ip || "" })));
    }
  }

  // -------------------------------------------------------------- account
  async function loadAccount() {
    const kv = clear($("accountInfo"));
    for (const [k, v] of [["Username", me.username], ["E-mail", me.email], ["Role", me.role], ["Member since", fmtDate(me.created_at)]])
      kv.append(el("dt", { text: k }), el("dd", { text: v }));
  }

  $("pwForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    if ($("pwNew").value !== $("pwNew2").value) { SD.showMsg($("pwMsg"), "New passwords do not match"); return; }
    try {
      const r = await api("/api/auth/change-password", { method: "POST",
        json: { current_password: $("pwCur").value, new_password: $("pwNew").value } });
      $("pwForm").reset();
      SD.showMsg($("pwMsg"), `Password changed. ${r.other_sessions_revoked} other session(s) signed out.`, "ok");
      if (me.must_change_password) setTimeout(() => location.reload(), 900);
    } catch (err) { SD.showMsg($("pwMsg"), err.message); }
  });

  $("logoutAllBtn").addEventListener("click", async () => {
    if (!confirm("Sign out of every session, including this one?")) return;
    try { await api("/api/auth/logout-all", { method: "POST" }); } catch (_) {}
    location.replace("/");
  });

  // ------------------------------------------------------- document modal
  async function openDoc(id) {
    try {
      const d = await api(`/api/documents/${encodeURIComponent(id)}`);
      currentDoc = d;
      renderDoc(d);
      $("docModal").hidden = false;
    } catch (err) { handleErr(err); }
  }

  function renderDoc(d) {
    $("docTitle").textContent = d.filename;
    clear($("docRole")).append(chip(`your role: ${d.my_role}`, d.my_role === "owner" ? "ok" : ""));
    const kv = clear($("docMeta"));
    for (const [k, v, mono] of [["Document ID", d.id, true], ["Owner", d.owner], ["Type", d.mime_type],
      ["Size", fmtSize(d.size)], ["Version", `v${d.version}`], ["SHA-256", d.sha256, true],
      ["Created", fmtDate(d.created_at)], ["Updated", fmtDate(d.updated_at)]]) {
      kv.append(el("dt", { text: k }), el("dd", {}, mono ? el("code", { text: v }) : v));
    }
    const acts = clear($("docActions"));
    acts.append(el("button", { class: "btn primary", text: "Download", on: { click: () => download(d) } }),
      el("button", { class: "btn", text: "Verify integrity", on: { click: () => verifyDoc(d) } }));
    if (d.my_role === "owner")
      acts.append(el("button", { class: "btn danger", text: "Delete", on: { click: () => deleteDoc(d) } }));
    $("docVerify").hidden = true;
    $("docUpdate").hidden = !(d.my_role === "owner" || d.my_role === "editor");
    $("docShare").hidden = d.my_role !== "owner";
    $("docHistory").hidden = d.my_role !== "owner";
    if (d.my_role === "owner") { renderGrants(d.grants || []); loadHistory(d.id); }
  }

  $("docClose").addEventListener("click", () => { $("docModal").hidden = true; currentDoc = null; });
  $("docModal").addEventListener("click", (e) => { if (e.target === $("docModal")) $("docClose").click(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("docModal").hidden) $("docClose").click(); });

  async function verifyDoc(d) {
    const box = clear($("docVerify"));
    box.hidden = false;
    try {
      const r = await api(`/api/documents/${encodeURIComponent(d.id)}/verify`);
      const ok = r.status === "intact";
      box.append(el("h3", {}, "Integrity: ", chip(r.status, ok ? "ok" : "bad")));
      const labels = { metadata_hmac: "Metadata HMAC (database row not altered)", blob_present: "Encrypted file present",
        key_unwrap: "Document key unwrapped with KEK", aead_tag: "AES-GCM authentication tag valid",
        sha256_match: "Plaintext SHA-256 matches record" };
      const ul = el("ul", { class: "checks" });
      for (const [k, label] of Object.entries(labels)) ul.append(el("li", {}, r.checks[k] ? "✔ " : "✘ ", label));
      box.append(ul, el("p", { class: ok ? "muted small" : "msg error", text: r.detail || "" }));
    } catch (err) { handleErr(err); }
  }

  async function deleteDoc(d) {
    if (!confirm(`Permanently delete "${d.filename}"? The encrypted file and its key are destroyed. This cannot be undone.`)) return;
    try {
      await api(`/api/documents/${encodeURIComponent(d.id)}`, { method: "DELETE" });
      $("docModal").hidden = true;
      toast("Document deleted");
      loadDocs();
    } catch (err) { handleErr(err); }
  }

  $("versionForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = $("versionFile").files[0];
    if (!f || !currentDoc) return;
    const form = new FormData(); form.append("file", f);
    try {
      const d = await api(`/api/documents/${encodeURIComponent(currentDoc.id)}/content`, { method: "PUT", form });
      $("versionForm").reset();
      toast(`Version ${d.version} stored`);
      openDoc(currentDoc.id);
      loadDocs();
    } catch (err) { handleErr(err); }
  });

  function renderGrants(grants) {
    const body = clear($("grantsBody"));
    if (!grants.length) { body.append(emptyRow(5, "Not shared with anyone.")); return; }
    for (const g of grants) {
      const kind = g.status === "active" ? "ok" : g.status === "revoked" ? "bad" : "grey";
      const actions = el("div", { class: "actions" });
      if (g.status === "active") {
        const other = g.permission === "viewer" ? "editor" : "viewer";
        actions.append(
          el("button", { class: "btn small", text: `Make ${other}`, on: { click: () => changeGrant(g, { permission: other }) } }),
          el("button", { class: "btn small danger", text: "Revoke", on: { click: () => revokeGrant(g) } }));
      }
      body.append(el("tr", {}, el("td", { text: g.grantee }), el("td", { text: g.permission }),
        el("td", {}, chip(g.status, kind)), el("td", { text: g.expires_at ? fmtDate(g.expires_at) : "never" }),
        el("td", {}, actions)));
    }
  }

  async function refreshGrants() {
    renderGrants(await api(`/api/documents/${encodeURIComponent(currentDoc.id)}/grants`));
    loadHistory(currentDoc.id);
  }

  $("shareForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const exp = $("shareExp").value;
    const json = { username: $("shareUser").value.trim(), permission: $("sharePerm").value };
    if (exp) json.expires_at = new Date(exp).toISOString();
    try {
      await api(`/api/documents/${encodeURIComponent(currentDoc.id)}/grants`, { method: "POST", json });
      $("shareForm").reset();
      SD.showMsg($("shareMsg"), `Shared with ${json.username} as ${json.permission}.`, "ok");
      refreshGrants(); loadDocs();
    } catch (err) { SD.showMsg($("shareMsg"), err.message); }
  });

  async function changeGrant(g, json) {
    try { await api(`/api/documents/${encodeURIComponent(currentDoc.id)}/grants/${g.id}`, { method: "PATCH", json }); refreshGrants(); }
    catch (err) { handleErr(err); }
  }

  async function revokeGrant(g) {
    if (!confirm(`Revoke ${g.grantee}'s access? Copies they already downloaded cannot be recalled.`)) return;
    try {
      await api(`/api/documents/${encodeURIComponent(currentDoc.id)}/grants/${g.id}`, { method: "DELETE" });
      toast(`Access revoked for ${g.grantee}`);
      refreshGrants(); loadDocs();
    } catch (err) { handleErr(err); }
  }

  async function loadHistory(id) {
    const rows = await api(`/api/documents/${encodeURIComponent(id)}/activity`);
    const body = clear($("historyBody"));
    if (!rows.length) { body.append(emptyRow(5, "No activity.")); return; }
    for (const r of rows.slice(0, 50)) {
      body.append(el("tr", {}, el("td", { text: fmtDate(r.timestamp) }), el("td", { text: r.actor_name || "—" }),
        el("td", {}, el("code", { text: r.action })), el("td", {}, outcomeChip(r.outcome)),
        el("td", { class: "small", text: detailsText(r.details) })));
    }
  }

  // ---------------------------------------------------------------- admin
  async function loadAdmin() {
    const s = await api("/api/admin/stats");
    const box = clear($("adminStats"));
    for (const [k, label] of [["users", "Users"], ["active_users", "Active users"], ["documents", "Documents"],
      ["active_grants", "Active shares"], ["active_sessions", "Live sessions"], ["audit_records", "Audit records"]])
      box.append(el("div", { class: "stat" }, el("div", { class: "v", text: s[k] }), el("div", { class: "k", text: label })));
    showAdminTab("users");
  }

  const adminLoaders = { users: loadUsers, audit: loadAudit, alerts: loadAlerts, integrity: async () => {} };
  function showAdminTab(t) {
    for (const b of document.querySelectorAll("[data-atab]")) b.classList.toggle("active", b.dataset.atab === t);
    for (const k of Object.keys(adminLoaders)) $(`atab-${k}`).hidden = k !== t;
    adminLoaders[t]().catch(handleErr);
  }
  for (const b of document.querySelectorAll("[data-atab]")) b.addEventListener("click", () => showAdminTab(b.dataset.atab));

  async function loadUsers() {
    const users = await api("/api/admin/users");
    const body = clear($("usersBody"));
    for (const u of users) {
      const status = !u.is_active ? chip("deactivated", "bad") : u.locked ? chip("locked", "warn")
        : u.must_change_password ? chip("must change pw", "warn") : chip("active", "ok");
      const actions = el("div", { class: "actions" });
      if (u.id !== me.id) {
        actions.append(
          el("button", { class: "btn small", text: u.is_active ? "Deactivate" : "Activate",
            on: { click: () => adminUpdate(u, { is_active: !u.is_active }) } }),
          el("button", { class: "btn small", text: u.role === "admin" ? "Make user" : "Make admin",
            on: { click: () => adminUpdate(u, { role: u.role === "admin" ? "user" : "admin" }) } }),
          el("button", { class: "btn small", text: "Reset password", on: { click: () => resetPw(u) } }));
        if (u.locked) actions.append(el("button", { class: "btn small", text: "Unlock", on: { click: () => unlock(u) } }));
      } else actions.append(el("span", { class: "muted small", text: "(you)" }));
      body.append(el("tr", {}, el("td", { class: "num", text: u.id }), el("td", { text: u.username }),
        el("td", { text: u.email }), el("td", {}, chip(u.role, u.role === "admin" ? "warn" : "")), el("td", {}, status),
        el("td", { class: "num", text: u.documents }), el("td", {}, actions)));
    }
  }

  async function adminUpdate(u, json) {
    if (!confirm(`Apply ${JSON.stringify(json)} to ${u.username}? Their sessions will be signed out.`)) return;
    try { await api(`/api/admin/users/${u.id}`, { method: "PATCH", json }); toast("User updated"); loadUsers(); }
    catch (err) { handleErr(err); }
  }
  async function unlock(u) {
    try { await api(`/api/admin/users/${u.id}/unlock`, { method: "POST" }); toast(`${u.username} unlocked`); loadUsers(); }
    catch (err) { handleErr(err); }
  }
  async function resetPw(u) {
    if (!confirm(`Reset ${u.username}'s password? A one-time temporary password will be shown once.`)) return;
    try {
      const r = await api(`/api/admin/users/${u.id}/reset-password`, { method: "POST" });
      SD.showMsg($("resetMsg"), `Temporary password for ${u.username}: ${r.temporary_password} — ${r.message}`, "warn");
      loadUsers();
    } catch (err) { handleErr(err); }
  }

  async function loadAudit() {
    const p = new URLSearchParams({ limit: "200" });
    for (const [id, key] of [["fActor", "actor"], ["fAction", "action"], ["fOutcome", "outcome"], ["fTarget", "target"]])
      if ($(id).value.trim()) p.set(key, $(id).value.trim());
    const r = await api(`/api/admin/audit?${p}`);
    $("auditCount").textContent = `${r.total} matching record(s), newest first`;
    const body = clear($("auditBody"));
    if (!r.items.length) { body.append(emptyRow(8, "No records.")); return; }
    for (const x of r.items) {
      body.append(el("tr", {}, el("td", { class: "num", text: x.seq }), el("td", { text: fmtDate(x.timestamp) }),
        el("td", { text: x.actor_name || "—" }), el("td", {}, el("code", { text: x.action })),
        el("td", {}, outcomeChip(x.outcome)),
        el("td", {}, el("code", { text: x.target_id ? `${x.target_type}:${x.target_id}` : "" })),
        el("td", { class: "small", text: detailsText(x.details) }), el("td", { text: x.ip || "" })));
    }
  }
  $("auditFilter").addEventListener("submit", (e) => { e.preventDefault(); loadAudit().catch(handleErr); });

  $("verifyChainBtn").addEventListener("click", async () => {
    try {
      const r = await api("/api/admin/audit/verify");
      const detail = r.issues.map((i) => `#${i.seq ?? "-"} ${i.problem}: ${i.detail}`).join(" | ");
      SD.showMsg($("chainResult"), `${r.message}. ${r.total_records} records checked, head #${r.head_seq}, anchor #${r.anchor_seq}. ${detail}`,
        r.valid ? "ok" : "error");
      loadAudit();
    } catch (err) { handleErr(err); }
  });

  async function loadAlerts() {
    const alerts = await api("/api/admin/alerts");
    const body = clear($("alertsBody"));
    if (!alerts.length) { body.append(emptyRow(6, "No suspicious activity detected.")); return; }
    const kind = { critical: "bad", high: "bad", medium: "warn", low: "grey" };
    for (const a of alerts) {
      body.append(el("tr", {}, el("td", {}, chip(a.severity, kind[a.severity])), el("td", {}, el("code", { text: a.rule })),
        el("td", { text: a.subject }), el("td", { class: "num", text: a.count }), el("td", { text: fmtDate(a.last_seen) }),
        el("td", { text: a.description })));
    }
  }

  $("scanBtn").addEventListener("click", async () => {
    try {
      const r = await api("/api/admin/integrity-scan", { method: "POST" });
      SD.showMsg($("scanMsg"), `${r.documents} document(s) checked, ${r.failures} failure(s).`, r.failures ? "error" : "ok");
      const body = clear($("scanBody"));
      for (const x of r.results)
        body.append(el("tr", {}, el("td", {}, el("code", { text: x.document_id })), el("td", { text: x.owner }),
          el("td", { text: `v${x.version}` }), el("td", {}, chip(x.status, x.status === "intact" ? "ok" : "bad")),
          el("td", { text: x.failed_stage || "" })));
    } catch (err) { handleErr(err); }
  });

  boot();
})();
