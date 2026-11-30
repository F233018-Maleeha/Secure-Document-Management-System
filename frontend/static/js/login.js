"use strict";
(function () {
  const $ = (id) => document.getElementById(id);
  const msg = $("authMsg");

  function showTab(login) {
    $("tabLogin").classList.toggle("active", login);
    $("tabRegister").classList.toggle("active", !login);
    $("loginForm").hidden = !login;
    $("registerForm").hidden = login;
    SD.showMsg(msg, "");
  }
  $("tabLogin").addEventListener("click", () => showTab(true));
  $("tabRegister").addEventListener("click", () => showTab(false));

  // Already signed in? go straight to the app.
  SD.api("/api/auth/me").then(() => location.replace("/app")).catch(() => {});

  $("loginForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    SD.showMsg(msg, "");
    try {
      await SD.api("/api/auth/login", { method: "POST",
        json: { username: $("loginUser").value.trim(), password: $("loginPass").value } });
      location.replace("/app");
    } catch (err) {
      $("loginPass").value = "";
      SD.showMsg(msg, err.message, err.status === 423 || err.status === 429 ? "warn" : "error");
    }
  });

  $("registerForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    if ($("regPass").value !== $("regPass2").value) { SD.showMsg(msg, "Passwords do not match"); return; }
    try {
      await SD.api("/api/auth/register", { method: "POST", json: {
        username: $("regUser").value.trim(), email: $("regEmail").value.trim(), password: $("regPass").value } });
      $("loginUser").value = $("regUser").value.trim();
      $("registerForm").reset();
      showTab(true);
      SD.showMsg(msg, "Account created – please sign in.", "ok");
    } catch (err) {
      SD.showMsg(msg, err.message);
    }
  });
})();
