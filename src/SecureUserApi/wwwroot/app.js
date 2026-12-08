(() => {
  let accessToken = sessionStorage.getItem("secureUserApi_jwt") || "";

  const authBadge = document.getElementById("authStatusBadge");

  function updateAuthStatus(email) {
    if (accessToken) {
      authBadge.textContent = email ? `Sessiya: ${email}` : "Sessiya: Aktiv (JWT)";
      authBadge.className = "status-pill status-auth";
    } else {
      authBadge.textContent = "Sessiya: Qonaq";
      authBadge.className = "status-pill status-anon";
    }
  }
  updateAuthStatus();

  // Tab switching
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
    });
  });

  async function apiCall(path, method = "GET", body = null, useAuth = false) {
    const headers = { "Content-Type": "application/json" };
    if (useAuth && accessToken) {
      headers["Authorization"] = `Bearer ${accessToken}`;
    }
    const res = await fetch(path, {
      method,
      headers,
      body: body ? JSON.stringify(body) : null
    });
    const text = await res.text();
    let json = null;
    try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text }; }
    return { status: res.status, ok: res.ok, data: json };
  }

  function maskToken(value) {
    const token = String(value ?? "");
    if (token.length <= 12) return "••••••";
    return `${token.slice(0, 6)}…${token.slice(-4)}`;
  }

  // Tokens (JWT / reset) must never be rendered in clear text on the page
  function redactForDisplay(value) {
    if (Array.isArray(value)) return value.map(redactForDisplay);
    if (value && typeof value === "object") {
      const copy = {};
      for (const [key, val] of Object.entries(value)) {
        copy[key] = typeof val === "string" && /token/i.test(key) ? maskToken(val) : redactForDisplay(val);
      }
      return copy;
    }
    return value;
  }

  function showResult(elId, result) {
    const el = document.getElementById(elId);
    el.textContent = `HTTP ${result.status}\n` + JSON.stringify(redactForDisplay(result.data), null, 2);
  }

  // Password strength meter
  const regPwInput = document.getElementById("regPassword");
  const strengthBar = document.getElementById("strengthBar");
  const strengthText = document.getElementById("strengthText");
  regPwInput.addEventListener("input", () => {
    const v = regPwInput.value;
    let score = 0;
    if (v.length >= 10) score++;
    if (/[A-Z]/.test(v)) score++;
    if (/[a-z]/.test(v)) score++;
    if (/[0-9]/.test(v)) score++;
    if (/[^a-zA-Z0-9]/.test(v)) score++;
    const pct = (score / 5) * 100;
    strengthBar.style.width = `${pct}%`;
    strengthBar.style.background = score < 3 ? "#ef4444" : score < 5 ? "#f59e0b" : "#10b981";
    strengthText.textContent = score === 5
      ? "Parol təhlükəsizlik siyasətinə tam uyğundur (Argon2id ilə heşlənəcək)."
      : `Tələb olunan meyarlar: ${score}/5 (≥10 simvol, A-Z, a-z, 0-9, xüsusi simvol)`;
  });

  // Register
  document.getElementById("registerForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await apiCall("/api/auth/register", "POST", {
      fullName: document.getElementById("regFullName").value,
      email: document.getElementById("regEmail").value,
      password: document.getElementById("regPassword").value
    });
    showResult("registerResult", res);
  });

  // Login
  document.getElementById("loginForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await apiCall("/api/auth/login", "POST", {
      email: document.getElementById("loginEmail").value,
      password: document.getElementById("loginPassword").value
    });
    showResult("loginResult", res);
    if (res.ok && res.data?.accessToken) {
      accessToken = res.data.accessToken;
      sessionStorage.setItem("secureUserApi_jwt", accessToken);
      updateAuthStatus(res.data.user?.email);
      await loadDashboard();
    }
  });

  // Forgot Password
  document.getElementById("forgotForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const email = document.getElementById("forgotEmail").value;
    const res = await apiCall("/api/auth/forgot-password", "POST", { email });
    showResult("forgotResult", res);
    await loadOutbox();
  });

  async function loadOutbox() {
    const container = document.getElementById("outboxList");
    const res = await apiCall("/api/dev-sandbox/outbox");
    if (!res.ok || !Array.isArray(res.data) || res.data.length === 0) {
      container.textContent = "Sandbox e-poçt qutusu boşdur (və ya mövcud olmayan e-poçt üçün token yaradılmayıb).";
      return;
    }
    container.innerHTML = "";
    res.data.slice(0, 5).forEach((item) => {
      const div = document.createElement("div");
      div.className = "outbox-item";
      const info = document.createElement("div");
      info.innerHTML = `<strong>${escapeHtml(item.maskedEmail)}</strong><br><small>Token: <code>${escapeHtml(maskToken(item.resetToken))}</code> (gizlədilib)</small>`;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-sm btn-primary";
      btn.textContent = "İstifadə et";
      btn.addEventListener("click", () => {
        document.getElementById("resetToken").value = item.resetToken;
      });
      div.appendChild(info);
      div.appendChild(btn);
      container.appendChild(div);
    });
  }
  document.getElementById("refreshOutboxBtn").addEventListener("click", loadOutbox);

  // Reset Password
  document.getElementById("resetForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await apiCall("/api/auth/reset-password", "POST", {
      token: document.getElementById("resetToken").value,
      newPassword: document.getElementById("resetNewPassword").value
    });
    showResult("resetResult", res);
  });

  // Dashboard
  async function loadDashboard() {
    if (!accessToken) {
      document.getElementById("profileResult").textContent = "Aktiv JWT sessiyası yoxdur. Əvvəlcə daxil olun.";
      return;
    }
    const profileRes = await apiCall("/api/users/me", "GET", null, true);
    showResult("profileResult", profileRes);
    if (profileRes.status === 401) {
      accessToken = "";
      sessionStorage.removeItem("secureUserApi_jwt");
      updateAuthStatus();
      return;
    }
    if (profileRes.ok) {
      updateAuthStatus(profileRes.data.email);
    }

    const auditRes = await apiCall("/api/users/me/audit-logs?take=15", "GET", null, true);
    const tbody = document.getElementById("auditTableBody");
    tbody.innerHTML = "";
    if (!auditRes.ok || !Array.isArray(auditRes.data) || auditRes.data.length === 0) {
      tbody.innerHTML = `<tr><td colspan="4" class="muted">Audit qeydi tapılmadı.</td></tr>`;
      return;
    }
    auditRes.data.forEach((row) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td>${escapeHtml(new Date(row.createdAtUtc).toISOString().replace("T", " ").slice(0, 19))}</td>
        <td><code>${escapeHtml(row.eventType)}</code></td>
        <td class="${row.isSuccess ? "badge-ok" : "badge-fail"}">${row.isSuccess ? "UĞURLU" : "BLOK/XƏTA"}</td>
        <td>${escapeHtml(row.details || "-")}</td>
      `;
      tbody.appendChild(tr);
    });
  }

  document.getElementById("refreshProfileBtn").addEventListener("click", loadDashboard);
  document.getElementById("refreshAuditBtn").addEventListener("click", loadDashboard);

  document.getElementById("logoutAllBtn").addEventListener("click", async () => {
    const res = await apiCall("/api/auth/logout-all", "POST", null, true);
    showResult("profileResult", res);
    if (res.ok) {
      accessToken = "";
      sessionStorage.removeItem("secureUserApi_jwt");
      updateAuthStatus();
    }
  });

  document.getElementById("changePasswordForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await apiCall("/api/auth/change-password", "POST", {
      currentPassword: document.getElementById("currentPassword").value,
      newPassword: document.getElementById("newPassword").value
    }, true);
    showResult("changePasswordResult", res);
    if (res.ok) {
      accessToken = "";
      sessionStorage.removeItem("secureUserApi_jwt");
      updateAuthStatus();
    }
  });

  // Security Lab
  const labOut = document.getElementById("labOutput");
  function appendLab(line) {
    labOut.textContent += line + "\n";
  }

  document.getElementById("btnTestBruteForce").addEventListener("click", async () => {
    const email = document.getElementById("labEmail").value.trim();
    labOut.textContent = `=== Brute Force & 5-Attempt Account Lockout Sınağı (${email}) ===\n`;
    await apiCall("/api/auth/register", "POST", {
      fullName: "Lab Test User",
      email,
      password: "StrongLab#Password2026"
    });
    for (let i = 1; i <= 6; i++) {
      const res = await apiCall("/api/auth/login", "POST", {
        email,
        password: `WrongPass#${i}`
      });
      appendLab(`Cəhd #${i}: HTTP ${res.status} -> ${res.data?.detail || JSON.stringify(res.data)}`);
    }
  });

  document.getElementById("btnTestEnumeration").addEventListener("click", async () => {
    const existing = document.getElementById("labEmail").value.trim();
    const missing = `nonexistent_${Date.now()}@example.com`;
    labOut.textContent = "=== Anti-User Enumeration Müqayisəsi (/api/auth/forgot-password) ===\n";
    const r1 = await apiCall("/api/auth/forgot-password", "POST", { email: existing });
    const r2 = await apiCall("/api/auth/forgot-password", "POST", { email: missing });
    appendLab(`Mövcud hesab (${existing}): HTTP ${r1.status} -> ${JSON.stringify(r1.data)}`);
    appendLab(`Mövcud olmayan hesab (${missing}): HTTP ${r2.status} -> ${JSON.stringify(r2.data)}`);
    appendLab(`Nəticə: Cavablar 100% eynidirmi? -> ${JSON.stringify(r1.data) === JSON.stringify(r2.data) ? "BƏLİ (User Enumeration bloklanıb)" : "XEYR"}`);
  });

  document.getElementById("btnTestSqli").addEventListener("click", async () => {
    labOut.textContent = "=== SQL Injection Payload Sınağı ===\n";
    const res = await apiCall("/api/auth/login", "POST", {
      email: "admin@example.com' OR '1'='1",
      password: "' OR '1'='1"
    });
    appendLab(`Payload: email="admin@example.com' OR '1'='1"\nHTTP ${res.status} -> ${JSON.stringify(res.data, null, 2)}`);
  });

  document.getElementById("btnTestRateLimit").addEventListener("click", async () => {
    labOut.textContent = "=== Rate Limiting (HTTP 429) Sınağı ===\n";
    for (let i = 1; i <= 7; i++) {
      const res = await apiCall("/api/auth/forgot-password", "POST", {
        email: `ratelimit_${i}@example.com`
      });
      appendLab(`Sorğu #${i}: HTTP ${res.status} -> ${res.data?.title || res.data?.message}`);
    }
  });

  function escapeHtml(str) {
    return String(str)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#039;");
  }

  if (accessToken) {
    loadDashboard();
  }
})();
