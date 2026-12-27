/* =====================================================================
   قَيد (Qayd) — Liquid Glass Frontend Controller (v2: Per-Action Approval)
   - Server-authoritative state (ZERO optimistic mutations on protected items!)
   - Tightening actions execute IMMEDIATELY without partner approval.
   - Loosening actions prompt an inline "Are you sure?" modal, send a
     SINGLE-PURPOSE request to the partner, and apply ONLY that action!
   ===================================================================== */

(() => {
  const hasWebView = !!(window.chrome && window.chrome.webview);
  const pendingReplies = new Map();
  let reqCounter = 0;

  const savedTheme = localStorage.getItem("qayd_theme") || "light";
  document.documentElement.setAttribute("data-theme", savedTheme);

  const state = {
    online: false,
    selectedPartnerMode: "email",
    selectedDelayMins: 1440,
    onbIndex: 0,
    pendingList: [],
    eventsList: [],
    installedAppsCache: null,
    status: {
      protectionEnabled: true,
      dnsProxyRunning: false,
      extensionAlive: false,
      streakDays: 0,
      blockedCount: 0,
      adultDomainCount: 0,
      partnerPinSet: false,
      partnerEmailSet: false
    },
    cfg: {
      protectionEnabled: true,
      strictTamperLock: true,
      blockAdultSites: true,
      enforceSafeSearch: true,
      enforceYouTubeSafeSearch: true,
      blockDoH: true,
      blockUnsupportedBrowsers: true,
      blockNewApps: false,
      blockYouTubeShorts: false,
      blockInstagramReels: false,
      blockTikTok: false,
      showBlockScreen: true,
      notifyPartnerOnTamper: false,
      motivationalMessage: "غضّ البصر راحة للقلب وصفاء للذهن — أنت أقوى من هذه اللحظة.",
      focusModeForceEnabled: false,
      enforceExtensionLock: false,
      disableIncognito: true,
      upstreamDnsPrimary: "1.1.1.3",
      upstreamDnsSecondary: "94.140.14.15",
      allowedBrowsers: ["chrome.exe", "msedge.exe", "firefox.exe"],
      blockedDomains: [],
      blockedApps: [],
      globalKeywords: [],
      domainExceptions: [],
      appExceptions: [],
      focusSchedules: [],
      accountability: {
        mode: "email",
        partnerName: "",
        partnerEmail: "",
        smtpHost: "smtp.gmail.com",
        smtpPort: 587,
        smtpUsername: "",
        smtpUseTls: true,
        emailVerified: false,
        timeDelayMinutes: 1440
      }
    }
  };

  // --- Bridge to Native C# Shell ---
  if (hasWebView) {
    window.chrome.webview.addEventListener("message", (event) => {
      const msg = event.data;
      if (msg && msg.reqId && pendingReplies.has(msg.reqId)) {
        const resolve = pendingReplies.get(msg.reqId);
        pendingReplies.delete(msg.reqId);
        resolve(msg.payload);
      }
    });
  }

  function nativeSend(action, extra = {}) {
    if (!hasWebView) return Promise.resolve({ ok: false, offline: true });
    return new Promise((resolve) => {
      const reqId = "r" + (++reqCounter);
      pendingReplies.set(reqId, resolve);
      window.chrome.webview.postMessage({ action, reqId, ...extra });
      setTimeout(() => {
        if (pendingReplies.has(reqId)) {
          pendingReplies.delete(reqId);
          resolve({ ok: false, timeout: true });
        }
      }, 20000);
    });
  }

  function nativeFire(action) {
    if (hasWebView) window.chrome.webview.postMessage({ action });
  }

  function pipeCall(data) {
    return nativeSend("pipe", { data });
  }

  function cleanSecret(val) {
    return String(val || "").replace(/[\s\u00A0\u200B-\u200F\u202A-\u202E\uFEFF]+/g, "");
  }

  function toast(msg, kind = "ok") {
    const stack = document.getElementById("toastStack");
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transform = "translateY(-8px) scale(0.95)";
      el.style.transition = "all 0.28s ease";
      setTimeout(() => el.remove(), 300);
    }, 3800);
  }

  function escapeHtml(s) {
    return String(s || "").replace(/[&<>"']/g, (c) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    }[c]));
  }

  function fmtMin(m) {
    const h = String(Math.floor(m / 60)).padStart(2, "0");
    const min = String(m % 60).padStart(2, "0");
    return `${h}:${min}`;
  }

  function isLockActive() {
    const acc = state.cfg.accountability || {};
    if (!state.cfg.strictTamperLock || acc.mode === "none") return false;
    if (acc.mode === "time_delay") return true;
    if (acc.mode === "partner_pin") return !!state.status.partnerPinSet;
    return !!acc.partnerEmail && !!acc.emailVerified;
  }

  // --- Specular Pointer Tracking ---
  document.addEventListener("pointermove", (e) => {
    const card = e.target.closest(".interactive-glass");
    if (!card) return;
    const rect = card.getBoundingClientRect();
    card.style.setProperty("--mx", `${((e.clientX - rect.left) / rect.width) * 100}%`);
    card.style.setProperty("--my", `${((e.clientY - rect.top) / rect.height) * 100}%`);
  });

  // --- Window Drag & Controls ---
  ["dragZoneBrand", "dragZoneMiddle"].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.addEventListener("mousedown", (e) => {
      if (e.button === 0) nativeFire("window_drag");
    });
  });
  document.getElementById("minBtn").addEventListener("click", () => nativeFire("window_minimize"));
  document.getElementById("maxBtn").addEventListener("click", () => nativeFire("window_maximize"));
  document.getElementById("closeBtn").addEventListener("click", () => nativeFire("window_close"));

  // Theme Toggle
  const themeBtn = document.getElementById("themeBtn");
  const themeIcon = document.getElementById("themeIcon");
  function syncThemeIcon() {
    const isLight = document.documentElement.getAttribute("data-theme") === "light";
    themeIcon.innerHTML = isLight
      ? '<circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/>'
      : '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>';
  }
  syncThemeIcon();
  themeBtn.addEventListener("click", () => {
    const next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("qayd_theme", next);
    syncThemeIcon();
  });

  // --- Floating Bottom Navigation ---
  function movePillIndicator(container, indicator, activeBtn) {
    if (!container || !indicator || !activeBtn) return;
    const cRect = container.getBoundingClientRect();
    const bRect = activeBtn.getBoundingClientRect();
    indicator.style.width = `${bRect.width}px`;
    indicator.style.left = "0px";
    indicator.style.transform = `translateX(${bRect.left - cRect.left}px)`;
  }

  const nav = document.getElementById("floatingNav");
  const navInd = document.getElementById("navIndicator");
  const navBtns = Array.from(nav.querySelectorAll(".nav-btn"));
  const pages = Array.from(document.querySelectorAll(".page"));

  function switchTab(tab) {
    navBtns.forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
    pages.forEach((p) => p.classList.toggle("active", p.dataset.page === tab));
    requestAnimationFrame(() => movePillIndicator(nav, navInd, nav.querySelector(`.nav-btn[data-tab="${tab}"]`)));
    if (tab === "blocks") {
      requestAnimationFrame(() => {
        const seg = document.getElementById("blocksSeg");
        movePillIndicator(seg, document.getElementById("blocksSegThumb"), seg.querySelector(".seg-btn.active"));
      });
    }
  }
  navBtns.forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab)));
  window.addEventListener("resize", () => {
    movePillIndicator(nav, navInd, nav.querySelector(".nav-btn.active"));
    const seg = document.getElementById("blocksSeg");
    movePillIndicator(seg, document.getElementById("blocksSegThumb"), seg.querySelector(".seg-btn.active"));
  });

  const blocksSeg = document.getElementById("blocksSeg");
  const blocksThumb = document.getElementById("blocksSegThumb");
  const segBtns = Array.from(blocksSeg.querySelectorAll(".seg-btn"));
  const subviews = Array.from(document.querySelectorAll(".subview"));
  segBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      segBtns.forEach((x) => x.classList.toggle("active", x === btn));
      subviews.forEach((sv) => sv.classList.toggle("active", sv.dataset.subview === btn.dataset.sub));
      movePillIndicator(blocksSeg, blocksThumb, btn);
    });
  });

  // --- Load Config (ONLY on boot, retry, or server response) ---
  function populateConfigInputs() {
    document.getElementById("inpPartnerName").value = state.cfg.accountability.partnerName || "";
    document.getElementById("inpPartnerEmail").value = state.cfg.accountability.partnerEmail || "";
    document.getElementById("inpSmtpUser").value = state.cfg.accountability.smtpUsername || "";
    document.getElementById("inpSmtpHost").value = state.cfg.accountability.smtpHost || "smtp.gmail.com";
    document.getElementById("inpSmtpPort").value = state.cfg.accountability.smtpPort || 587;
    document.getElementById("inpMotivational").value = state.cfg.motivationalMessage || "";
    syncProviderPillFromHost(state.cfg.accountability.smtpHost || "smtp.gmail.com");
  }

  function syncProviderPillFromHost(host) {
    const h = (host || "").toLowerCase();
    document.querySelectorAll("#providerPills .delay-pill").forEach((p) => {
      p.classList.toggle("active", h === (p.dataset.host || "").toLowerCase());
    });
  }

  function applyServerConfig(cfgObj) {
    if (!cfgObj) return;
    state.cfg = { ...state.cfg, ...cfgObj };
    state.cfg.accountability = { ...state.cfg.accountability, ...(cfgObj.accountability || {}) };
    state.selectedDelayMins = state.cfg.accountability.timeDelayMinutes || 1440;
    render();
  }

  function updateStatusUiOnly() {
    const st = state.status;
    document.getElementById("connPill").textContent = !state.online
      ? "وضع المعاينة"
      : (st.protectionEnabled ? "يعمل بهدوء في الخلفية" : "متوقف مؤقتاً");
    document.getElementById("statStreak").textContent = st.streakDays || 0;
    document.getElementById("statBlocked").textContent = st.blockedCount || 0;
    const ac = st.adultDomainCount || 0;
    document.getElementById("adultCountText").textContent =
      ac > 0 ? `${ac.toLocaleString("en-US")} نطاق محظور محلياً (+ DNS العائلي 1.1.1.3)` : "قاعدة أولية نشطة (+ DNS العائلي 1.1.1.3)";

    const extAlive = !!st.extensionAlive;
    document.getElementById("statExtTitle").textContent = extAlive ? "إضافة كروم متصلة" : "إضافة كروم";
    document.getElementById("statExtSub").textContent = extAlive ? "تصفية الصفحات ويوتيوب تعمل" : "اضغط للربط في خطوة واحدة";
    document.getElementById("extLinkAction").textContent = extAlive ? "مفعّلة ✓" : "ربط ←";
    document.getElementById("extIconWrap").className = `stat-icon ${extAlive ? "teal" : "amber"}`;
    document.getElementById("extHelperBanner").classList.toggle("hidden", extAlive && state.cfg.enforceExtensionLock);

    const sDot = document.getElementById("sessionDot");
    const sLabel = document.getElementById("sessionLabel");
    if (state.pendingList.length > 0) {
      sDot.classList.remove("unlocked");
      sLabel.textContent = `طلبات معلّقة (${state.pendingList.length})`;
    } else if (isLockActive()) {
      sDot.classList.remove("unlocked");
      sLabel.textContent = "محمي بشريك الأمان";
    } else {
      sDot.classList.add("unlocked");
      sLabel.textContent = "غير مقفل بعد";
    }
  }

  async function refreshPending() {
    if (!state.online) return;
    const p = await pipeCall({ cmd: "GET_PENDING" });
    if (p && p.ok && Array.isArray(p.pending)) {
      state.pendingList = p.pending;
      updateStatusUiOnly();
      renderPendingList();
    }
    const ev = await pipeCall({ cmd: "GET_EVENTS" });
    if (ev && ev.ok && Array.isArray(ev.events)) {
      state.eventsList = ev.events;
      renderEventsList();
    }
  }

  function renderEventsList() {
    const el = document.getElementById("eventsListContainer");
    if (!el) return;
    if (!state.eventsList.length) {
      el.innerHTML = `<div class="empty-hint">لا توجد محاولات مسجّلة حتى الآن.</div>`;
      return;
    }
    const srcMap = { dns: "DNS", extension: "المتصفح", agent: "النظام", tamper: "حماية العبث" };
    el.innerHTML = state.eventsList.slice(0, 20).map((ev) => {
      const dt = new Date((ev.epochSec || 0) * 1000);
      const timeStr = isNaN(dt.getTime()) ? "" : dt.toLocaleTimeString("ar-EG", { hour: "2-digit", minute: "2-digit" });
      return `
        <div class="list-row">
          <div>
            <strong>${escapeHtml(ev.reason || "حظر")}</strong>
            <small>${escapeHtml(ev.detail || "")}</small>
          </div>
          <div style="display:flex;align-items:center;gap:8px;">
            <span class="event-badge ${ev.source === "tamper" ? "tamper" : ""}">${srcMap[ev.source] || ev.source}</span>
            <small>${timeStr}</small>
          </div>
        </div>`;
    }).join("");
  }

  async function refreshStatusOnly() {
    const st = await pipeCall({ cmd: "GET_STATUS" });
    if (!st || !st.ok) {
      state.online = false;
      document.getElementById("offlineBanner").classList.remove("hidden");
      document.getElementById("connPill").textContent = "وضع المعاينة";
      return;
    }
    const wasOffline = !state.online;
    state.online = true;
    state.status = st;
    document.getElementById("offlineBanner").classList.add("hidden");
    updateStatusUiOnly();
    await refreshPending();
    if (wasOffline) {
      const cfgResp = await pipeCall({ cmd: "GET_CONFIG" });
      if (cfgResp && cfgResp.ok && cfgResp.config) {
        applyServerConfig(cfgResp.config);
        state.selectedPartnerMode = state.cfg.accountability.mode || "email";
        populateConfigInputs();
        render();
      }
    }
  }

  async function loadAll() {
    const st = await pipeCall({ cmd: "GET_STATUS" });
    if (!st || !st.ok) {
      state.online = false;
      document.getElementById("offlineBanner").classList.remove("hidden");
      document.getElementById("connPill").textContent = "وضع المعاينة";
      populateConfigInputs();
      render();
      return;
    }
    state.online = true;
    state.status = st;
    document.getElementById("offlineBanner").classList.add("hidden");
    const cfgResp = await pipeCall({ cmd: "GET_CONFIG" });
    if (cfgResp && cfgResp.ok && cfgResp.config) {
      applyServerConfig(cfgResp.config);
      state.selectedPartnerMode = state.cfg.accountability.mode || "email";
      populateConfigInputs();
    }
    await refreshPending();
    render();
  }

  // --- Atomic Tightening Helper (NO Partner Approval EVER Needed!) ---
  async function tighten(op, payload, successMsg) {
    if (!state.online) {
      toast("وضع المعاينة — شغّل المثبّت أولاً.", "warn");
      return false;
    }
    const resp = await pipeCall({ cmd: "TIGHTEN_ACTION", op, payload });
    if (resp && resp.ok && resp.config) {
      applyServerConfig(resp.config);
      if (successMsg) toast(successMsg, "ok");
      return true;
    }
    toast(resp?.error || "تعذر تطبيق الإجراء.", "err");
    render();
    return false;
  }

  // --- Per-Action Approval Flow (BlockerHero-style!) ---
  async function requestLoosen(actionType, label, payload = {}) {
    if (!state.online) {
      toast("وضع المعاينة — شغّل المثبّت أولاً.", "warn");
      return;
    }
    const needsApproval = isLockActive();
    const confirmText = needsApproval
      ? `<p style="line-height:1.8;font-size:15px;">هل أنت متأكد أنك تريد:<br/><strong>${escapeHtml(label)}</strong>؟</p>
         <p class="muted-small" style="margin-top:10px;">سيُرسل طلب خاص بهذا الإجراء وحده فقط إلى شريك الأمان — ولن يُفتح أي إعداد آخر!</p>`
      : `<p style="line-height:1.8;font-size:15px;">هل أنت متأكد أنك تريد:<br/><strong>${escapeHtml(label)}</strong>؟</p>`;

    openModal(
      "تأكيد الإجراء",
      confirmText,
      async () => {
        const resp = await pipeCall({
          cmd: "REQUEST_ACTION",
          actionType,
          label,
          payload
        });
        if (!resp || !resp.ok) {
          toast(resp?.message || resp?.error || "تعذر إرسال الطلب.", "err");
          return true;
        }
        if (resp.appliedImmediately) {
          if (resp.uninstallAuthorized) {
            toast("تم تجهيز الإزالة — شغّل Uninstall-Qayd.bat كمسؤول.", "ok");
          } else if (resp.config) {
            applyServerConfig(resp.config);
            toast(`تم تنفيذ: ${label} ✓`, "ok");
          }
          return true;
        }
        toast(resp.message || "تم إرسال الطلب لشريك الأمان.", "ok");
        await refreshPending();
        setTimeout(() => openCodeEntryModal(resp.requestId, label, resp.delaySeconds || 0), 80);
        return true;
      },
      needsApproval ? "نعم، أرسل طلب الموافقة" : "نعم، تنفيذ"
    );
  }

  function openCodeEntryModal(requestId, label, delaySeconds = 0) {
    const mode = state.cfg.accountability.mode;
    let hint = "أدخل رمز الموافقة المكون من 8 حروف الذي أرسله لك شريك الأمان:";
    let labelTxt = "رمز الموافقة الخاص بهذا الطلب";
    if (mode === "partner_pin") {
      hint = "اطلب من شريك الأمان إدخال الرمز السري لتنفيذ هذا الإجراء وحده:";
      labelTxt = "الرمز السري للشريك";
    } else if (mode === "time_delay" && delaySeconds > 0) {
      const hrs = Math.floor(delaySeconds / 3600);
      const mins = Math.floor((delaySeconds % 3600) / 60);
      hint = `بدأ مؤقت التهدئة لهذا الطلب — المتبقي حالياً: ${hrs} ساعة و ${mins} دقيقة. يمكنك إغلاق النافذة والعودة من «طلبات معلّقة» بالأعلى.`;
      labelTxt = "اضغط تأكيد بعد انتهاء المؤقت";
    }

    openModal(
      `موافقة على طلب [${requestId}]`,
      `<div class="pending-box" style="margin:0 0 12px;">
         <div style="font-weight:700;margin-bottom:4px;">الإجراء المطلوب فقط:</div>
         <div>${escapeHtml(label)}</div>
       </div>
       <p class="muted-small" style="margin-bottom:10px;">${hint}</p>
       ${(mode === "time_delay" && delaySeconds > 0) ? "" : `
         <div class="field">
           <label>${labelTxt}</label>
           <input id="mApprovalCode" dir="ltr" autocomplete="off" placeholder="مثال: A7K9M2P4" />
         </div>`}`,
      async () => {
        const codeEl = document.getElementById("mApprovalCode");
        const code = codeEl ? codeEl.value.trim() : "";
        const r = await pipeCall({ cmd: "CONFIRM_ACTION", requestId, code });
        if (r && r.ok) {
          if (r.uninstallAuthorized) {
            toast("تمت الموافقة وتجهيز الإزالة — شغّل Uninstall-Qayd.bat كمسؤول.", "ok");
          } else if (r.config) {
            applyServerConfig(r.config);
            toast(`تم تنفيذ الإجراء بنجاح: ${r.label || label} ✓`, "ok");
          }
          await refreshPending();
          return true;
        }
        toast(r?.error || "الرمز غير صحيح أو المؤقت ما زال جارياً.", "err");
        return false;
      },
      "تأكيد وتنفيذ هذا الإجراء فقط"
    );
  }

  function renderPendingList() {
    const el = document.getElementById("pendingListContainer");
    if (!el) return;
    if (!state.pendingList.length) {
      el.innerHTML = `<div class="empty-hint">لا توجد طلبات بانتظار الموافقة حالياً.</div>`;
      return;
    }
    el.innerHTML = state.pendingList.map((item) => {
      const rem = item.remainingSeconds > 0
        ? ` · متبقٍ ${Math.floor(item.remainingSeconds / 3600)} س ${Math.floor((item.remainingSeconds % 3600) / 60)} د`
        : "";
      return `
        <div class="list-row">
          <div>
            <strong>${escapeHtml(item.detail || item.action)}</strong>
            <small>رقم الطلب: ${escapeHtml(item.requestId)}${rem}</small>
          </div>
          <div class="inline-actions" style="margin:0;">
            <button class="pill-btn primary sm" data-p-enter="${escapeHtml(item.requestId)}">إدخال الرمز</button>
            <button class="pill-btn soft sm" data-p-cancel="${escapeHtml(item.requestId)}">إلغاء</button>
          </div>
        </div>`;
    }).join("");

    el.querySelectorAll("[data-p-enter]").forEach((b) => {
      b.addEventListener("click", () => {
        const item = state.pendingList.find((x) => x.requestId === b.dataset.pEnter);
        if (item) openCodeEntryModal(item.requestId, item.detail || item.action, item.remainingSeconds || 0);
      });
    });
    el.querySelectorAll("[data-p-cancel]").forEach((b) => {
      b.addEventListener("click", async () => {
        await pipeCall({ cmd: "CANCEL_ACTION", requestId: b.dataset.pCancel });
        await refreshPending();
        toast("تم إلغاء الطلب.", "ok");
      });
    });
  }

  document.getElementById("sessionStatusBtn").addEventListener("click", () => {
    switchTab("partner");
    renderPendingList();
  });

  // --- Render UI (strictly mirrors server state!) ---
  function render() {
    const ring = document.getElementById("shieldRing");
    ring.classList.toggle("paused", !state.cfg.protectionEnabled);
    document.getElementById("heroEyebrow").textContent = state.cfg.protectionEnabled ? "الحماية الفعّالة" : "الحماية متوقفة مؤقتاً";
    document.getElementById("heroTitle").textContent = state.cfg.protectionEnabled
      ? "جهازك محمي وهادئ الآن"
      : "الحماية بحاجة للتفعيل";

    updateStatusUiOnly();

    // Toggles strictly reflect server config
    document.getElementById("swAdult").checked = !!state.cfg.blockAdultSites;
    document.getElementById("swSafeGoogle").checked = !!state.cfg.enforceSafeSearch;
    document.getElementById("swSafeYouTube").checked = !!state.cfg.enforceYouTubeSafeSearch;
    document.getElementById("swIncognito").checked = !!state.cfg.disableIncognito;
    document.getElementById("swExtLock").checked = !!state.cfg.enforceExtensionLock;
    document.getElementById("swBrowsers").checked = !!state.cfg.blockUnsupportedBrowsers;
    document.getElementById("swStrict").checked = !!state.cfg.strictTamperLock;
    document.getElementById("swShorts").checked = !!state.cfg.blockYouTubeShorts;
    document.getElementById("swReels").checked = !!state.cfg.blockInstagramReels;
    document.getElementById("swTikTok").checked = !!state.cfg.blockTikTok;
    document.getElementById("swBlockNewApps").checked = !!state.cfg.blockNewApps;
    document.getElementById("swShowBlockScreen").checked = state.cfg.showBlockScreen !== false;
    document.getElementById("swTamperAlert").checked = !!state.cfg.notifyPartnerOnTamper;
    document.getElementById("swFocusForce").checked = !!state.cfg.focusModeForceEnabled;
    document.getElementById("focusNowTitle").textContent = state.cfg.focusModeForceEnabled
      ? "التركيز العميق نشط الآن"
      : "التركيز العميق غير مفعّل الآن";

    // Chips — clicking × NEVER deletes locally; it sends a per-action request!
    renderChips("keywordsChips", state.cfg.globalKeywords, (val) => {
      requestLoosen("REMOVE_KEYWORD", `حذف الكلمة المحظورة «${val}»`, { value: val });
    }, "لا توجد كلمات مضافة بعد — اضغط (+ كلمة) للبدء.");

    renderChips("domainsChips", state.cfg.blockedDomains, (val) => {
      requestLoosen("REMOVE_DOMAIN", `إلغاء حظر الموقع «${val}»`, { value: val });
    }, "المواقع الإباحية الأساسية محجوبة تلقائياً. أضف أي موقع إضافي هنا.");

    renderChips("appsChips", state.cfg.blockedApps, (val) => {
      requestLoosen("REMOVE_APP", `إلغاء حظر التطبيق «${val}»`, { value: val });
    }, "لا توجد تطبيقات محظورة حالياً.");

    // Removing an allowed browser tightens security -> executes immediately!
    renderChips("browsersChips", state.cfg.allowedBrowsers, (val) => {
      tighten("REMOVE_ALLOWED_BROWSER", { value: val }, `تمت إزالة ${val} من المتصفحات المسموحة ✓`);
    }, "أضف المتصفحات المسموح بها.");

    // Removing an exception tightens security -> executes immediately!
    renderExceptions("domExList", state.cfg.domainExceptions, "domain", (ex) => {
      tighten("REMOVE_DOMAIN_EXCEPTION", { domain: ex.domain }, `تم حذف استثناء الموقع ${ex.domain} ✓`);
    }, "لا توجد استثناءات مواقع بعد.");

    renderExceptions("appExList", state.cfg.appExceptions, "processName", (ex) => {
      tighten("REMOVE_APP_EXCEPTION", { processName: ex.processName }, `تم حذف استثناء البرنامج ${ex.processName} ✓`);
    }, "لا توجد استثناءات برامج بعد.");

    // Focus Schedules
    const fc = document.getElementById("focusCards");
    if (!state.cfg.focusSchedules.length) {
      fc.innerHTML = `<div class="empty-hint">لا توجد جداول تركيز — اضغط (+ جدول جديد) لإنشاء روتينك اليومي.</div>`;
    } else {
      fc.innerHTML = state.cfg.focusSchedules.map((f, idx) => {
        const wl = (f.whitelistedApps || []).length ? f.whitelistedApps.join("، ") : "لا استثناءات";
        return `
          <div class="glass-card schedule-card interactive-glass">
            <div class="panel-head" style="margin-bottom:4px;">
              <strong>${escapeHtml(f.name)}</strong>
              <label class="liquid-switch"><input type="checkbox" data-fs-toggle="${idx}" ${f.enabled ? "checked" : ""}/><span></span></label>
            </div>
            <div class="schedule-time">${fmtMin(f.startMinutes)} – ${fmtMin(f.endMinutes)}</div>
            <div class="muted-small">المسموح به: ${escapeHtml(wl)}</div>
            <div class="inline-actions" style="margin-top:12px;">
              <button class="pill-btn soft sm" data-fs-del="${idx}">حذف</button>
            </div>
          </div>`;
      }).join("");
      fc.querySelectorAll("[data-fs-toggle]").forEach((el) => {
        el.addEventListener("change", () => {
          const idx = +el.dataset.fsToggle;
          const sched = state.cfg.focusSchedules[idx];
          if (el.checked) {
            tighten("ENABLE_FOCUS", { index: idx }, `تم تفعيل جدول «${sched.name}» ✓`);
          } else {
            el.checked = true; // Keep UI honest until partner approves!
            requestLoosen("DISABLE_FOCUS", `تعطيل جدول التركيز «${sched.name}»`, { index: idx });
          }
        });
      });
      fc.querySelectorAll("[data-fs-del]").forEach((el) => {
        el.addEventListener("click", () => {
          const idx = +el.dataset.fsDel;
          const sched = state.cfg.focusSchedules[idx];
          requestLoosen("REMOVE_FOCUS", `حذف جدول التركيز «${sched.name}»`, { index: idx });
        });
      });
    }

    // Partner Mode Cards (never overwrite text inputs here!)
    const mode = state.selectedPartnerMode || "email";
    document.querySelectorAll("#partnerModeCards .choice-card").forEach((c) => {
      c.classList.toggle("selected", c.dataset.mode === mode);
    });
    document.getElementById("modePanelEmail").classList.toggle("hidden", mode !== "email");
    document.getElementById("modePanelPin").classList.toggle("hidden", mode !== "partner_pin");
    document.getElementById("modePanelDelay").classList.toggle("hidden", mode !== "time_delay");
    document.querySelectorAll("#delayPills .delay-pill").forEach((p) => {
      p.classList.toggle("active", +p.dataset.mins === state.selectedDelayMins);
    });

    renderPendingList();
  }

  function renderChips(id, items, onRemove, emptyText) {
    const el = document.getElementById(id);
    if (!items || items.length === 0) {
      el.innerHTML = `<div class="empty-hint">${emptyText}</div>`;
      return;
    }
    el.innerHTML = items.map((t, i) => `
      <span class="tag-chip">${escapeHtml(t)}<button data-rm="${i}" title="إزالة">×</button></span>
    `).join("");
    el.querySelectorAll("button[data-rm]").forEach((b) => {
      b.addEventListener("click", () => onRemove(items[+b.dataset.rm]));
    });
  }

  function renderExceptions(id, items, keyField, onRemove, emptyText) {
    const el = document.getElementById(id);
    if (!items || items.length === 0) {
      el.innerHTML = `<div class="empty-hint">${emptyText}</div>`;
      return;
    }
    el.innerHTML = items.map((ex, i) => {
      const desc = ex.mode === "exempt_all_keywords"
        ? "استثناء كل الكلمات داخل هذا النطاق"
        : `كلمات مستثناة: ${(ex.keywords || []).join("، ")}`;
      return `
        <div class="list-row">
          <div><strong>${escapeHtml(ex[keyField])}</strong><small>${escapeHtml(desc)}</small></div>
          <button class="pill-btn soft sm" data-rm="${i}">إزالة</button>
        </div>`;
    }).join("");
    el.querySelectorAll("button[data-rm]").forEach((b) => {
      b.addEventListener("click", () => onRemove(items[+b.dataset.rm]));
    });
  }

  // --- Wire Protection Toggles (ZERO Optimistic Off State!) ---
  function bindProtectionToggle(id, field, label) {
    const el = document.getElementById(id);
    el.addEventListener("change", () => {
      const wantOn = el.checked;
      if (wantOn) {
        tighten("SET_BOOL_TRUE", { field }, `تم تفعيل ${label} ✓`);
      } else {
        // Immediately revert switch visually so it reflects real active protection!
        el.checked = true;
        requestLoosen("DISABLE_SETTING", `إلغاء تفعيل ${label}`, { field });
      }
    });
  }

  bindProtectionToggle("swAdult", "blockAdultSites", "تصفية المحتوى الإباحي");
  bindProtectionToggle("swSafeGoogle", "enforceSafeSearch", "البحث الآمن في Google و Bing");
  bindProtectionToggle("swSafeYouTube", "enforceYouTubeSafeSearch", "البحث الآمن في YouTube");
  bindProtectionToggle("swIncognito", "disableIncognito", "منع التصفح الخفي");
  bindProtectionToggle("swExtLock", "enforceExtensionLock", "قفل إضافة كروم ومنع حذفها");
  bindProtectionToggle("swBrowsers", "blockUnsupportedBrowsers", "منع المتصفحات غير المدعومة");
  bindProtectionToggle("swStrict", "strictTamperLock", "الحماية القصوى من الحذف");
  bindProtectionToggle("swShorts", "blockYouTubeShorts", "حظر YouTube Shorts");
  bindProtectionToggle("swReels", "blockInstagramReels", "حظر Instagram Reels");
  bindProtectionToggle("swTikTok", "blockTikTok", "حظر TikTok");
  bindProtectionToggle("swTamperAlert", "notifyPartnerOnTamper", "تنبيه الشريك عند محاولة العبث");
  bindProtectionToggle("swFocusForce", "focusModeForceEnabled", "التركيز العميق");

  // New Apps Guard: snapshot currently installed apps as approved baseline before enabling!
  document.getElementById("swBlockNewApps").addEventListener("change", async (e) => {
    if (e.target.checked) {
      toast("جاري اعتماد برامجك الحالية تلقائياً...", "ok");
      const apps = await getInstalledApps();
      const exeNames = apps.map((a) => a.exe);
      await tighten("ADD_APPROVED_APPS", { apps: exeNames });
      await tighten("SET_BOOL_TRUE", { field: "blockNewApps" }, "تم تفعيل حظر البرامج المثبّتة حديثاً ✓");
    } else {
      e.target.checked = true;
      requestLoosen("DISABLE_SETTING", "إلغاء تفعيل حظر البرامج المثبّتة حديثاً", { field: "blockNewApps" });
    }
  });

  // ALWAYS FREE UX Preferences (NO partner approval in EITHER direction!)
  document.getElementById("swShowBlockScreen").addEventListener("change", async (e) => {
    const show = e.target.checked;
    if (!state.online) {
      state.cfg.showBlockScreen = show;
      toast(show ? "تم تفعيل إظهار شاشة الحظر (معاينة)" : "تم تفعيل الإغلاق المباشر الصامت (معاينة)", "ok");
      return;
    }
    const r = await pipeCall({ cmd: "SET_UX_PREF", showBlockScreen: show });
    if (r && r.ok && r.config) {
      applyServerConfig(r.config);
      toast(show ? "سيتم إظهار شاشة الحظر عند الرصد ✓" : "سيتم إغلاق الموقع/البرنامج مباشرة بدون رسالة ✓", "ok");
    }
  });

  document.getElementById("saveQuoteBtn").addEventListener("click", async () => {
    const msg = document.getElementById("inpMotivational").value.trim();
    if (!state.online) return toast("وضع المعاينة — شغّل المثبّت أولاً.", "warn");
    const r = await pipeCall({ cmd: "SET_UX_PREF", motivationalMessage: msg });
    if (r && r.ok && r.config) {
      applyServerConfig(r.config);
      toast("تم تحديث العبارة التحفيزية فوراً ✓", "ok");
    }
  });

  document.getElementById("updateBlocklistBtn").addEventListener("click", async () => {
    const btn = document.getElementById("updateBlocklistBtn");
    btn.disabled = true;
    btn.textContent = "جاري التحديث...";
    toast("جاري تحميل قائمة الحظر المفتوحة المصدر...", "ok");
    const r = await pipeCall({ cmd: "UPDATE_BLOCKLIST" });
    btn.disabled = false;
    btn.textContent = "تحديث القائمة";
    if (r && r.ok) {
      toast(`تم تحديث القائمة بنجاح (${(r.domainCount || 0).toLocaleString("en-US")} نطاق محظور) ✓`, "ok");
      await refreshStatusOnly();
    } else {
      toast("تعذر تحديث القائمة: " + (r?.error || "تحقق من الاتصال"), "err");
    }
  });

  document.getElementById("heroFocusBtn").addEventListener("click", () => {
    if (!state.cfg.focusModeForceEnabled) {
      tighten("SET_BOOL_TRUE", { field: "focusModeForceEnabled" }, "بدأ التركيز العميق الآن ✓");
    } else {
      requestLoosen("DISABLE_SETTING", "إيقاف التركيز العميق", { field: "focusModeForceEnabled" });
    }
  });
  document.getElementById("heroSaveBtn").addEventListener("click", () => {
    toast("جميع التغييرات تُحفظ وتُطبق تلقائياً فور تنفيذها ✓", "ok");
  });
  document.getElementById("retryConnectBtn").addEventListener("click", loadAll);

  async function linkChrome() {
    const r = await nativeSend("open_chrome_extensions");
    if (r && r.ok) toast("تم نسخ مسار الإضافة وفتح صفحة الإضافات في المتصفح ✓", "ok");
    else toast("مسار الإضافة: C:\\Program Files\\Qayd\\extension", "warn");
  }
  document.getElementById("linkChromeBtn").addEventListener("click", linkChrome);
  document.getElementById("extStatCard").addEventListener("click", () => {
    if (!state.status.extensionAlive) linkChrome();
  });

  // --- Accountability Partner Wiring ---
  document.querySelectorAll("#partnerModeCards .choice-card").forEach((card) => {
    card.addEventListener("click", () => {
      state.selectedPartnerMode = card.dataset.mode;
      render();
    });
  });

  document.querySelectorAll("#delayPills .delay-pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      state.selectedDelayMins = +pill.dataset.mins;
      render();
    });
  });

  document.querySelectorAll("#providerPills .delay-pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      document.querySelectorAll("#providerPills .delay-pill").forEach((x) => x.classList.remove("active"));
      pill.classList.add("active");
      document.getElementById("inpSmtpHost").value = pill.dataset.host;
      document.getElementById("inpSmtpPort").value = pill.dataset.port;
    });
  });

  document.getElementById("openAppPassHelpBtn").addEventListener("click", () => {
    const host = document.getElementById("inpSmtpHost").value.toLowerCase();
    let url = "https://myaccount.google.com/apppasswords";
    if (host.includes("outlook") || host.includes("office365")) url = "https://account.live.com/proofs/manage/additional";
    else if (host.includes("yahoo")) url = "https://login.yahoo.com/account/security/app-passwords";
    nativeSend("open_external", { url });
  });

  // Strip spaces & invisible RTL chars visibly inside App Password input
  const appPassInput = document.getElementById("inpSmtpPass");
  const appPassHint = document.getElementById("appPassLenHint");
  function normalizeAppPassInput() {
    const cleaned = cleanSecret(appPassInput.value);
    if (cleaned !== appPassInput.value) appPassInput.value = cleaned;
    if (cleaned.length === 0) appPassHint.textContent = "";
    else if (cleaned.length === 16) {
      appPassHint.textContent = "(16/16 ✓)";
      appPassHint.style.color = "var(--accent-2)";
    } else {
      appPassHint.textContent = `(${cleaned.length} حرف)`;
      appPassHint.style.color = "var(--amber)";
    }
  }
  appPassInput.addEventListener("input", normalizeAppPassInput);
  appPassInput.addEventListener("paste", () => setTimeout(normalizeAppPassInput, 0));
  document.getElementById("toggleAppPassBtn").addEventListener("click", () => {
    appPassInput.type = (appPassInput.type === "password") ? "text" : "password";
  });

  document.getElementById("testEmailBtn").addEventListener("click", async () => {
    const cleanPass = cleanSecret(appPassInput.value);
    toast("جاري إرسال رسالة تجربة...", "ok");
    const r = await pipeCall({
      cmd: "TEST_EMAIL",
      smtpHost: document.getElementById("inpSmtpHost").value.trim(),
      smtpPort: parseInt(document.getElementById("inpSmtpPort").value, 10) || 587,
      smtpUsername: document.getElementById("inpSmtpUser").value.trim(),
      smtpPasswordPlain: cleanPass,
      partnerEmail: document.getElementById("inpPartnerEmail").value.trim(),
      smtpUseTls: true
    });
    if (r && r.ok) {
      toast("وصلت رسالة التجربة لبريد شريكك بنجاح! ✓", "ok");
      await loadAll();
    } else {
      toast("تعذر الإرسال: " + ((r && r.error) ? r.error : "تحقق من البريد وكلمة مرور التطبيقات"), "err");
    }
  });

  document.getElementById("saveEmailBtn").addEventListener("click", () => {
    const partnerEmail = document.getElementById("inpPartnerEmail").value.trim();
    if (!partnerEmail.includes("@")) return toast("أدخل بريد شريك الأمان بشكل صحيح.", "warn");
    requestLoosen("CHANGE_ACCOUNTABILITY", `تحديث إعدادات البريد الإلكتروني للشريك (${partnerEmail})`, {
      mode: "email",
      partnerEmail,
      smtpUsername: document.getElementById("inpSmtpUser").value.trim(),
      smtpHost: document.getElementById("inpSmtpHost").value.trim() || "smtp.gmail.com",
      smtpPort: parseInt(document.getElementById("inpSmtpPort").value, 10) || 587,
      smtpPasswordPlain: cleanSecret(appPassInput.value)
    });
  });

  document.getElementById("savePinBtn").addEventListener("click", () => {
    const pin = document.getElementById("inpPartnerPin").value.trim();
    if (pin.length < 4) return toast("اختر رمزاً من 4 خانات على الأقل.", "warn");
    requestLoosen("CHANGE_ACCOUNTABILITY", "تغيير طريقة الأمان إلى «رمز شريك الأمان»", {
      mode: "partner_pin",
      partnerName: document.getElementById("inpPartnerName").value.trim(),
      partnerPinPlain: pin
    });
  });

  document.getElementById("exportCardBtn").addEventListener("click", async () => {
    const name = document.getElementById("inpPartnerName").value.trim() || "شريك الأمان";
    const devId = state.status.deviceId || "LOCAL";
    const html = `<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><title>بطاقة شريك الأمان — قَيد</title><body style="font-family:Dubai,Segoe UI,sans-serif;background:#eef4fb;display:grid;place-items:center;min-height:100vh"><div style="background:#fff;padding:32px;border-radius:24px;max-width:440px;box-shadow:0 20px 50px rgba(0,0,0,.08)"><h2>🛡 بطاقة شريك الأمان — قَيد (Qayd)</h2><p>مرحباً <strong>${escapeHtml(name)}</strong>، لقد اختارك صاحب هذا الجهاز لتكون شريك أمانه.</p><p>معرّف الجهاز: <code>${escapeHtml(devId)}</code></p><p>احتفظ برمزك السري في مكان آمن على جوالك ولا تشاركه إلا عند اقتناعك بطلب التعديل.</p></div></body></html>`;
    const r = await nativeSend("save_partner_guide", { fileName: "qayd-partner-card.html", content: html });
    if (r && r.ok) toast("تم حفظ بطاقة شريك الأمان ✓", "ok");
  });

  document.getElementById("saveDelayBtn").addEventListener("click", () => {
    requestLoosen("CHANGE_ACCOUNTABILITY", `تفعيل مؤقت تهدئة (${state.selectedDelayMins / 60} ساعة)`, {
      mode: "time_delay",
      timeDelayMinutes: state.selectedDelayMins
    });
  });

  document.getElementById("reqUninstallBtn").addEventListener("click", () => {
    requestLoosen("UNINSTALL", "إزالة برنامج قَيد بالكامل من الجهاز", {});
  });

  // --- Reusable Liquid Glass Modal ---
  const modalBackdrop = document.getElementById("modalBackdrop");
  let modalConfirmHandler = null;

  function openModal(title, bodyHtml, onConfirm, confirmLabel = "إضافة وحفظ") {
    document.getElementById("modalTitle").textContent = title;
    document.getElementById("modalBody").innerHTML = bodyHtml;
    document.getElementById("modalConfirmBtn").textContent = confirmLabel;
    modalConfirmHandler = onConfirm;
    modalBackdrop.classList.remove("hidden");
    const firstInput = document.querySelector("#modalBody input");
    if (firstInput) setTimeout(() => firstInput.focus(), 80);
  }
  function closeModal() {
    modalBackdrop.classList.add("hidden");
    modalConfirmHandler = null;
  }
  document.getElementById("modalCloseBtn").addEventListener("click", closeModal);
  document.getElementById("modalCancelBtn").addEventListener("click", closeModal);
  document.getElementById("modalConfirmBtn").addEventListener("click", async () => {
    if (modalConfirmHandler) {
      const done = await modalConfirmHandler();
      if (done !== false) closeModal();
    }
  });

  // --- Add Modals: Tightening executes IMMEDIATELY; Loosening requests Per-Action approval ---
  document.getElementById("openAddKeywordBtn").addEventListener("click", () => {
    openModal("إضافة كلمة محظورة في كل مكان",
      `<div class="field"><label>الكلمة أو العبارة</label><input id="mVal" placeholder="مثال: كلمة سيئة"/></div>`,
      () => {
        const v = document.getElementById("mVal").value.trim();
        if (!v) return false;
        return tighten("ADD_KEYWORD", { value: v }, `تمت إضافة «${v}» لقائمة الحظر فوراً ✓`);
      });
  });

  document.getElementById("openAddDomainBtn").addEventListener("click", () => {
    openModal("حظر موقع إضافي",
      `<div class="field"><label>اسم النطاق (بدون https)</label><input id="mVal" dir="ltr" placeholder="example.com"/></div>`,
      () => {
        const v = document.getElementById("mVal").value.trim();
        if (!v) return false;
        return tighten("ADD_DOMAIN", { value: v }, `تم حظر الموقع ${v} فوراً ✓`);
      });
  });

  async function getInstalledApps() {
    if (state.installedAppsCache) return state.installedAppsCache;
    const r = await nativeSend("list_installed_apps");
    if (r && r.ok && Array.isArray(r.apps)) {
      state.installedAppsCache = r.apps;
      return r.apps;
    }
    return [];
  }

  async function openAppPickerModal(title, onSelect, confirmLabel = "اختيار وحفظ", extraHtml = "") {
    let selectedExe = "";
    openModal(
      title,
      `<div class="field"><input id="mAppSearch" placeholder="ابحث باسم البرنامج (مثل Discord أو Chrome)..." /></div>
       <div class="app-picker-list" id="mAppPickerList"><div class="empty-hint">جاري قراءة البرامج المثبّتة على جهازك...</div></div>
       <div class="field"><label>أو اكتب اسم الملف يدوياً (اختياري)</label><input id="mVal" dir="ltr" placeholder="example.exe" /></div>
       ${extraHtml}`,
      () => {
        const val = (document.getElementById("mVal").value.trim() || selectedExe).trim();
        if (!val) { toast("اختر برنامجاً من القائمة أو اكتب اسمه.", "warn"); return false; }
        return onSelect(val);
      },
      confirmLabel
    );

    const apps = await getInstalledApps();
    const listEl = document.getElementById("mAppPickerList");
    const searchEl = document.getElementById("mAppSearch");
    if (!listEl) return;

    function drawApps(filter = "") {
      const f = filter.toLowerCase().trim();
      const filtered = apps.filter((a) => !f || a.name.toLowerCase().includes(f) || a.exe.toLowerCase().includes(f));
      if (!filtered.length) {
        listEl.innerHTML = `<div class="empty-hint">لا توجد نتائج مطابقة — يمكنك كتابة اسم الملف يدوياً بالأسفل.</div>`;
        return;
      }
      listEl.innerHTML = filtered.slice(0, 80).map((a) => `
        <button type="button" class="app-picker-item ${selectedExe === a.exe ? "selected" : ""}" data-exe="${escapeHtml(a.exe)}">
          <strong>${escapeHtml(a.name)}</strong>
          <small>${escapeHtml(a.exe)}</small>
        </button>
      `).join("");
      listEl.querySelectorAll(".app-picker-item").forEach((btn) => {
        btn.addEventListener("click", () => {
          selectedExe = btn.dataset.exe;
          document.getElementById("mVal").value = selectedExe;
          listEl.querySelectorAll(".app-picker-item").forEach((x) => x.classList.toggle("selected", x === btn));
        });
      });
    }
    drawApps();
    searchEl.addEventListener("input", () => drawApps(searchEl.value));
  }

  document.getElementById("openAddAppBtn").addEventListener("click", () => {
    openAppPickerModal("اختر البرنامج المراد حظره", (v) =>
      tighten("ADD_APP", { value: v }, `تم حظر التطبيق ${v} فوراً ✓`), "حظر التطبيق");
  });

  document.getElementById("openAddBrowserBtn").addEventListener("click", () => {
    openAppPickerModal("اختر متصفحاً معتمداً إضافياً", (v) => {
      setTimeout(() => requestLoosen("ADD_ALLOWED_BROWSER", `السماح بتشغيل المتصفح «${v}»`, { value: v }), 60);
      return true;
    }, "متابعة");
  });

  document.getElementById("openAddDomExBtn").addEventListener("click", () => {
    openModal("استثناء موقع موثوق من الكلمات",
      `<div class="field" style="margin-bottom:10px;"><label>الموقع الموثوق</label><input id="mDom" dir="ltr" placeholder="stackoverflow.com"/></div>
       <div class="field" style="margin-bottom:10px;"><label>نوع الاستثناء</label>
         <select id="mMode">
           <option value="exempt_keywords">استثناء كلمات محددة فقط (موصى به)</option>
           <option value="exempt_all_keywords">استثناء كل الكلمات في هذا الموقع</option>
         </select>
       </div>
       <div class="field"><label>الكلمات المستثناة (مفصولة بفاصلة)</label><input id="mKws" placeholder="كلمة1, كلمة2"/></div>`,
      () => {
        const d = document.getElementById("mDom").value.trim();
        if (!d) return false;
        const mode = document.getElementById("mMode").value;
        const kws = document.getElementById("mKws").value.split(/[,،]/).map((s) => s.trim()).filter(Boolean);
        const label = mode === "exempt_all_keywords"
          ? `استثناء الموقع «${d}» من جميع الكلمات المحظورة`
          : `استثناء الموقع «${d}» من الكلمات (${kws.join("، ")})`;
        setTimeout(() => requestLoosen("ADD_DOMAIN_EXCEPTION", label, { domain: d, mode, keywords: kws }), 60);
        return true;
      }, "متابعة");
  });

  document.getElementById("openAddAppExBtn").addEventListener("click", () => {
    openAppPickerModal(
      "استثناء برنامج موثوق من الكلمات",
      (p) => {
        const mode = document.getElementById("mMode").value;
        const kws = document.getElementById("mKws").value.split(/[,،]/).map((s) => s.trim()).filter(Boolean);
        const label = mode === "exempt_all_keywords"
          ? `استثناء البرنامج «${p}» من جميع الكلمات المحظورة`
          : `استثناء البرنامج «${p}» من الكلمات (${kws.join("، ")})`;
        setTimeout(() => requestLoosen("ADD_APP_EXCEPTION", label, { processName: p, mode, keywords: kws }), 60);
        return true;
      },
      "متابعة",
      `<div class="field" style="margin:10px 0;"><label>نوع الاستثناء</label>
         <select id="mMode">
           <option value="exempt_keywords">استثناء كلمات محددة فقط (موصى به)</option>
           <option value="exempt_all_keywords">استثناء كل الكلمات داخل البرنامج</option>
         </select>
       </div>
       <div class="field"><label>الكلمات المستثناة (مفصولة بفاصلة)</label><input id="mKws" placeholder="كلمة1, كلمة2"/></div>`
    );
  });

  document.getElementById("openAddFocusBtn").addEventListener("click", async () => {
    openModal("إنشاء جدول تركيز جديد",
      `<div class="field" style="margin-bottom:10px;"><label>اسم الجدول</label><input id="mName" value="ساعات الدراسة"/></div>
       <div class="form-row" style="margin:0 0 10px;">
         <div class="field"><label>يبدأ الساعة</label><input id="mStart" type="time" value="22:30"/></div>
         <div class="field"><label>ينتهي الساعة</label><input id="mEnd" type="time" value="06:00"/></div>
       </div>
       <div class="field"><label>اختر البرامج المسموح بها أثناء التركيز (اضغط للتحديد)</label>
         <div class="app-picker-list" id="mFocusAppsList" style="max-height:150px;"><div class="empty-hint">جاري تحميل البرامج...</div></div>
       </div>`,
      () => {
        const parse = (t, def) => {
          const parts = (t || "").split(":");
          return parts.length === 2 ? (+parts[0]) * 60 + (+parts[1]) : def;
        };
        const wl = Array.from(document.querySelectorAll("#mFocusAppsList .app-picker-item.selected")).map((x) => x.dataset.exe);
        return tighten("ADD_FOCUS", {
          name: document.getElementById("mName").value.trim() || "جدول تركيز",
          daysMask: 127,
          startMinutes: parse(document.getElementById("mStart").value, 22 * 60 + 30),
          endMinutes: parse(document.getElementById("mEnd").value, 6 * 60),
          whitelistedApps: wl
        }, "تمت إضافة جدول التركيز فوراً ✓");
      });

    const apps = await getInstalledApps();
    const listEl = document.getElementById("mFocusAppsList");
    if (!listEl) return;
    listEl.innerHTML = apps.slice(0, 60).map((a) => `
      <button type="button" class="app-picker-item" data-exe="${escapeHtml(a.exe)}">
        <strong>${escapeHtml(a.name)}</strong><small>${escapeHtml(a.exe)}</small>
      </button>`).join("");
    listEl.querySelectorAll(".app-picker-item").forEach((btn) => {
      btn.addEventListener("click", () => btn.classList.toggle("selected"));
    });
  });

  // --- First-Time Onboarding Wizard ---
  const onbBackdrop = document.getElementById("onboardingBackdrop");
  const onbSlides = Array.from(document.querySelectorAll(".onb-slide"));
  const onbDots = Array.from(document.querySelectorAll("#onbDots span"));

  function showOnbSlide(i) {
    state.onbIndex = i;
    onbSlides.forEach((s, idx) => s.classList.toggle("active", idx === i));
    onbDots.forEach((d, idx) => d.classList.toggle("active", idx === i));
    document.getElementById("onbNextBtn").textContent = (i === onbSlides.length - 1) ? "ابدأ الآن" : "التالي";
  }
  function openOnboarding() { showOnbSlide(0); onbBackdrop.classList.remove("hidden"); }
  function closeOnboarding() {
    localStorage.setItem("qayd_onboarded", "1");
    onbBackdrop.classList.add("hidden");
  }
  document.getElementById("guideBtn").addEventListener("click", openOnboarding);
  document.getElementById("onbSkipBtn").addEventListener("click", closeOnboarding);
  document.getElementById("onbNextBtn").addEventListener("click", () => {
    if (state.onbIndex < onbSlides.length - 1) showOnbSlide(state.onbIndex + 1);
    else closeOnboarding();
  });

  const hashTab = (window.location.hash || "").replace("#", "");
  if (["home", "blocks", "focus", "partner"].includes(hashTab)) {
    switchTab(hashTab);
  } else {
    requestAnimationFrame(() => movePillIndicator(nav, navInd, nav.querySelector(".nav-btn.active")));
  }
  if (!hashTab && !localStorage.getItem("qayd_onboarded")) openOnboarding();
  loadAll();
  setInterval(refreshStatusOnly, 5000);
})();
