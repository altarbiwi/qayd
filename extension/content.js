// Qayd Content Script - Real-time DOM, Search & YouTube SafeSearch Guard
(() => {
  if (window.location.protocol === "chrome-extension:" || window.location.protocol === "moz-extension:") {
    return;
  }

  let effectiveKeywords = [];
  let enabled = true;
  let youtubeSafeSearch = true;
  let blockYouTubeShorts = false;
  let blockInstagramReels = false;
  let blockImageVideoSearch = false;
  let blockWhatsAppChannels = false;
  let blockTelegramSearch = false;
  let scanScheduled = false;

  function loadRules() {
    try {
      chrome.runtime.sendMessage(
        { type: "GET_EFFECTIVE_KEYWORDS", url: window.location.href },
        (resp) => {
          if (chrome.runtime.lastError || !resp) return;
          enabled = resp.enabled !== false;
          youtubeSafeSearch = resp.youtubeSafeSearch !== false;
          blockYouTubeShorts = !!resp.blockYouTubeShorts;
          blockInstagramReels = !!resp.blockInstagramReels;
          blockImageVideoSearch = !!resp.blockImageVideoSearch;
          blockWhatsAppChannels = !!resp.blockWhatsAppChannels;
          blockTelegramSearch = !!resp.blockTelegramSearch;
          effectiveKeywords = Array.isArray(resp.keywords) ? resp.keywords : [];
          scanPageNow();
        }
      );
    } catch {}
  }

  function findKeywordMatch(text) {
    if (!enabled || !text || effectiveKeywords.length === 0) return null;
    const lower = text.toLowerCase();
    for (const kw of effectiveKeywords) {
      if (!kw) continue;
      // Match whole word for short ASCII terms to reduce accidental substring noise,
      // or direct substring for multi-word / Arabic terms
      if (/^[a-z0-9]{1,4}$/i.test(kw)) {
        const re = new RegExp(`\\b${kw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "i");
        if (re.test(lower)) return kw;
      } else if (lower.includes(kw)) {
        return kw;
      }
    }
    return null;
  }

  function triggerBlock(reason, detail) {
    try {
      chrome.runtime.sendMessage({
        type: "REPORT_DOM_VIOLATION",
        reason,
        detail
      });
    } catch {}
  }

  function enforceYouTubeSearchGuard() {
    const host = window.location.hostname.toLowerCase();
    const path = window.location.pathname.toLowerCase();

    if (blockYouTubeShorts && host.includes("youtube.com")) {
      if (path.startsWith("/shorts")) {
        triggerBlock("blocked_shorts", "YouTube Shorts");
        return;
      }
      // Hide Shorts shelves & navigation entry while keeping normal YouTube working!
      document.querySelectorAll('ytd-rich-shelf-renderer[is-shorts], ytd-reel-shelf-renderer, a[href^="/shorts"], ytd-guide-entry-renderer a[title="Shorts"]').forEach((el) => {
        const container = el.closest("ytd-rich-section-renderer, ytd-reel-shelf-renderer, ytd-guide-entry-renderer, ytd-mini-guide-entry-renderer") || el;
        container.style.display = "none";
      });
    }

    if (blockInstagramReels && host.includes("instagram.com")) {
      if (path.startsWith("/reels") || path.startsWith("/reel/")) {
        triggerBlock("blocked_reels", "Instagram Reels");
        return;
      }
      document.querySelectorAll('a[href^="/reels"], a[href^="/reel/"]').forEach((el) => {
        el.style.display = "none";
      });
    }

    if (blockWhatsAppChannels && host.includes("web.whatsapp.com")) {
      document.querySelectorAll('[aria-label="Channels"], [aria-label="القنوات"], [title="Channels"], [title="القنوات"], button[data-navbar-item-id="newsletter"]').forEach((el) => {
        el.style.display = "none";
      });
    }

    if (blockImageVideoSearch) {
      const qs = new URLSearchParams(window.location.search);
      const tbm = (qs.get("tbm") || "").toLowerCase();
      const udm = (qs.get("udm") || "").toLowerCase();
      const iax = (qs.get("iax") || "").toLowerCase();
      if ((host.includes("google.") && (
            tbm === "isch" || tbm === "vid" ||
            udm === "2" || udm === "7" || udm === "39" || udm === "36" || udm === "4" ||
            path === "/imghp" || path === "/videohp" || path.startsWith("/shortvideos"))) ||
          (host.includes("bing.com") && (path.startsWith("/images/search") || path.startsWith("/videos/search") || path.startsWith("/videos/riverview"))) ||
          (host.includes("duckduckgo.com") && (iax === "images" || iax === "videos")) ||
          (host.startsWith("images.search.yahoo.") || host.startsWith("video.search.yahoo.")) ||
          (host.includes("yandex.") && (path.startsWith("/images") || path.startsWith("/video")))) {
        triggerBlock("blocked_image_video_search", host);
        return;
      }

      if (host.includes("google.")) {
        document.querySelectorAll('a[href*="tbm=isch"], a[href*="tbm=vid"], a[href*="udm=2"], a[href*="udm=7"], a[href*="udm=39"], a[href*="udm=36"]').forEach((el) => {
          const item = el.closest('div[role="listitem"], [jsname="xBNgKe"]') || el;
          item.style.display = "none";
        });
        // Also hide tab links by visible label (Arabic/English Images, Videos, Short videos)
        document.querySelectorAll('a[role="link"], div[role="tab"], a').forEach((el) => {
          const txt = (el.textContent || "").trim();
          if (txt === "صور" || txt === "Images" || txt === "فيديوهات" || txt === "Videos" ||
              txt === "فيديوهات قصيرة" || txt === "Short videos") {
            const href = (el.getAttribute("href") || "").toLowerCase();
            if (href.includes("/search") || href.includes("udm=") || href.includes("tbm=")) {
              const item = el.closest('div[role="listitem"], [role="tab"]') || el;
              item.style.display = "none";
            }
          }
        });
      }
    }

    if (!youtubeSafeSearch || !host.includes("youtube.com")) return;
    const params = new URLSearchParams(window.location.search);
    const searchQuery = params.get("search_query") || "";
    const match = findKeywordMatch(searchQuery);
    if (match) {
      triggerBlock("youtube_safe_search", match);
    }
  }

  function scanPageNow() {
    if (!enabled) return;
    enforceYouTubeSearchGuard();

    const titleMatch = findKeywordMatch(document.title);
    if (titleMatch) {
      triggerBlock("blocked_keyword_title", titleMatch);
      return;
    }

    const bodyText = document.body ? (document.body.innerText || "").slice(0, 50000) : "";
    const bodyMatch = findKeywordMatch(bodyText);
    if (bodyMatch) {
      triggerBlock("blocked_keyword_content", bodyMatch);
    }
  }

  function scheduleScan() {
    if (scanScheduled) return;
    scanScheduled = true;
    setTimeout(() => {
      scanScheduled = false;
      scanPageNow();
    }, 350);
  }

  document.addEventListener("input", (e) => {
    const target = e.target;
    if (!target || typeof target.value !== "string") return;

    const host = window.location.hostname.toLowerCase();
    if (blockTelegramSearch && host.includes("web.telegram.org")) {
      const ph = ((target.getAttribute("placeholder") || "") + " " + (target.getAttribute("aria-label") || "")).toLowerCase();
      if (target.classList.contains("input-search-input") || ph.includes("search") || ph.includes("بحث")) {
        if (target.value.trim().length > 0) {
          target.value = "";
          triggerBlock("blocked_telegram_search", "Telegram Web Search");
          return;
        }
      }
    }

    const match = findKeywordMatch(target.value);
    if (match) {
      target.value = "";
      triggerBlock("blocked_keyword_input", match);
    }
  }, true);

  const observer = new MutationObserver(() => {
    scheduleScan();
  });

  if (document.documentElement) {
    observer.observe(document.documentElement, { childList: true, subtree: true, characterData: true });
  }

  loadRules();
  setInterval(loadRules, 8000);
  // Detect SPA pushState / tab switches (e.g. Google Search tabs without full reload)
  let lastSeenHref = window.location.href;
  setInterval(() => {
    if (window.location.href !== lastSeenHref) {
      lastSeenHref = window.location.href;
      scanPageNow();
    }
  }, 400);
  window.addEventListener("popstate", scanPageNow);
})();
