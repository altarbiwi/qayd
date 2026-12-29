// Qayd Content Script - Real-time DOM, Search & YouTube SafeSearch Guard
(() => {
  if (window.location.protocol === "chrome-extension:" || window.location.protocol === "moz-extension:") {
    return;
  }

  let effectiveKeywords = [];
  let normalizedKeywords = [];
  let enabled = true;
  let youtubeSafeSearch = true;
  let blockYouTubeShorts = false;
  let blockInstagramReels = false;
  let blockImageVideoSearch = false;
  let blockWhatsAppChannels = false;
  let blockTelegramSearch = false;
  let scanScheduled = false;
  let lastBlockReportAt = 0;

  const SKIP_TAGS = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE", "SVG"]);

  function normalizeForMatch(text) {
    if (!text) return "";
    return String(text)
      .normalize("NFKC")
      .toLowerCase()
      .replace(/[\u0610-\u061A\u0640\u064B-\u065F\u0670\u06D6-\u06DC\u06DF-\u06E4\u06E7\u06E8\u06EA-\u06ED\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g, "")
      .replace(/[أإآٱ]/g, "ا")
      .replace(/ى/g, "ي")
      .replace(/ة/g, "ه")
      .trim();
  }

  function rebuildNormalizedKeywords() {
    normalizedKeywords = [];
    for (const kw of effectiveKeywords) {
      const norm = normalizeForMatch(kw);
      if (!norm) continue;
      const isShortAscii = /^[a-z0-9]{1,4}$/i.test(norm);
      const regex = isShortAscii
        ? new RegExp(`\\b${norm.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "i")
        : null;
      normalizedKeywords.push({ raw: kw, norm, regex });
    }
  }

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
          rebuildNormalizedKeywords();
          scanPageNow();
        }
      );
    } catch {}
  }

  function findKeywordMatch(text) {
    if (!enabled || !text || normalizedKeywords.length === 0) return null;
    const normText = normalizeForMatch(text);
    if (!normText) return null;
    for (const item of normalizedKeywords) {
      if (item.regex) {
        if (item.regex.test(normText)) return item.raw;
      } else if (normText.includes(item.norm)) {
        return item.raw;
      }
    }
    return null;
  }

  function findKeywordInDocument() {
    if (!enabled || !document.body || normalizedKeywords.length === 0) return null;

    const walker = document.createTreeWalker(
      document.body,
      NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT,
      {
        acceptNode(node) {
          if (node.nodeType === Node.ELEMENT_NODE) {
            if (SKIP_TAGS.has(node.tagName)) return NodeFilter.FILTER_REJECT;
            return NodeFilter.FILTER_SKIP;
          }
          const val = node.nodeValue;
          if (!val || !val.trim()) return NodeFilter.FILTER_SKIP;
          return NodeFilter.FILTER_ACCEPT;
        }
      }
    );

    let chunk = "";
    let scanned = 0;
    const MAX_SCAN = 500000;
    let node;
    while ((node = walker.nextNode()) && scanned < MAX_SCAN) {
      const val = node.nodeValue;
      chunk += " " + val;
      scanned += val.length;
      if (chunk.length >= 16000) {
        const m = findKeywordMatch(chunk);
        if (m) return m;
        chunk = chunk.slice(-256);
      }
    }
    if (chunk.length > 0) {
      const m = findKeywordMatch(chunk);
      if (m) return m;
    }

    // Also inspect existing text inside form inputs & textareas
    const inputs = document.querySelectorAll('input[type="text"], input[type="search"], input:not([type]), textarea');
    for (const el of inputs) {
      if (el.value) {
        const m = findKeywordMatch(el.value);
        if (m) return m;
      }
    }

    return null;
  }

  function triggerBlock(reason, detail) {
    const now = Date.now();
    if (now - lastBlockReportAt < 1500) return;
    lastBlockReportAt = now;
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

    const bodyMatch = findKeywordInDocument();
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
    }, 250);
  }

  document.addEventListener("input", (e) => {
    const target = e.target;
    if (!target) return;
    const hasValueProp = typeof target.value === "string";
    const rawVal = hasValueProp
      ? target.value
      : (target.isContentEditable ? (target.innerText || target.textContent || "") : "");
    if (!rawVal) return;

    const host = window.location.hostname.toLowerCase();
    if (blockTelegramSearch && host.includes("web.telegram.org")) {
      const ph = ((target.getAttribute && target.getAttribute("placeholder") || "") + " " +
                  (target.getAttribute && target.getAttribute("aria-label") || "")).toLowerCase();
      if ((target.classList && target.classList.contains("input-search-input")) ||
          ph.includes("search") || ph.includes("بحث")) {
        if (rawVal.trim().length > 0) {
          if (hasValueProp) target.value = "";
          triggerBlock("blocked_telegram_search", "Telegram Web Search");
          return;
        }
      }
    }

    const match = findKeywordMatch(rawVal);
    if (match) {
      if (hasValueProp) target.value = "";
      triggerBlock("blocked_keyword_input", match);
    }
  }, true);

  try {
    chrome.runtime.onMessage.addListener((msg) => {
      if (msg && msg.type === "RULES_UPDATED") {
        loadRules();
      }
    });
  } catch {}

  const observer = new MutationObserver(() => {
    scheduleScan();
  });

  if (document.documentElement) {
    observer.observe(document.documentElement, { childList: true, subtree: true, characterData: true });
  }

  loadRules();
  setInterval(loadRules, 3000);
  document.addEventListener("DOMContentLoaded", scanPageNow);
  window.addEventListener("load", scanPageNow);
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
