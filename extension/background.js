// Qayd Forced Browser Extension - Background Service Worker
// Syncs rules from the local QaydService loopback API (127.0.0.1:48721)
// and enforces URL/search/YouTube/keyword rules across normal and incognito tabs.

const LOCAL_API = "http://127.0.0.1:48721";
const SYNC_INTERVAL_MS = 3000;

let cachedRules = {
  enabled: true,
  youtubeSafeSearch: true,
  safeSearch: true,
  blockYouTubeShorts: false,
  blockInstagramReels: false,
  blockTikTok: false,
  blockImageVideoSearch: false,
  blockWhatsAppChannels: false,
  blockTelegramSearch: false,
  showBlockScreen: true,
  motivationalMessage: "غضّ البصر راحة للقلب وصفاء للذهن — أنت أقوى من هذه اللحظة.",
  blockedDomains: [],
  globalKeywords: [],
  domainExceptions: [] // [{ domain, mode: "exempt_keywords"|"exempt_all_keywords", keywords: [] }]
};

let extAuthToken = "";
async function loadAuthToken() {
  if (extAuthToken) return extAuthToken;
  try {
    const r = await fetch(chrome.runtime.getURL("ext_token.json"), { cache: "no-store" });
    if (r.ok) {
      const d = await r.json();
      if (d && typeof d.token === "string") extAuthToken = d.token;
    }
  } catch {}
  return extAuthToken;
}

async function syncRulesFromService() {
  try {
    const tok = await loadAuthToken();
    const headers = tok ? { "X-Qayd-Token": tok } : {};
    const resp = await fetch(`${LOCAL_API}/api/v1/extension/rules?hb=1`, {
      method: "GET",
      headers,
      cache: "no-store"
    });
    if (!resp.ok) return;
    const data = await resp.json();
    if (data && typeof data === "object") {
      cachedRules = { ...cachedRules, ...data };
      await chrome.storage.local.set({ qaydRules: cachedRules });
    }
  } catch (_) {
    // Keep last known cached rules if service restarts briefly
    const stored = await chrome.storage.local.get("qaydRules");
    if (stored.qaydRules) {
      cachedRules = stored.qaydRules;
    }
  }
}

function normalizeHost(urlStr) {
  try {
    const u = new URL(urlStr);
    return u.hostname.toLowerCase().replace(/^www\./, "");
  } catch {
    return "";
  }
}

function hostMatches(host, pattern) {
  if (!host || !pattern) return false;
  const p = pattern.toLowerCase().replace(/^www\./, "");
  return host === p || host.endsWith("." + p);
}

function getEffectiveKeywordsForHost(host) {
  const globals = (cachedRules.globalKeywords || []).map(k => k.toLowerCase());
  const exceptions = cachedRules.domainExceptions || [];

  let exemptAll = false;
  const exemptedSet = new Set();

  for (const ex of exceptions) {
    if (hostMatches(host, ex.domain)) {
      if (ex.mode === "exempt_all_keywords") {
        exemptAll = true;
        break;
      }
      if (Array.isArray(ex.keywords)) {
        for (const kw of ex.keywords) {
          exemptedSet.add(kw.toLowerCase());
        }
      }
    }
  }

  if (exemptAll) return [];
  return globals.filter(k => !exemptedSet.has(k));
}

function checkUrlViolation(urlStr) {
  if (!cachedRules.enabled) return null;
  if (!urlStr || urlStr.startsWith("chrome://") || urlStr.startsWith("edge://") ||
      urlStr.startsWith("about:") || urlStr.startsWith(chrome.runtime.getURL(""))) {
    return null;
  }

  const host = normalizeHost(urlStr);
  let pathLower = "";
  try {
    pathLower = new URL(urlStr).pathname.toLowerCase();
  } catch {}

  // 0. Short-form distracting feeds (YouTube Shorts, Instagram Reels, TikTok)
  if (cachedRules.blockYouTubeShorts && (host === "youtube.com" || host.endsWith(".youtube.com")) &&
      (pathLower.startsWith("/shorts") || pathLower.includes("/shorts/"))) {
    return { reason: "blocked_shorts", detail: "YouTube Shorts" };
  }
  if (cachedRules.blockInstagramReels && (host === "instagram.com" || host.endsWith(".instagram.com")) &&
      (pathLower.startsWith("/reels") || pathLower.startsWith("/reel/"))) {
    return { reason: "blocked_reels", detail: "Instagram Reels" };
  }
  if (cachedRules.blockTikTok && (host === "tiktok.com" || host.endsWith(".tiktok.com"))) {
    return { reason: "blocked_tiktok", detail: "TikTok" };
  }

  // 0b. Image & Video Search tabs across Google/Bing/DuckDuckGo/Yahoo/Yandex
  if (cachedRules.blockImageVideoSearch) {
    try {
      const u = new URL(urlStr);
      const q = u.searchParams;
      const tbm = (q.get("tbm") || "").toLowerCase();
      const udm = (q.get("udm") || "").toLowerCase();
      const iax = (q.get("iax") || "").toLowerCase();
      if ((host.includes("google.") && (
            tbm === "isch" || tbm === "vid" ||
            udm === "2" || udm === "7" || udm === "39" || udm === "36" || udm === "4" ||
            pathLower === "/imghp" || pathLower === "/videohp" || pathLower.startsWith("/shortvideos"))) ||
          (host.includes("bing.com") && (pathLower.startsWith("/images/search") || pathLower.startsWith("/videos/search") || pathLower.startsWith("/videos/riverview"))) ||
          (host.includes("duckduckgo.com") && (iax === "images" || iax === "videos")) ||
          ((host.startsWith("images.search.yahoo.") || host.startsWith("video.search.yahoo."))) ||
          (host.includes("yandex.") && (pathLower.startsWith("/images") || pathLower.startsWith("/video")))) {
        return { reason: "blocked_image_video_search", detail: host };
      }
    } catch {}
  }

  // 0c. WhatsApp Channels
  if (cachedRules.blockWhatsAppChannels &&
      (host === "whatsapp.com" || host.endsWith(".whatsapp.com")) &&
      pathLower.startsWith("/channel")) {
    return { reason: "blocked_whatsapp_channels", detail: "WhatsApp Channels" };
  }

  // 0d. Telegram public channel search previews (t.me/s/...)
  if (cachedRules.blockTelegramSearch && host === "t.me" && pathLower.startsWith("/s/")) {
    return { reason: "blocked_telegram_search", detail: "Telegram Search" };
  }

  // 1. Check blocked domains
  for (const d of (cachedRules.blockedDomains || [])) {
    if (hostMatches(host, d)) {
      return { reason: "blocked_domain", detail: d };
    }
  }

  // 2. Check decoded URL + search parameters against effective keywords
  let decoded = urlStr.toLowerCase();
  try {
    decoded = decodeURIComponent(urlStr).toLowerCase();
  } catch {}

  const effectiveKeywords = getEffectiveKeywordsForHost(host);
  for (const kw of effectiveKeywords) {
    if (kw && decoded.includes(kw)) {
      return { reason: "blocked_keyword_url", detail: kw };
    }
  }

  return null;
}

async function blockTab(tabId, reason, detail, originalUrl) {
  // Always notify local service for event log
  try {
    const tok = await loadAuthToken();
    const headers = { "Content-Type": "application/json" };
    if (tok) headers["X-Qayd-Token"] = tok;
    await fetch(`${LOCAL_API}/api/v1/extension/event`, {
      method: "POST",
      headers,
      body: JSON.stringify({ reason, detail, url: originalUrl, timestamp: Date.now() })
    });
  } catch {}

  // Silent close mode when showBlockScreen is OFF (user-controlled without partner approval!)
  if (cachedRules.showBlockScreen === false) {
    try {
      await chrome.tabs.remove(tabId);
    } catch {
      try { await chrome.tabs.update(tabId, { url: "about:blank" }); } catch {}
    }
    return;
  }

  const quote = cachedRules.motivationalMessage || "";
  const blockUrl = chrome.runtime.getURL(
    `blocked.html?reason=${encodeURIComponent(reason)}&detail=${encodeURIComponent(detail || "")}&quote=${encodeURIComponent(quote)}`
  );
  try {
    await chrome.tabs.update(tabId, { url: blockUrl });
  } catch {}
}

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return;
  const violation = checkUrlViolation(details.url);
  if (violation) {
    await blockTab(details.tabId, violation.reason, violation.detail, details.url);
  }
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  const targetUrl = changeInfo.url || tab.url;
  if (targetUrl) {
    const violation = checkUrlViolation(targetUrl);
    if (violation) {
      await blockTab(tabId, violation.reason, violation.detail, targetUrl);
      return;
    }
  }

  if (changeInfo.title && targetUrl) {
    const host = normalizeHost(targetUrl);
    const titleLower = changeInfo.title.toLowerCase();
    const effectiveKeywords = getEffectiveKeywordsForHost(host);
    for (const kw of effectiveKeywords) {
      if (kw && titleLower.includes(kw)) {
        await blockTab(tabId, "blocked_keyword_title", kw, targetUrl);
        return;
      }
    }
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === "GET_EFFECTIVE_KEYWORDS") {
    const host = normalizeHost(msg.url || (sender.tab ? sender.tab.url : ""));
    sendResponse({
      enabled: cachedRules.enabled,
      youtubeSafeSearch: cachedRules.youtubeSafeSearch,
      blockYouTubeShorts: !!cachedRules.blockYouTubeShorts,
      blockInstagramReels: !!cachedRules.blockInstagramReels,
      blockImageVideoSearch: !!cachedRules.blockImageVideoSearch,
      blockWhatsAppChannels: !!cachedRules.blockWhatsAppChannels,
      blockTelegramSearch: !!cachedRules.blockTelegramSearch,
      keywords: getEffectiveKeywordsForHost(host),
      host
    });
    return true;
  }

  if (msg.type === "REPORT_DOM_VIOLATION" && sender.tab) {
    blockTab(sender.tab.id, msg.reason || "blocked_keyword_content", msg.detail || "", sender.tab.url || "");
  }
});

syncRulesFromService();
setInterval(syncRulesFromService, SYNC_INTERVAL_MS);

// Also ping heartbeat on startup, alarms (survives MV3 worker sleep), and tab activity
async function sendHeartbeat() {
  try {
    const tok = await loadAuthToken();
    const headers = tok ? { "X-Qayd-Token": tok } : {};
    const resp = await fetch(`${LOCAL_API}/api/v1/extension/heartbeat`, { method: "POST", headers, cache: "no-store" });
    if (resp.status === 403) {
      // Token may have been regenerated on update/reinstall — reload ext_token.json once!
      extAuthToken = "";
      const fresh = await loadAuthToken();
      if (fresh) {
        await fetch(`${LOCAL_API}/api/v1/extension/heartbeat`, {
          method: "POST",
          headers: { "X-Qayd-Token": fresh },
          cache: "no-store"
        });
      }
    }
  } catch {}
}
chrome.alarms.create("qaydKeepAlive", { periodInMinutes: 0.5 });
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "qaydKeepAlive") {
    sendHeartbeat();
    syncRulesFromService();
  }
});
chrome.runtime.onStartup.addListener(() => { sendHeartbeat(); syncRulesFromService(); });
chrome.runtime.onInstalled.addListener(() => { sendHeartbeat(); syncRulesFromService(); });
chrome.tabs.onActivated.addListener(() => { sendHeartbeat(); });
setInterval(sendHeartbeat, 5000);
sendHeartbeat();
