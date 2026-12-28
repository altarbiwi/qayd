#pragma once

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <set>
#include <string>
#include <vector>

namespace qayd::model {

enum class ExceptionMode {
    ExemptSpecificKeywords = 0,
    ExemptAllKeywords = 1
};

struct DomainKeywordException {
    std::string domain; // e.g. "stackoverflow.com"
    ExceptionMode mode = ExceptionMode::ExemptSpecificKeywords;
    std::vector<std::string> keywords;
};

struct AppKeywordException {
    std::string processName; // e.g. "Code.exe"
    ExceptionMode mode = ExceptionMode::ExemptSpecificKeywords;
    std::vector<std::string> keywords;
};

struct FocusSchedule {
    std::string name;
    bool enabled = true;
    uint8_t daysMask = 0x7F; // Bit 0 = Sun ... Bit 6 = Sat
    int startMinutes = 22 * 60 + 30; // 22:30
    int endMinutes = 6 * 60;         // 06:00
    std::vector<std::string> whitelistedApps; // allowed exe names during focus
};

struct AccountabilityConfig {
    // "partner_pin" (easiest offline), "time_delay" (zero setup), "email", "email_and_delay", "none"
    std::string mode = "email";
    std::string partnerName;
    std::string partnerEmail;
    std::string smtpHost = "smtp.gmail.com";
    uint16_t smtpPort = 587;
    std::string smtpUsername;
    std::string smtpPasswordEncB64; // DPAPI-protected
    bool smtpUseTls = true;
    bool emailVerified = false;     // Hard email lock only arms after a test email succeeds!
    int timeDelayMinutes = 1440;    // 24h fallback/delay
    std::string deviceId;
    std::string partnerSecretEncB64; // DPAPI-protected master secret for offline/email HMAC codes
    std::string partnerPinSaltHex;   // Random salt for Partner secret PIN
    std::string partnerPinHashHex;   // SHA-256(salt + ":" + pin)
    std::string recoveryCodeSaltHex; // Random salt for one-time offline Partner Recovery Code
    std::string recoveryCodeHashHex; // SHA-256(salt + ":" + UPPER(cleanRecoveryCode))
};

struct ShieldConfig {
    bool protectionEnabled = true;
    bool strictTamperLock = true;
    bool blockAdultSites = true;
    bool enforceSafeSearch = true;
    bool enforceYouTubeSafeSearch = true;
    bool blockDoH = true;
    bool blockUnsupportedBrowsers = true;
    bool blockNewApps = false;
    bool blockVirtualMachines = false;
    bool blockVpnApps = false;
    bool focusModeForceEnabled = false;
    int focusDefaultMinutes = 60;         // Default Deep Focus duration: 1 hour (60 mins)
    uint64_t focusActiveUntilEpoch = 0;   // Epoch seconds when forced Deep Focus ends (0 = indefinite legacy)
    uint64_t focusUndoUntilEpoch = 0;     // 15-second accidental-click undo window after enabling Deep Focus
    bool enforceExtensionLock = false;
    bool disableIncognito = true;
    bool blockYouTubeShorts = false;
    bool blockInstagramReels = false;
    bool blockTikTok = false;
    bool blockImageVideoSearch = false;
    bool blockWhatsAppChannels = false;
    bool blockTelegramSearch = false;
    bool showBlockScreen = true;          // Always freely toggleable WITHOUT partner approval!
    bool notifyPartnerOnTamper = false;   // Optional email alert on tamper/bypass attempts
    std::string motivationalMessage = "غضّ البصر راحة للقلب وصفاء للذهن — أنت أقوى من هذه اللحظة.";

    std::string upstreamDnsPrimary = "1.1.1.3";   // Cloudflare Family
    std::string upstreamDnsSecondary = "94.140.14.15"; // AdGuard Family

    std::vector<std::string> allowedBrowsers = {
        "chrome.exe", "msedge.exe", "firefox.exe"
    };

    std::vector<std::string> blockedDomains;
    std::vector<std::string> blockedApps;
    std::vector<std::string> globalKeywords;
    std::vector<DomainKeywordException> domainExceptions;
    std::vector<AppKeywordException> appExceptions;
    std::vector<FocusSchedule> focusSchedules;
    std::vector<std::string> approvedApps; // Used when blockNewApps == true
    AccountabilityConfig accountability;
};

inline std::string ToLowerAscii(std::string s) {
    for (char& c : s) {
        if (static_cast<unsigned char>(c) < 128) {
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
    }
    return s;
}

inline std::string NormalizeHost(std::string host) {
    host = ToLowerAscii(std::move(host));
    if (host.rfind("www.", 0) == 0) {
        host.erase(0, 4);
    }
    while (!host.empty() && (host.back() == '.' || host.back() == ' ')) {
        host.pop_back();
    }
    return host;
}

inline bool HostMatchesPattern(const std::string& host, const std::string& pattern) {
    std::string h = NormalizeHost(host);
    std::string p = NormalizeHost(pattern);
    if (h.empty() || p.empty()) return false;
    if (h == p) return true;
    if (h.size() > p.size() + 1) {
        size_t pos = h.size() - p.size();
        if (h[pos - 1] == '.' && h.compare(pos, p.size(), p) == 0) {
            return true;
        }
    }
    return false;
}

inline bool ContainsWholeWordAsciiOrSubstr(const std::string& haystackLower, const std::string& needleLower) {
    if (needleLower.empty() || haystackLower.empty()) return false;
    bool shortAscii = needleLower.size() <= 4 &&
                      std::all_of(needleLower.begin(), needleLower.end(),
                                  [](unsigned char c) { return std::isalnum(c) != 0; });
    if (!shortAscii) {
        return haystackLower.find(needleLower) != std::string::npos;
    }
    size_t pos = 0;
    while ((pos = haystackLower.find(needleLower, pos)) != std::string::npos) {
        bool leftOk = (pos == 0) || !std::isalnum(static_cast<unsigned char>(haystackLower[pos - 1]));
        size_t endPos = pos + needleLower.size();
        bool rightOk = (endPos == haystackLower.size()) ||
                       !std::isalnum(static_cast<unsigned char>(haystackLower[endPos]));
        if (leftOk && rightOk) return true;
        pos += 1;
    }
    return false;
}

// Evaluates global keywords minus any per-app and per-domain exceptions.
// Returns the first violating keyword, or empty string if allowed.
inline std::string FindKeywordViolation(const std::string& utf8Text,
                                        const std::string& processName,
                                        const std::string& currentDomain,
                                        const ShieldConfig& cfg) {
    if (!cfg.protectionEnabled || cfg.globalKeywords.empty() || utf8Text.empty()) {
        return "";
    }

    std::string procLower = ToLowerAscii(processName);
    std::set<std::string> exempted;

    // 1. Check Per-App Exceptions
    for (const auto& ex : cfg.appExceptions) {
        if (ToLowerAscii(ex.processName) == procLower) {
            if (ex.mode == ExceptionMode::ExemptAllKeywords) {
                return "";
            }
            for (const auto& kw : ex.keywords) {
                exempted.insert(ToLowerAscii(kw));
            }
        }
    }

    // 2. Check Per-Domain Exceptions
    if (!currentDomain.empty()) {
        for (const auto& ex : cfg.domainExceptions) {
            if (HostMatchesPattern(currentDomain, ex.domain)) {
                if (ex.mode == ExceptionMode::ExemptAllKeywords) {
                    return "";
                }
                for (const auto& kw : ex.keywords) {
                    exempted.insert(ToLowerAscii(kw));
                }
            }
        }
    }

    // 3. Scan text against remaining effective global keywords
    std::string textLower = ToLowerAscii(utf8Text);
    for (const auto& kw : cfg.globalKeywords) {
        std::string kwLower = ToLowerAscii(kw);
        if (kwLower.empty() || exempted.count(kwLower) > 0) continue;
        if (ContainsWholeWordAsciiOrSubstr(textLower, kwLower)) {
            return kw;
        }
    }
    return "";
}

} // namespace qayd::model
