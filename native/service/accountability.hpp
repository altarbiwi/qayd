#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <winhttp.h>

#include "../common/acl_guard.hpp"
#include "../common/config_model.hpp"
#include "../common/json_lite.hpp"
#include "../common/win_crypto.hpp"
#include "smtp_mailer.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <fstream>
#include <functional>
#include <mutex>
#include <sstream>
#include <string>
#include <unordered_map>

namespace qayd::accountability {

struct PendingChallenge {
    std::string requestId;
    std::string action;
    std::string detail;
    std::string targetJson; // Serialized payload for single-purpose scoped execution
    uint64_t createdEpoch = 0;
    uint64_t expiryEpoch = 0;
    uint64_t readyAfterTickMs = 0; // Monotonic guard for TimeDelay against clock rollback
    uint64_t readyAtEpoch = 0;     // Wall/network UTC backup across reboots
    std::string expectedCodeSaltHex;
    std::string expectedCodeHashHex; // SHA-256(salt + ":" + UPPER(code)) — NEVER plaintext!
};

struct ActiveUnlockSession {
    std::string sessionToken;
    std::string allowedAction; // "*" for settings edit, "UNINSTALL" for uninstall
    uint64_t expiresTickMs = 0;
};

class AccountabilityManager {
public:
    static constexpr wchar_t kPendingPath[] = L"C:\\ProgramData\\Qayd\\pending_unlock.json";
    static constexpr int kMaxFailedAttempts = 5;
    static constexpr uint64_t kLockoutSeconds = 900ULL; // 15 minutes

    using BruteForceCallback = std::function<void(const std::string& detail)>;

    struct ChallengeResult {
        bool ok = false;
        std::string requestId;
        uint64_t readyDelaySeconds = 0;
        std::string message;
    };

    void SetBruteForceCallback(BruteForceCallback cb) { onBruteForce_ = std::move(cb); }

    static uint64_t NowEpochSec() {
        return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
    }

    static uint64_t NowTickMs() {
        return GetTickCount64();
    }

    // Queries an HTTPS Date header over TLS to defeat Windows clock-forward tampering on time_delay.
    // Returns 0 if offline.
    static uint64_t FetchTrustedNetworkEpochSec() {
        HINTERNET hSession = WinHttpOpen(L"QaydTimeCheck/2.6",
                                         WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                         WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!hSession) return 0;
        WinHttpSetTimeouts(hSession, 3000, 3000, 3000, 3000);
        uint64_t netEpoch = 0;
        HINTERNET hConn = WinHttpConnect(hSession, L"api.github.com", INTERNET_DEFAULT_HTTPS_PORT, 0);
        if (hConn) {
            HINTERNET hReq = WinHttpOpenRequest(hConn, L"HEAD", L"/", nullptr,
                                                WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
            if (hReq) {
                if (WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, nullptr, 0, 0, 0) &&
                    WinHttpReceiveResponse(hReq, nullptr)) {
                    SYSTEMTIME st{};
                    DWORD sz = sizeof(st);
                    if (WinHttpQueryHeaders(hReq, WINHTTP_QUERY_DATE | WINHTTP_QUERY_FLAG_SYSTEMTIME,
                                            WINHTTP_HEADER_NAME_BY_INDEX, &st, &sz, WINHTTP_NO_HEADER_INDEX)) {
                        FILETIME ft{};
                        if (SystemTimeToFileTime(&st, &ft)) {
                            ULARGE_INTEGER uli{};
                            uli.LowPart = ft.dwLowDateTime;
                            uli.HighPart = ft.dwHighDateTime;
                            // Windows FILETIME epoch (1601) -> Unix epoch (1970)
                            if (uli.QuadPart >= 116444736000000000ULL) {
                                netEpoch = (uli.QuadPart - 116444736000000000ULL) / 10000000ULL;
                            }
                        }
                    }
                }
                WinHttpCloseHandle(hReq);
            }
            WinHttpCloseHandle(hConn);
        }
        WinHttpCloseHandle(hSession);
        return netEpoch;
    }

    static uint64_t EffectiveNowEpochSec() {
        uint64_t localEp = NowEpochSec();
        uint64_t netEp = FetchTrustedNetworkEpochSec();
        if (netEp > 0) {
            // Always prefer trusted network UTC when available!
            return netEp;
        }
        return localEp;
    }

    static std::string HashSecretWithSalt(const std::string& saltHex, const std::string& secret) {
        std::string combined = saltHex + ":" + secret;
        return crypto::ToHex(crypto::Sha256(combined.data(), combined.size()));
    }

    static std::string HashPartnerPin(const std::string& saltHex, const std::string& pin) {
        return HashSecretWithSalt(saltHex, pin);
    }

    static bool VerifyPartnerPin(const model::AccountabilityConfig& acc, const std::string& pin) {
        if (acc.partnerPinSaltHex.empty() || acc.partnerPinHashHex.empty() || pin.empty()) return false;
        std::string computed = HashPartnerPin(acc.partnerPinSaltHex, pin);
        return crypto::ConstantTimeEquals(computed, acc.partnerPinHashHex);
    }

    void PersistPendingChallenges(const wchar_t* pathOverride = nullptr) {
        const wchar_t* path = pathOverride ? pathOverride : kPendingPath;
        json::Object root;
        uint64_t nowEp = NowEpochSec();
        uint64_t nowTick = NowTickMs();

        int64_t lockRem = (lockoutUntilTickMs_ > nowTick)
                              ? static_cast<int64_t>((lockoutUntilTickMs_ - nowTick) / 1000ULL)
                              : 0;
        root["failedAttempts"] = failedAttempts_;
        root["lockoutUntilEpoch"] = (lockRem > 0) ? static_cast<int64_t>(nowEp) + lockRem : 0;

        json::Array arr;
        for (const auto& [id, ch] : challenges_) {
            json::Object o;
            o["requestId"] = ch.requestId;
            o["action"] = ch.action;
            o["detail"] = ch.detail;
            o["targetJson"] = ch.targetJson;
            o["createdEpoch"] = static_cast<int64_t>(ch.createdEpoch);
            o["expiryEpoch"] = static_cast<int64_t>(ch.expiryEpoch);
            int64_t remSec = (ch.readyAfterTickMs > nowTick)
                                 ? static_cast<int64_t>((ch.readyAfterTickMs - nowTick) / 1000ULL)
                                 : 0;
            o["readyAtEpoch"] = static_cast<int64_t>(ch.readyAtEpoch > 0 ? ch.readyAtEpoch : (nowEp + remSec));
            // SECURITY: Only salted SHA-256 hash is ever persisted — NEVER plaintext expectedCode!
            o["expectedCodeSaltHex"] = ch.expectedCodeSaltHex;
            o["expectedCodeHashHex"] = ch.expectedCodeHashHex;
            arr.emplace_back(std::move(o));
        }
        root["challenges"] = json::Value(std::move(arr));

        std::wstring tmpPath = std::wstring(path) + L".tmp";
        {
            std::ofstream ofs(tmpPath.c_str(), std::ios::binary | std::ios::trunc);
            if (!ofs.is_open()) return;
            ofs << json::Dump(json::Value(std::move(root)), 2);
            ofs.flush();
        }
        MoveFileExW(tmpPath.c_str(), path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
        // Lock pending_unlock.json strictly to SYSTEM only (Users & Admins cannot read it!)
        if (!pathOverride) {
            acl::LockNtfsPath(path, false);
        }
    }

    void LoadPendingChallenges(const wchar_t* pathOverride = nullptr) {
        const wchar_t* path = pathOverride ? pathOverride : kPendingPath;
        std::ifstream ifs(path, std::ios::binary);
        if (!ifs.is_open()) return;
        std::ostringstream oss;
        oss << ifs.rdbuf();
        json::Value doc;
        if (!json::Parse(oss.str(), doc)) return;

        uint64_t nowEp = EffectiveNowEpochSec();
        uint64_t nowTick = NowTickMs();
        std::lock_guard lk(mu_);
        challenges_.clear();

        const json::Value* arrVal = nullptr;
        if (doc.IsObject()) {
            failedAttempts_ = static_cast<int>(doc.Get("failedAttempts").AsInt(0));
            uint64_t lockEp = static_cast<uint64_t>(doc.Get("lockoutUntilEpoch").AsInt(0));
            lockoutUntilTickMs_ = (lockEp > nowEp) ? (nowTick + (lockEp - nowEp) * 1000ULL) : 0;
            arrVal = &doc.Get("challenges");
        } else if (doc.IsArray()) {
            arrVal = &doc;
        }
        if (!arrVal || !arrVal->IsArray()) return;

        for (const auto& item : arrVal->AsArray()) {
            if (!item.IsObject()) continue;
            PendingChallenge ch;
            ch.requestId = item.Get("requestId").AsString();
            ch.action = item.Get("action").AsString();
            ch.detail = item.Get("detail").AsString();
            ch.targetJson = item.Get("targetJson").AsString();
            ch.createdEpoch = static_cast<uint64_t>(item.Get("createdEpoch").AsInt(0));
            ch.expiryEpoch = static_cast<uint64_t>(item.Get("expiryEpoch").AsInt(0));
            ch.readyAtEpoch = static_cast<uint64_t>(item.Get("readyAtEpoch").AsInt(0));
            ch.readyAfterTickMs = (ch.readyAtEpoch > nowEp) ? (nowTick + (ch.readyAtEpoch - nowEp) * 1000ULL) : nowTick;
            ch.expectedCodeSaltHex = item.Get("expectedCodeSaltHex").AsString();
            ch.expectedCodeHashHex = item.Get("expectedCodeHashHex").AsString();
            // Reject legacy plaintext-code pending entries cleanly
            if (!ch.requestId.empty()) challenges_[ch.requestId] = ch;
        }
    }

    json::Array GetPendingList() {
        std::lock_guard lk(mu_);
        json::Array arr;
        uint64_t nowTick = NowTickMs();
        for (const auto& [id, ch] : challenges_) {
            json::Object o;
            o["requestId"] = ch.requestId;
            o["action"] = ch.action;
            o["detail"] = ch.detail;
            int64_t rem = (ch.readyAfterTickMs > nowTick)
                              ? static_cast<int64_t>((ch.readyAfterTickMs - nowTick) / 1000ULL)
                              : 0;
            o["remainingSeconds"] = rem;
            o["createdEpoch"] = static_cast<int64_t>(ch.createdEpoch);
            arr.emplace_back(std::move(o));
        }
        return arr;
    }

    bool CancelChallenge(const std::string& requestId) {
        if (requestId.empty()) return false;
        std::lock_guard lk(mu_);
        size_t removed = challenges_.erase(requestId);
        if (removed > 0) PersistPendingChallenges();
        return removed > 0;
    }

    ChallengeResult CreateChallenge(const model::ShieldConfig& cfg,
                                    const std::string& action,
                                    const std::string& detail,
                                    const std::string& targetJson = "") {
        ChallengeResult res;
        std::string mode = cfg.accountability.mode;
        if (mode == "none" || !cfg.strictTamperLock) {
            std::lock_guard lk(mu_);
            ActiveUnlockSession sess;
            sess.sessionToken = crypto::ToHex(crypto::RandomBytes(16));
            sess.allowedAction = action;
            sess.expiresTickMs = NowTickMs() + 10 * 60 * 1000ULL;
            sessions_[sess.sessionToken] = sess;
            res.ok = true;
            res.requestId = "AUTO:" + sess.sessionToken;
            res.message = "الحماية مفتوحة حالياً.";
            return res;
        }

        if (mode == "partner_pin") {
            if (cfg.accountability.partnerPinHashHex.empty()) {
                res.message = "لم يتم تعيين رمز شريك الأمان بعد.";
                return res;
            }
            std::string reqId = crypto::ToHex(crypto::RandomBytes(4));
            for (char& c : reqId) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
            PendingChallenge ch;
            ch.requestId = reqId;
            ch.action = action;
            ch.detail = detail;
            ch.targetJson = targetJson;
            ch.createdEpoch = NowEpochSec();
            ch.expiryEpoch = ch.createdEpoch + 3600;
            ch.readyAfterTickMs = NowTickMs();
            ch.readyAtEpoch = ch.createdEpoch;
            {
                std::lock_guard lk(mu_);
                challenges_[reqId] = ch;
                PersistPendingChallenges();
            }
            res.ok = true;
            res.requestId = reqId;
            res.readyDelaySeconds = 0;
            res.message = "أدخل الرمز السري الخاص بشريك الأمان لإتمام الطلب.";
            return res;
        }

        std::string secretHex = crypto::DpapiUnprotectString(cfg.accountability.partnerSecretEncB64);
        if (secretHex.empty()) {
            res.message = "Accountability secret is unavailable.";
            return res;
        }
        std::vector<uint8_t> secretBytes(secretHex.begin(), secretHex.end());

        std::string reqId = crypto::ToHex(crypto::RandomBytes(4));
        for (char& c : reqId) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));

        uint64_t nowEp = EffectiveNowEpochSec();
        uint64_t expEp = nowEp + 900; // 15 min validity for code
        std::string code = crypto::ComputeUnlockCode(
            secretBytes, cfg.accountability.deviceId, reqId, action, expEp);

        uint64_t delaySec = 0;
        if (mode == "time_delay" || mode == "email_and_delay") {
            delaySec = static_cast<uint64_t>(std::max(1, cfg.accountability.timeDelayMinutes)) * 60ULL;
        }

        std::string saltHex = crypto::ToHex(crypto::RandomBytes(16));
        std::string codeHashHex = HashSecretWithSalt(saltHex, code);

        PendingChallenge ch;
        ch.requestId = reqId;
        ch.action = action;
        ch.detail = detail;
        ch.targetJson = targetJson;
        ch.createdEpoch = nowEp;
        ch.expiryEpoch = expEp;
        ch.readyAtEpoch = nowEp + delaySec;
        ch.readyAfterTickMs = NowTickMs() + delaySec * 1000ULL;
        ch.expectedCodeSaltHex = saltHex;
        ch.expectedCodeHashHex = codeHashHex;

        if (mode == "email" || mode == "email_and_delay") {
            if (cfg.accountability.partnerEmail.empty() || cfg.accountability.smtpHost.empty()) {
                res.message = "لم يتم ضبط بريد شريك الأمان بعد.";
                return res;
            }
            std::string smtpPass = crypto::DpapiUnprotectString(cfg.accountability.smtpPasswordEncB64);
            smtp::EmailRequest mail;
            mail.smtpHost = cfg.accountability.smtpHost;
            mail.smtpPort = cfg.accountability.smtpPort;
            mail.username = cfg.accountability.smtpUsername;
            mail.password = smtpPass;
            mail.useTls = cfg.accountability.smtpUseTls;
            mail.fromEmail = cfg.accountability.smtpUsername;
            mail.toEmail = cfg.accountability.partnerEmail;
            mail.subjectUtf8 = "قَيد (Qayd) — طلب موافقة محدد [" + reqId + "]";
            mail.bodyUtf8 =
                "السلام عليكم،\n\n"
                "طلب صاحب الجهاز موافقتك على إجراء واحد محدد فقط داخل برنامج قَيد (Qayd):\n\n"
                "▸ الإجراء المطلوب فقط: " + (detail.empty() ? action : detail) + "\n"
                "▸ رقم الطلب: " + reqId + "\n"
                "▸ معرّف الجهاز: " + cfg.accountability.deviceId + "\n\n"
                "لن يفتح هذا الرمز أي إعداد آخر — سينفّذ الإجراء المذكور أعلاه وحده فقط!\n\n"
                "إذا كنت موافقاً، أرسل له رمز الموافقة التالي (صالح لمدة 15 دقيقة):\n"
                + code + "\n\n"
                "إذا لم توافق، تجاهل هذه الرسالة ولن يتغير شيء على الجهاز.\n";

            auto sendRes = smtp::SendEmail(mail);
            SecureZeroMemory(code.data(), code.size());
            if (!sendRes.success) {
                res.message = "Email dispatch failed: " + sendRes.error;
                return res;
            }
        } else {
            SecureZeroMemory(code.data(), code.size());
        }

        {
            std::lock_guard lk(mu_);
            challenges_[reqId] = ch;
            PersistPendingChallenges();
        }

        res.ok = true;
        res.requestId = reqId;
        res.readyDelaySeconds = delaySec;
        res.message = (mode == "time_delay")
                          ? "بدأ مؤقت التهدئة. يرجى الانتظار حتى انتهاء المهلة."
                          : "تم إرسال طلب الموافقة إلى بريد شريك الأمان.";
        return res;
    }

    // Registers a failed verification attempt and triggers 15-min lockout after 5 misses.
    void RecordFailedAttemptLocked(std::string& outError, bool skipSleep = false) {
        if (!skipSleep) Sleep(300);
        ++failedAttempts_;
        if (failedAttempts_ >= kMaxFailedAttempts) {
            failedAttempts_ = 0;
            lockoutUntilTickMs_ = NowTickMs() + kLockoutSeconds * 1000ULL;
            PersistPendingChallenges();
            outError = "تم إدخال الرمز بشكل خاطئ 5 مرات — تم قفل التحقق مؤقتاً لمدة 15 دقيقة وتنبيه شريك الأمان.";
            if (onBruteForce_) {
                onBruteForce_("تم رصد 5 محاولات خاطئة متتالية لإدخال رمز شريك الأمان — قُفل التحقق لمدة 15 دقيقة.");
            }
        } else {
            PersistPendingChallenges();
            int left = kMaxFailedAttempts - failedAttempts_;
            outError = "الرمز غير صحيح. المحاولات المتبقية قبل القفل المؤقت: " + std::to_string(left);
        }
    }

    bool CheckLockoutLocked(std::string& outError) {
        uint64_t nowTick = NowTickMs();
        if (lockoutUntilTickMs_ > nowTick) {
            uint64_t rem = (lockoutUntilTickMs_ - nowTick) / 1000ULL;
            outError = "التحقق مقفل مؤقتاً بسبب محاولات خاطئة متكررة — المتبقي: " +
                       std::to_string(rem / 60) + " د " + std::to_string(rem % 60) + " ث.";
            return true;
        }
        return false;
    }

    // Used for both production verification & unit tests (set skipSleepForTest=true in unit tests)
    bool VerifyAndConsumeChallenge(const model::AccountabilityConfig& acc,
                                   const std::string& requestId,
                                   const std::string& suppliedCode,
                                   PendingChallenge& outChallenge,
                                   std::string& outError,
                                   bool skipSleepForTest = false) {
        std::lock_guard lk(mu_);
        if (CheckLockoutLocked(outError)) return false;

        const std::string& mode = acc.mode;
        auto it = challenges_.find(requestId);
        if (it == challenges_.end()) {
            outError = "رقم الطلب غير موجود أو منتهي الصلاحية.";
            return false;
        }

        const PendingChallenge& ch = it->second;
        uint64_t nowTick = NowTickMs();
        uint64_t nowEp = EffectiveNowEpochSec();

        if (mode == "partner_pin") {
            if (!VerifyPartnerPin(acc, suppliedCode)) {
                RecordFailedAttemptLocked(outError, skipSleepForTest);
                return false;
            }
        } else {
            if (mode == "time_delay" || mode == "email_and_delay") {
                if (nowTick < ch.readyAfterTickMs || (ch.readyAtEpoch > 0 && nowEp < ch.readyAtEpoch)) {
                    uint64_t remTick = (ch.readyAfterTickMs > nowTick) ? ((ch.readyAfterTickMs - nowTick) / 1000ULL) : 0;
                    uint64_t remEp = (ch.readyAtEpoch > nowEp) ? (ch.readyAtEpoch - nowEp) : 0;
                    uint64_t rem = std::max(remTick, remEp);
                    outError = "مؤقت التهدئة ما زال جارياً (" + std::to_string(rem) + " ثانية متبقية).";
                    return false;
                }
            }
            if (mode == "email" || mode == "email_and_delay") {
                if (nowEp > ch.expiryEpoch) {
                    challenges_.erase(it);
                    PersistPendingChallenges();
                    outError = "انتهت صلاحية رمز الموافقة. أرسل طلباً جديداً.";
                    return false;
                }
                if (ch.expectedCodeSaltHex.empty() || ch.expectedCodeHashHex.empty()) {
                    challenges_.erase(it);
                    PersistPendingChallenges();
                    outError = "انتهت صلاحية الطلب القديم. أرسل طلباً جديداً.";
                    return false;
                }
                std::string normalized = suppliedCode;
                for (char& c : normalized) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
                std::string computedHash = HashSecretWithSalt(ch.expectedCodeSaltHex, normalized);
                if (!crypto::ConstantTimeEquals(computedHash, ch.expectedCodeHashHex)) {
                    RecordFailedAttemptLocked(outError, skipSleepForTest);
                    return false;
                }
            }
        }

        failedAttempts_ = 0;
        lockoutUntilTickMs_ = 0;
        outChallenge = ch;
        challenges_.erase(it);
        PersistPendingChallenges();
        return true;
    }

    bool VerifyChallengeAndIssueSession(const model::AccountabilityConfig& acc,
                                        const std::string& requestId,
                                        const std::string& suppliedCode,
                                        std::string& outSessionToken,
                                        std::string& outError) {
        PendingChallenge ch;
        if (!VerifyAndConsumeChallenge(acc, requestId, suppliedCode, ch, outError)) {
            return false;
        }
        std::lock_guard lk(mu_);
        ActiveUnlockSession sess;
        sess.sessionToken = crypto::ToHex(crypto::RandomBytes(16));
        sess.allowedAction = (acc.mode == "partner_pin") ? "*" : ch.action;
        sess.expiresTickMs = NowTickMs() + 10 * 60 * 1000ULL;
        sessions_[sess.sessionToken] = sess;
        outSessionToken = sess.sessionToken;
        return true;
    }

    bool ValidateSession(const std::string& token, const std::string& requiredAction) {
        std::lock_guard lk(mu_);
        auto it = sessions_.find(token);
        if (it == sessions_.end()) return false;
        if (NowTickMs() > it->second.expiresTickMs) {
            sessions_.erase(it);
            return false;
        }
        if (it->second.allowedAction == "*" || it->second.allowedAction == requiredAction) {
            return true;
        }
        if (requiredAction != "UNINSTALL" && it->second.allowedAction == "UNLOCK_SETTINGS") {
            return true;
        }
        return false;
    }

    // Helper for unit tests to seed a hashed challenge without SMTP
    void SeedHashedChallengeForTest(const std::string& reqId, const std::string& action, const std::string& plainCode, uint64_t ttlSec = 900) {
        std::lock_guard lk(mu_);
        PendingChallenge ch;
        ch.requestId = reqId;
        ch.action = action;
        ch.createdEpoch = NowEpochSec();
        ch.expiryEpoch = ch.createdEpoch + ttlSec;
        ch.readyAtEpoch = ch.createdEpoch;
        ch.readyAfterTickMs = NowTickMs();
        std::string norm = plainCode;
        for (char& c : norm) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        ch.expectedCodeSaltHex = crypto::ToHex(crypto::RandomBytes(16));
        ch.expectedCodeHashHex = HashSecretWithSalt(ch.expectedCodeSaltHex, norm);
        challenges_[reqId] = ch;
    }

    static std::string NormalizeCodeInput(const std::string& raw) {
        std::string out;
        for (char c : raw) {
            if (c == '-' || c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
            out.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
        }
        return out;
    }

    // Generates a single-use human-readable offline recovery code formatted XXXX-XXXX-XXXX-XXXX
    static std::string GenerateFormattedRecoveryCode() {
        std::string b32 = crypto::ToBase32(crypto::RandomBytes(10));
        if (b32.size() > 16) b32.resize(16);
        std::string out;
        for (size_t i = 0; i < b32.size(); ++i) {
            if (i > 0 && (i % 4) == 0) out.push_back('-');
            out.push_back(b32[i]);
        }
        return out;
    }

    // Assigns a freshly generated salted SHA-256 hash of a recovery code to cfg (never stores plaintext!).
    static std::string AssignNewRecoveryCode(model::AccountabilityConfig& acc) {
        std::string formatted = GenerateFormattedRecoveryCode();
        std::string clean = NormalizeCodeInput(formatted);
        acc.recoveryCodeSaltHex = crypto::ToHex(crypto::RandomBytes(16));
        acc.recoveryCodeHashHex = HashSecretWithSalt(acc.recoveryCodeSaltHex, clean);
        return formatted;
    }

    // Verifies the offline recovery code using the exact same brute-force lockout guard.
    bool VerifyRecoveryCode(model::AccountabilityConfig& acc,
                            const std::string& suppliedCode,
                            std::string& outError,
                            bool skipSleepForTest = false) {
        std::lock_guard lk(mu_);
        if (CheckLockoutLocked(outError)) return false;
        if (acc.recoveryCodeSaltHex.empty() || acc.recoveryCodeHashHex.empty()) {
            outError = "لا يوجد رمز طوارئ مفعّل حالياً.";
            return false;
        }
        std::string clean = NormalizeCodeInput(suppliedCode);
        std::string computed = HashSecretWithSalt(acc.recoveryCodeSaltHex, clean);
        if (!crypto::ConstantTimeEquals(computed, acc.recoveryCodeHashHex)) {
            RecordFailedAttemptLocked(outError, skipSleepForTest);
            return false;
        }
        // Single-use: invalidate immediately after successful verification!
        acc.recoveryCodeSaltHex.clear();
        acc.recoveryCodeHashHex.clear();
        failedAttempts_ = 0;
        lockoutUntilTickMs_ = 0;
        PersistPendingChallenges();
        return true;
    }

    int GetFailedAttempts() {
        std::lock_guard lk(mu_);
        return failedAttempts_;
    }

    bool IsLockedOut() {
        std::lock_guard lk(mu_);
        return lockoutUntilTickMs_ > NowTickMs();
    }

private:
    std::mutex mu_;
    std::unordered_map<std::string, PendingChallenge> challenges_;
    std::unordered_map<std::string, ActiveUnlockSession> sessions_;
    int failedAttempts_ = 0;
    uint64_t lockoutUntilTickMs_ = 0;
    BruteForceCallback onBruteForce_;
};

} // namespace qayd::accountability
