#pragma once

#include "../common/config_model.hpp"
#include "../common/win_crypto.hpp"
#include "smtp_mailer.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>
#include <unordered_map>

#include "../common/json_lite.hpp"

namespace qayd::accountability {

struct PendingChallenge {
    std::string requestId;
    std::string action;
    std::string detail;
    std::string targetJson; // Serialized payload for single-purpose scoped execution
    uint64_t createdEpoch = 0;
    uint64_t expiryEpoch = 0;
    uint64_t readyAfterTickMs = 0; // Monotonic guard for TimeDelay against clock rollback
    std::string expectedCode;
};

struct ActiveUnlockSession {
    std::string sessionToken;
    std::string allowedAction; // "*" for settings edit, "UNINSTALL" for uninstall
    uint64_t expiresTickMs = 0;
};

class AccountabilityManager {
public:
    struct ChallengeResult {
        bool ok = false;
        std::string requestId;
        uint64_t readyDelaySeconds = 0;
        std::string message;
    };

    static uint64_t NowEpochSec() {
        return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
    }

    static uint64_t NowTickMs() {
        return GetTickCount64();
    }

    static std::string HashPartnerPin(const std::string& saltHex, const std::string& pin) {
        std::string combined = saltHex + ":" + pin;
        return crypto::ToHex(crypto::Sha256(combined.data(), combined.size()));
    }

    static bool VerifyPartnerPin(const model::AccountabilityConfig& acc, const std::string& pin) {
        if (acc.partnerPinSaltHex.empty() || acc.partnerPinHashHex.empty() || pin.empty()) return false;
        std::string computed = HashPartnerPin(acc.partnerPinSaltHex, pin);
        return crypto::ConstantTimeEquals(computed, acc.partnerPinHashHex);
    }

    void PersistPendingChallenges() {
        json::Array arr;
        uint64_t nowEp = NowEpochSec();
        uint64_t nowTick = NowTickMs();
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
            o["readyAtEpoch"] = static_cast<int64_t>(nowEp) + remSec;
            o["expectedCode"] = ch.expectedCode;
            arr.emplace_back(std::move(o));
        }
        std::ofstream ofs(L"C:\\ProgramData\\Qayd\\pending_unlock.json", std::ios::binary | std::ios::trunc);
        if (ofs.is_open()) {
            ofs << json::Dump(json::Value(std::move(arr)), 2);
        }
    }

    void LoadPendingChallenges() {
        std::ifstream ifs(L"C:\\ProgramData\\Qayd\\pending_unlock.json", std::ios::binary);
        if (!ifs.is_open()) return;
        std::ostringstream oss;
        oss << ifs.rdbuf();
        json::Value doc;
        if (!json::Parse(oss.str(), doc) || !doc.IsArray()) return;
        uint64_t nowEp = NowEpochSec();
        uint64_t nowTick = NowTickMs();
        std::lock_guard lk(mu_);
        for (const auto& item : doc.AsArray()) {
            if (!item.IsObject()) continue;
            PendingChallenge ch;
            ch.requestId = item.Get("requestId").AsString();
            ch.action = item.Get("action").AsString();
            ch.detail = item.Get("detail").AsString();
            ch.targetJson = item.Get("targetJson").AsString();
            ch.createdEpoch = static_cast<uint64_t>(item.Get("createdEpoch").AsInt(0));
            ch.expiryEpoch = static_cast<uint64_t>(item.Get("expiryEpoch").AsInt(0));
            uint64_t readyAt = static_cast<uint64_t>(item.Get("readyAtEpoch").AsInt(0));
            ch.readyAfterTickMs = (readyAt > nowEp) ? (nowTick + (readyAt - nowEp) * 1000ULL) : nowTick;
            ch.expectedCode = item.Get("expectedCode").AsString();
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

    void CancelAllPending() {
        std::lock_guard lk(mu_);
        challenges_.clear();
        PersistPendingChallenges();
    }

    bool CancelChallenge(const std::string& requestId) {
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

        uint64_t nowEp = NowEpochSec();
        uint64_t expEp = nowEp + 900; // 15 min validity for code
        std::string code = crypto::ComputeUnlockCode(
            secretBytes, cfg.accountability.deviceId, reqId, action, expEp);

        uint64_t delaySec = 0;
        if (mode == "time_delay" || mode == "email_and_delay") {
            delaySec = static_cast<uint64_t>(std::max(1, cfg.accountability.timeDelayMinutes)) * 60ULL;
        }

        PendingChallenge ch;
        ch.requestId = reqId;
        ch.action = action;
        ch.detail = detail;
        ch.targetJson = targetJson;
        ch.createdEpoch = nowEp;
        ch.expiryEpoch = expEp;
        ch.readyAfterTickMs = NowTickMs() + delaySec * 1000ULL;
        ch.expectedCode = code;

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
            if (!sendRes.success) {
                res.message = "Email dispatch failed: " + sendRes.error;
                return res;
            }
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

    bool VerifyAndConsumeChallenge(const model::AccountabilityConfig& acc,
                                   const std::string& requestId,
                                   const std::string& suppliedCode,
                                   PendingChallenge& outChallenge,
                                   std::string& outError) {
        std::lock_guard lk(mu_);
        const std::string& mode = acc.mode;

        auto it = challenges_.find(requestId);
        if (it == challenges_.end()) {
            outError = "رقم الطلب غير موجود أو منتهي الصلاحية.";
            return false;
        }

        const PendingChallenge& ch = it->second;
        uint64_t nowTick = NowTickMs();
        uint64_t nowEp = NowEpochSec();

        if (mode == "partner_pin") {
            if (!VerifyPartnerPin(acc, suppliedCode)) {
                outError = "رمز شريك الأمان غير صحيح.";
                return false;
            }
        } else {
            if (mode == "time_delay" || mode == "email_and_delay") {
                if (nowTick < ch.readyAfterTickMs) {
                    uint64_t rem = (ch.readyAfterTickMs - nowTick) / 1000ULL;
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
                std::string normalized = suppliedCode;
                for (char& c : normalized) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
                if (!crypto::ConstantTimeEquals(normalized, ch.expectedCode)) {
                    outError = "رمز الموافقة غير صحيح.";
                    return false;
                }
            }
        }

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
        std::lock_guard lk(mu_);
        const std::string& mode = acc.mode;

        if (mode == "partner_pin") {
            if (!VerifyPartnerPin(acc, suppliedCode)) {
                outError = "رمز شريك الأمان غير صحيح.";
                return false;
            }
            ActiveUnlockSession sess;
            sess.sessionToken = crypto::ToHex(crypto::RandomBytes(16));
            sess.allowedAction = "*";
            sess.expiresTickMs = NowTickMs() + 10 * 60 * 1000ULL;
            sessions_[sess.sessionToken] = sess;
            challenges_.erase(requestId);
            PersistPendingChallenges();
            outSessionToken = sess.sessionToken;
            return true;
        }

        auto it = challenges_.find(requestId);
        if (it == challenges_.end()) {
            outError = "رقم الطلب غير موجود أو منتهي الصلاحية.";
            return false;
        }
        const PendingChallenge& ch = it->second;
        uint64_t nowTick = NowTickMs();
        uint64_t nowEp = NowEpochSec();

        if (mode == "time_delay" || mode == "email_and_delay") {
            if (nowTick < ch.readyAfterTickMs) {
                uint64_t rem = (ch.readyAfterTickMs - nowTick) / 1000ULL;
                outError = "مؤقت التهدئة ما زال جارياً (" + std::to_string(rem) + " ثانية متبقية).";
                return false;
            }
        }

        if (mode == "email" || mode == "email_and_delay") {
            if (nowEp > ch.expiryEpoch) {
                challenges_.erase(it);
                PersistPendingChallenges();
                outError = "انتهت صلاحية رمز الموافقة. اطلب رمزاً جديداً.";
                return false;
            }
            std::string normalized = suppliedCode;
            for (char& c : normalized) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
            if (!crypto::ConstantTimeEquals(normalized, ch.expectedCode)) {
                outError = "رمز الموافقة غير صحيح.";
                return false;
            }
        }

        ActiveUnlockSession sess;
        sess.sessionToken = crypto::ToHex(crypto::RandomBytes(16));
        sess.allowedAction = ch.action;
        sess.expiresTickMs = nowTick + 10 * 60 * 1000ULL; // 10-minute edit window
        sessions_[sess.sessionToken] = sess;
        challenges_.erase(it);
        PersistPendingChallenges();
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

private:
    std::mutex mu_;
    std::unordered_map<std::string, PendingChallenge> challenges_;
    std::unordered_map<std::string, ActiveUnlockSession> sessions_;
};

} // namespace qayd::accountability
