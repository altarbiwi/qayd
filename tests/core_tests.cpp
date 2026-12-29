#include "../native/common/config_model.hpp"
#include "../native/common/config_serializer.hpp"
#include "../native/common/win_crypto.hpp"

#include <cassert>
#include <iostream>
#include <string>

int main() {
    using namespace qayd::model;
    using namespace qayd::config;
    using namespace qayd::crypto;

    // 1. Scoped Keyword Policy Tests
    ShieldConfig cfg;
    cfg.protectionEnabled = true;
    cfg.globalKeywords = { "badword", "كلمة_سيئة", "nsfw" };

    // Default everywhere: triggers in browser and desktop app
    assert(FindKeywordViolation("search badword now", "chrome.exe", "google.com", cfg) == "badword");
    assert(FindKeywordViolation("رسالة تحتوي كلمة_سيئة هنا", "Telegram.exe", "", cfg) == "كلمة_سيئة");

    // Short ASCII word boundary check: "nsfw" should NOT trigger inside "mansfwx"
    assert(FindKeywordViolation("mansfwx", "chrome.exe", "example.com", cfg).empty());
    assert(FindKeywordViolation("this is nsfw content", "chrome.exe", "example.com", cfg) == "nsfw");

    // Arabic substring, diacritics, tatweel, Alef/Ya/Ta-Marbuta normalization & URL percent-decoding
    cfg.globalKeywords.push_back("كوكو");
    assert(FindKeywordViolation("بكوكو", "chrome.exe", "google.com", cfg) == "كوكو");
    assert(FindKeywordViolation("بـكُـوكُـو في الصفحة", "chrome.exe", "example.com", cfg) == "كوكو");
    assert(FindKeywordViolation(PercentDecodeUrl("https://www.google.com/search?q=%D8%A8%D9%83%D9%88%D9%83%D9%88"), "chrome.exe", "google.com", cfg) == "كوكو");
    assert(PercentDecodeUrl("100%+قيد") == "100% قيد");
    cfg.globalKeywords.push_back("مدرسة");
    assert(FindKeywordViolation("بمدرسه", "chrome.exe", "example.com", cfg) == "مدرسة");
    cfg.globalKeywords.pop_back();
    cfg.globalKeywords.pop_back();

    // Per-domain exception (specific keyword)
    cfg.domainExceptions.push_back({ "stackoverflow.com", ExceptionMode::ExemptSpecificKeywords, { "badword" } });
    assert(FindKeywordViolation("how to filter badword in regex", "chrome.exe", "stackoverflow.com", cfg).empty());
    assert(FindKeywordViolation("how to filter badword in regex", "chrome.exe", "sub.stackoverflow.com", cfg).empty());
    // Other keywords still blocked on stackoverflow.com!
    assert(FindKeywordViolation("nsfw link", "chrome.exe", "stackoverflow.com", cfg) == "nsfw");
    // "badword" still blocked on other sites!
    assert(FindKeywordViolation("badword", "chrome.exe", "other-site.com", cfg) == "badword");

    // Per-domain exception (all keywords)
    cfg.domainExceptions.push_back({ "quran.com", ExceptionMode::ExemptAllKeywords, {} });
    assert(FindKeywordViolation("badword nsfw كلمة_سيئة", "msedge.exe", "quran.com", cfg).empty());

    // Per-app exception (specific keyword)
    cfg.appExceptions.push_back({ "Code.exe", ExceptionMode::ExemptSpecificKeywords, { "badword" } });
    assert(FindKeywordViolation("const char* s = \"badword\";", "Code.exe", "", cfg).empty());
    assert(FindKeywordViolation("nsfw", "Code.exe", "", cfg) == "nsfw");

    // 2. JSON Config Serialization Round-Trip
    cfg.blockedDomains = { "evil.example" };
    cfg.focusSchedules.push_back({ "Night", true, 0x7F, 22 * 60 + 30, 6 * 60, { "WINWORD.EXE" } });
    EnsureAccountabilityIdentity(cfg);
    std::string dumped = qayd::json::Dump(SerializeConfig(cfg), 2);
    ShieldConfig loaded;
    assert(DeserializeConfig(dumped, loaded));
    assert(loaded.globalKeywords.size() == 3);
    assert(loaded.domainExceptions.size() == 2);
    assert(loaded.appExceptions.size() == 1);
    assert(loaded.focusSchedules.size() == 1);
    assert(loaded.accountability.deviceId == cfg.accountability.deviceId);

    // 3. Crypto & Unlock Code Verification
    std::string plain = "smtp-app-password-123";
    std::string enc = DpapiProtectString(plain);
    assert(!enc.empty() && enc != plain);
    assert(DpapiUnprotectString(enc) == plain);

    std::vector<uint8_t> secret = { 1, 2, 3, 4, 5, 6, 7, 8 };
    std::string c1 = ComputeUnlockCode(secret, "DEV1", "REQ1", "UNLOCK_SETTINGS", 1700000000ULL);
    std::string c2 = ComputeUnlockCode(secret, "DEV1", "REQ1", "UNLOCK_SETTINGS", 1700000000ULL);
    std::string c3 = ComputeUnlockCode(secret, "DEV1", "REQ1", "UNINSTALL", 1700000000ULL);
    assert(c1.size() == 8);
    assert(ConstantTimeEquals(c1, c2));
    assert(!ConstantTimeEquals(c1, c3));

    std::cout << "ALL CORE TESTS PASSED!\n";
    return 0;
}
