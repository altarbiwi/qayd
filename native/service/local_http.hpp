#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "../common/config_model.hpp"
#include "../common/json_lite.hpp"
#include "../common/win_crypto.hpp"

#include <atomic>
#include <functional>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <thread>
#include <vector>

namespace qayd::http {

class LocalRulesServer {
public:
    using EventCallback = std::function<void(const std::string& source, const std::string& reason, const std::string& detail)>;
    using HeartbeatCallback = std::function<void(const std::string& browserKey)>;

    ~LocalRulesServer() { Stop(); }

    void SetEventCallback(EventCallback cb) { onEvent_ = std::move(cb); }
    void SetHeartbeatCallback(HeartbeatCallback cb) { onHeartbeat_ = std::move(cb); }

    void SetHeartbeatToken(const std::string& tok) {
        std::lock_guard lk(tokMu_);
        heartbeatToken_ = tok;
    }

    static std::string ExtractHeaderValue(const std::string& rawHttpReq, const std::string& lowerHeaderName) {
        std::string reqLower = model::ToLowerAscii(rawHttpReq);
        std::string key = lowerHeaderName + ":";
        size_t pos = reqLower.find(key);
        if (pos == std::string::npos) return "";
        // Ensure match is at start of a header line
        if (pos > 0 && rawHttpReq[pos - 1] != '\n' && rawHttpReq[pos - 1] != '\r') return "";
        size_t valStart = pos + key.size();
        while (valStart < rawHttpReq.size() && (rawHttpReq[valStart] == ' ' || rawHttpReq[valStart] == '\t')) ++valStart;
        size_t valEnd = rawHttpReq.find_first_of("\r\n", valStart);
        std::string val = rawHttpReq.substr(valStart, valEnd == std::string::npos ? std::string::npos : (valEnd - valStart));
        return model::TrimUtf8(std::move(val));
    }

    static std::string ExtractQueryParam(const std::string& rawHttpReq, const std::string& paramName) {
        size_t lineEnd = rawHttpReq.find("\r\n");
        std::string firstLine = rawHttpReq.substr(0, lineEnd);
        size_t qPos = firstLine.find('?');
        if (qPos == std::string::npos) return "";
        size_t spPos = firstLine.find(' ', qPos);
        std::string query = firstLine.substr(qPos + 1, spPos == std::string::npos ? std::string::npos : (spPos - qPos - 1));
        std::string key = paramName + "=";
        size_t start = 0;
        while (start < query.size()) {
            size_t amp = query.find('&', start);
            std::string pair = query.substr(start, amp == std::string::npos ? std::string::npos : (amp - start));
            if (pair.rfind(key, 0) == 0) {
                return pair.substr(key.size());
            }
            if (amp == std::string::npos) break;
            start = amp + 1;
        }
        return "";
    }

    static std::string NormalizeBrowserKey(std::string raw) {
        raw = model::ToLowerAscii(model::TrimUtf8(std::move(raw)));
        if (raw == "chrome" || raw == "edge" || raw == "brave" ||
            raw == "opera" || raw == "vivaldi" || raw == "firefox") {
            return raw;
        }
        return "other";
    }

    static bool IsOriginAllowedForExtension(const std::string& rawHttpReq) {
        std::string origin = model::ToLowerAscii(ExtractHeaderValue(rawHttpReq, "origin"));
        if (origin.empty()) return true; // Some extension GET fetches omit Origin
        // Reject normal web pages (http/https) spoofing heartbeat
        if (origin.rfind("http://", 0) == 0 || origin.rfind("https://", 0) == 0) {
            return false;
        }
        return origin.rfind("chrome-extension://", 0) == 0 ||
               origin.rfind("moz-extension://", 0) == 0 ||
               origin.rfind("extension://", 0) == 0;
    }

    bool IsAuthorizedHeartbeat(const std::string& rawHttpReq) {
        if (!IsOriginAllowedForExtension(rawHttpReq)) return false;

        std::string expected;
        {
            std::lock_guard lk(tokMu_);
            expected = heartbeatToken_;
        }
        // Fail-closed: never accept unauthenticated heartbeats if token is missing
        if (expected.empty()) return false;

        std::string supplied = ExtractHeaderValue(rawHttpReq, "x-qayd-token");
        if (!supplied.empty() && crypto::ConstantTimeEquals(supplied, expected)) return true;

        std::string qTok = ExtractQueryParam(rawHttpReq, "t");
        if (!qTok.empty() && crypto::ConstantTimeEquals(qTok, expected)) return true;

        return false;
    }

    void UpdateConfig(const model::ShieldConfig& cfg) {
        std::unique_lock lk(mu_);
        cfg_ = cfg;
    }

    bool Start(uint16_t port = 48721) {
        if (running_.exchange(true)) return true;
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);

        listenSock_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listenSock_ == INVALID_SOCKET) {
            running_ = false;
            return false;
        }
        int reuse = 1;
        setsockopt(listenSock_, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

        if (bind(listenSock_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR ||
            listen(listenSock_, 16) == SOCKET_ERROR) {
            closesocket(listenSock_);
            listenSock_ = INVALID_SOCKET;
            running_ = false;
            return false;
        }

        worker_ = std::thread(&LocalRulesServer::AcceptLoop, this);
        return true;
    }

    void Stop() {
        if (!running_.exchange(false)) return;
        if (listenSock_ != INVALID_SOCKET) {
            closesocket(listenSock_);
            listenSock_ = INVALID_SOCKET;
        }
        if (worker_.joinable()) worker_.join();
    }

    bool IsRunning() const { return running_.load(); }

    uint64_t GetLastHeartbeatAgeMs() const {
        uint64_t last = lastHeartbeatTickMs_.load();
        if (last == 0) return UINT64_MAX;
        uint64_t now = GetTickCount64();
        return (now >= last) ? (now - last) : 0;
    }

    std::map<std::string, uint64_t> GetBrowserHeartbeatAgesMs() {
        std::map<std::string, uint64_t> out;
        uint64_t now = GetTickCount64();
        std::lock_guard lk(hbMu_);
        for (const auto& [k, tick] : lastHeartbeatByBrowser_) {
            if (tick == 0) continue;
            out[k] = (now >= tick) ? (now - tick) : 0;
        }
        return out;
    }

private:
    std::atomic<bool> running_{ false };
    std::atomic<uint64_t> lastHeartbeatTickMs_{ 0 };
    std::mutex hbMu_;
    std::map<std::string, uint64_t> lastHeartbeatByBrowser_;
    SOCKET listenSock_ = INVALID_SOCKET;
    std::thread worker_;
    std::shared_mutex mu_;
    std::mutex tokMu_;
    std::string heartbeatToken_;
    model::ShieldConfig cfg_;
    EventCallback onEvent_;
    HeartbeatCallback onHeartbeat_;

    void RecordHeartbeat(const std::string& rawHttpReq) {
        uint64_t now = GetTickCount64();
        lastHeartbeatTickMs_.store(now);
        std::string br = ExtractHeaderValue(rawHttpReq, "x-qayd-browser");
        if (br.empty()) br = ExtractQueryParam(rawHttpReq, "browser");
        std::string key = NormalizeBrowserKey(br);
        {
            std::lock_guard lk(hbMu_);
            lastHeartbeatByBrowser_[key] = now;
        }
        if (onHeartbeat_) onHeartbeat_(key);
    }

    std::string BuildRulesJson() {
        std::shared_lock lk(mu_);
        json::Object obj;
        obj["enabled"] = cfg_.protectionEnabled;
        obj["youtubeSafeSearch"] = cfg_.enforceYouTubeSafeSearch;
        obj["safeSearch"] = cfg_.enforceSafeSearch;
        obj["blockYouTubeShorts"] = cfg_.blockYouTubeShorts;
        obj["blockInstagramReels"] = cfg_.blockInstagramReels;
        obj["blockTikTok"] = cfg_.blockTikTok;
        obj["blockImageVideoSearch"] = cfg_.blockImageVideoSearch;
        obj["blockWhatsAppChannels"] = cfg_.blockWhatsAppChannels;
        obj["blockTelegramSearch"] = cfg_.blockTelegramSearch;
        obj["showBlockScreen"] = cfg_.showBlockScreen;
        obj["motivationalMessage"] = cfg_.motivationalMessage;

        json::Array bd;
        for (const auto& d : cfg_.blockedDomains) bd.emplace_back(d);
        obj["blockedDomains"] = json::Value(std::move(bd));

        json::Array gk;
        for (const auto& k : cfg_.globalKeywords) gk.emplace_back(k);
        obj["globalKeywords"] = json::Value(std::move(gk));

        json::Array de;
        for (const auto& ex : cfg_.domainExceptions) {
            json::Object o;
            o["domain"] = ex.domain;
            o["mode"] = (ex.mode == model::ExceptionMode::ExemptAllKeywords)
                            ? "exempt_all_keywords"
                            : "exempt_keywords";
            json::Array kws;
            for (const auto& k : ex.keywords) kws.emplace_back(k);
            o["keywords"] = json::Value(std::move(kws));
            de.emplace_back(std::move(o));
        }
        obj["domainExceptions"] = json::Value(std::move(de));

        return json::Dump(json::Value(std::move(obj)), 0);
    }

    void HandleClient(SOCKET s) {
        DWORD timeout = 2000;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
        char buf[4096];
        int n = recv(s, buf, sizeof(buf) - 1, 0);
        if (n <= 0) {
            closesocket(s);
            return;
        }
        buf[n] = '\0';
        std::string req(buf, static_cast<size_t>(n));

        std::string body = "{}";
        std::string statusLine = "HTTP/1.1 200 OK";
        if (req.rfind("GET /api/v1/extension/rules", 0) == 0) {
            if (req.find("hb=1") != std::string::npos && IsAuthorizedHeartbeat(req)) {
                RecordHeartbeat(req);
            }
            body = BuildRulesJson();
        } else if (req.rfind("POST /api/v1/extension/heartbeat", 0) == 0) {
            if (!IsAuthorizedHeartbeat(req)) {
                statusLine = "HTTP/1.1 403 Forbidden";
                body = "{\"ok\":false,\"error\":\"Invalid extension token\"}";
            } else {
                RecordHeartbeat(req);
                body = "{\"ok\":true}";
            }
        } else if (req.rfind("GET /api/v1/extension/status", 0) == 0) {
            uint64_t age = GetLastHeartbeatAgeMs();
            bool alive = (age <= 18000ULL);
            body = "{\"alive\":" + std::string(alive ? "true" : "false") +
                   ",\"ageMs\":" + std::to_string(age == UINT64_MAX ? -1LL : static_cast<int64_t>(age)) + "}";
        } else if (req.rfind("POST /api/v1/extension/event", 0) == 0) {
            if (IsAuthorizedHeartbeat(req)) {
                RecordHeartbeat(req);
                size_t bodyPos = req.find("\r\n\r\n");
                if (bodyPos != std::string::npos && onEvent_) {
                    json::Value ev;
                    if (json::Parse(req.substr(bodyPos + 4), ev) && ev.IsObject()) {
                        onEvent_("extension", ev.Get("reason").AsString("blocked"), ev.Get("detail").AsString(ev.Get("url").AsString()));
                    }
                }
                body = "{\"ok\":true}";
            } else {
                statusLine = "HTTP/1.1 403 Forbidden";
                body = "{\"ok\":false,\"error\":\"Invalid extension token\"}";
            }
        } else if (req.rfind("OPTIONS ", 0) == 0) {
            std::string cors =
                "HTTP/1.1 204 No Content\r\n"
                "Access-Control-Allow-Origin: *\r\n"
                "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
                "Access-Control-Allow-Headers: Content-Type, X-Qayd-Token, X-Qayd-Browser, X-Qayd-Ext-Id\r\n"
                "Connection: close\r\n\r\n";
            send(s, cors.data(), static_cast<int>(cors.size()), 0);
            closesocket(s);
            return;
        }

        std::string resp =
            statusLine + "\r\n"
            "Content-Type: application/json; charset=utf-8\r\n"
            "Access-Control-Allow-Origin: *\r\n"
            "Cache-Control: no-store\r\n"
            "Content-Length: " + std::to_string(body.size()) + "\r\n"
            "Connection: close\r\n\r\n" + body;

        send(s, resp.data(), static_cast<int>(resp.size()), 0);
        closesocket(s);
    }

    void AcceptLoop() {
        while (running_) {
            SOCKET c = accept(listenSock_, nullptr, nullptr);
            if (c == INVALID_SOCKET) continue;
            std::thread(&LocalRulesServer::HandleClient, this, c).detach();
        }
    }
};

} // namespace qayd::http
