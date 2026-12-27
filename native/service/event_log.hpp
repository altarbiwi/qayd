#pragma once

#include "../common/json_lite.hpp"

#include <chrono>
#include <cstdint>
#include <deque>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>

namespace qayd::events {

struct BlockEvent {
    uint64_t epochSec = 0;
    std::string source; // "dns", "extension", "agent", "tamper"
    std::string reason;
    std::string detail;
};

class EventLog {
public:
    static constexpr size_t kMaxEvents = 120;
    static constexpr wchar_t kPath[] = L"C:\\ProgramData\\Qayd\\events.json";

    void Load() {
        std::lock_guard lk(mu_);
        events_.clear();
        std::ifstream ifs(kPath, std::ios::binary);
        if (!ifs.is_open()) return;
        std::ostringstream oss;
        oss << ifs.rdbuf();
        json::Value doc;
        if (!json::Parse(oss.str(), doc) || !doc.IsArray()) return;
        for (const auto& item : doc.AsArray()) {
            if (!item.IsObject()) continue;
            BlockEvent ev;
            ev.epochSec = static_cast<uint64_t>(item.Get("epochSec").AsInt(0));
            ev.source = item.Get("source").AsString();
            ev.reason = item.Get("reason").AsString();
            ev.detail = item.Get("detail").AsString();
            events_.push_back(std::move(ev));
        }
    }

    void Record(const std::string& source, const std::string& reason, const std::string& detail) {
        std::lock_guard lk(mu_);
        BlockEvent ev;
        ev.epochSec = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
        ev.source = source;
        ev.reason = reason;
        ev.detail = detail.size() > 140 ? detail.substr(0, 140) : detail;
        events_.push_front(std::move(ev));
        while (events_.size() > kMaxEvents) events_.pop_back();
        SaveLocked();
    }

    json::Array GetRecentJson(size_t maxCount = 50) {
        std::lock_guard lk(mu_);
        json::Array arr;
        size_t i = 0;
        for (const auto& ev : events_) {
            if (i++ >= maxCount) break;
            json::Object o;
            o["epochSec"] = static_cast<int64_t>(ev.epochSec);
            o["source"] = ev.source;
            o["reason"] = ev.reason;
            o["detail"] = ev.detail;
            arr.emplace_back(std::move(o));
        }
        return arr;
    }

    size_t Count() {
        std::lock_guard lk(mu_);
        return events_.size();
    }

private:
    std::mutex mu_;
    std::deque<BlockEvent> events_;

    void SaveLocked() {
        json::Array arr;
        for (const auto& ev : events_) {
            json::Object o;
            o["epochSec"] = static_cast<int64_t>(ev.epochSec);
            o["source"] = ev.source;
            o["reason"] = ev.reason;
            o["detail"] = ev.detail;
            arr.emplace_back(std::move(o));
        }
        std::ofstream ofs(kPath, std::ios::binary | std::ios::trunc);
        if (ofs.is_open()) {
            ofs << json::Dump(json::Value(std::move(arr)), 0);
        }
    }
};

} // namespace qayd::events
