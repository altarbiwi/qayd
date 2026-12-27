#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <winhttp.h>

#include "../common/config_model.hpp"

#include <fstream>
#include <sstream>
#include <string>
#include <unordered_set>

namespace qayd::blocklist {

struct UpdateResult {
    bool ok = false;
    size_t domainCount = 0;
    std::string error;
};

// Downloads StevenBlack's open-source adult hosts list over HTTPS (WinHTTP, zero external deps)
// and atomically writes normalized domains into targetPath.
inline UpdateResult UpdateAdultBlocklist(const std::wstring& targetPath) {
    UpdateResult res;

    HINTERNET hSession = WinHttpOpen(L"QaydBlocklistUpdater/2.0",
                                     WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                     WINHTTP_NO_PROXY_NAME,
                                     WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        res.error = "WinHttpOpen failed";
        return res;
    }

    WinHttpSetTimeouts(hSession, 10000, 10000, 15000, 30000);

    HINTERNET hConnect = WinHttpConnect(hSession, L"raw.githubusercontent.com",
                                        INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!hConnect) {
        WinHttpCloseHandle(hSession);
        res.error = "Failed to connect to GitHub raw host";
        return res;
    }

    HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"GET",
                                            L"/StevenBlack/hosts/master/alternates/porn/hosts",
                                            nullptr, WINHTTP_NO_REFERER,
                                            WINHTTP_DEFAULT_ACCEPT_TYPES,
                                            WINHTTP_FLAG_SECURE);
    if (!hRequest) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        res.error = "Failed to open HTTPS request";
        return res;
    }

    std::string raw;
    bool ok = WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                 WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
              WinHttpReceiveResponse(hRequest, nullptr);
    if (ok) {
        DWORD statusCode = 0;
        DWORD statusSize = sizeof(statusCode);
        WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &statusSize, WINHTTP_NO_HEADER_INDEX);
        if (statusCode != 200) {
            ok = false;
            res.error = "HTTP status " + std::to_string(statusCode);
        }
    } else {
        res.error = "HTTPS request failed (check internet connection)";
    }

    if (ok) {
        DWORD avail = 0;
        while (WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0) {
            std::string chunk(avail, '\0');
            DWORD read = 0;
            if (!WinHttpReadData(hRequest, chunk.data(), avail, &read) || read == 0) break;
            chunk.resize(read);
            raw += chunk;
            if (raw.size() > 25 * 1024 * 1024) break; // safety cap 25 MB
        }
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);

    if (!ok || raw.size() < 1000) {
        if (res.error.empty()) res.error = "Downloaded list was empty or incomplete";
        return res;
    }

    std::unordered_set<std::string> domains;
    domains.reserve(80000);

    std::istringstream iss(raw);
    std::string line;
    while (std::getline(iss, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        // Strip inline comments
        size_t hash = line.find('#');
        if (hash != std::string::npos) line.resize(hash);
        while (!line.empty() && (line.back() == ' ' || line.back() == '\t')) line.pop_back();

        if (line.rfind("0.0.0.0 ", 0) == 0 || line.rfind("127.0.0.1 ", 0) == 0) {
            size_t sp = line.find_first_of(" \t");
            std::string dom = (sp != std::string::npos) ? line.substr(sp + 1) : "";
            while (!dom.empty() && (dom.front() == ' ' || dom.front() == '\t')) dom.erase(dom.begin());
            dom = model::NormalizeHost(dom);
            if (!dom.empty() && dom != "localhost" && dom != "0.0.0.0" && dom.find('.') != std::string::npos) {
                domains.insert(std::move(dom));
            }
        }
    }

    if (domains.size() < 500) {
        res.error = "Parsed domain list too small";
        return res;
    }

    std::wstring tmpPath = targetPath + L".tmp";
    {
        std::ofstream ofs(tmpPath.c_str(), std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) {
            res.error = "Cannot write blocklist file";
            return res;
        }
        ofs << "# Qayd Adult Blocklist (Source: StevenBlack/hosts alternates/porn - MIT)\n";
        for (const auto& d : domains) {
            ofs << d << "\n";
        }
        ofs.flush();
    }

    if (!MoveFileExW(tmpPath.c_str(), targetPath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        res.error = "Failed to replace blocklist file";
        return res;
    }

    res.ok = true;
    res.domainCount = domains.size();
    return res;
}

} // namespace qayd::blocklist
