#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <security.h>
#include <schnlsp.h>

#include "../common/win_crypto.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace qayd::smtp {

struct EmailRequest {
    std::string smtpHost;
    uint16_t smtpPort = 587;
    std::string username;
    std::string password;
    bool useTls = true;
    std::string fromEmail;
    std::string toEmail;
    std::string subjectUtf8;
    std::string bodyUtf8;
};

struct SendResult {
    bool success = false;
    std::string error;
};

class TlsSocket {
public:
    ~TlsSocket() { Close(); }

    bool ConnectTcp(const std::string& host, uint16_t port) {
        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* res = nullptr;
        std::string portStr = std::to_string(port);
        if (getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res) != 0 || !res) {
            return false;
        }
        for (addrinfo* p = res; p != nullptr; p = p->ai_next) {
            SOCKET s = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
            if (s == INVALID_SOCKET) continue;
            DWORD timeout = 10000;
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
            setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
            if (connect(s, p->ai_addr, static_cast<int>(p->ai_addrlen)) == 0) {
                sock_ = s;
                break;
            }
            closesocket(s);
        }
        freeaddrinfo(res);
        return sock_ != INVALID_SOCKET;
    }

    bool UpgradeToTls(const std::string& targetHost) {
        SCHANNEL_CRED cred{};
        cred.dwVersion = SCHANNEL_CRED_VERSION;
        cred.dwFlags = SCH_CRED_NO_DEFAULT_CREDS | SCH_USE_STRONG_CRYPTO;

        TimeStamp ts{};
        if (AcquireCredentialsHandleA(nullptr, const_cast<LPSTR>(UNISP_NAME_A), SECPKG_CRED_OUTBOUND,
                                      nullptr, &cred, nullptr, nullptr, &hCred_, &ts) != SEC_E_OK) {
            return false;
        }
        hasCred_ = true;

        std::vector<char> hostBuf(targetHost.begin(), targetHost.end());
        hostBuf.push_back('\0');

        SecBuffer outBuf{ 0, SECBUFFER_TOKEN, nullptr };
        SecBufferDesc outDesc{ SECBUFFER_VERSION, 1, &outBuf };
        DWORD outFlags = 0;

        SECURITY_STATUS sc = InitializeSecurityContextA(
            &hCred_, nullptr, hostBuf.data(),
            ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY |
                ISC_RET_EXTENDED_ERROR | ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM,
            0, 0, nullptr, 0, &hCtxt_, &outDesc, &outFlags, &ts);

        if (sc != SEC_I_CONTINUE_NEEDED) {
            return false;
        }
        hasCtxt_ = true;

        if (outBuf.cbBuffer > 0 && outBuf.pvBuffer) {
            bool sent = SendRaw(reinterpret_cast<const char*>(outBuf.pvBuffer), outBuf.cbBuffer);
            FreeContextBuffer(outBuf.pvBuffer);
            if (!sent) return false;
        }

        std::vector<uint8_t> inAccum;
        bool skipRecv = false;
        while (sc == SEC_I_CONTINUE_NEEDED || sc == SEC_E_INCOMPLETE_MESSAGE ||
               sc == SEC_I_INCOMPLETE_CREDENTIALS) {
            if (!skipRecv) {
                uint8_t tmp[8192];
                int n = recv(sock_, reinterpret_cast<char*>(tmp), sizeof(tmp), 0);
                if (n <= 0) return false;
                inAccum.insert(inAccum.end(), tmp, tmp + n);
            }
            skipRecv = false;

            SecBuffer inBufs[2]{
                { static_cast<ULONG>(inAccum.size()), SECBUFFER_TOKEN, inAccum.data() },
                { 0, SECBUFFER_EMPTY, nullptr }
            };
            SecBufferDesc inDesc{ SECBUFFER_VERSION, 2, inBufs };

            SecBuffer outBuf2{ 0, SECBUFFER_TOKEN, nullptr };
            SecBufferDesc outDesc2{ SECBUFFER_VERSION, 1, &outBuf2 };

            sc = InitializeSecurityContextA(
                &hCred_, &hCtxt_, hostBuf.data(),
                ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY |
                    ISC_RET_EXTENDED_ERROR | ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM,
                0, 0, &inDesc, 0, &hCtxt_, &outDesc2, &outFlags, &ts);

            if (sc == SEC_E_INCOMPLETE_MESSAGE) {
                continue;
            }
            if (outBuf2.cbBuffer > 0 && outBuf2.pvBuffer) {
                bool sent = SendRaw(reinterpret_cast<const char*>(outBuf2.pvBuffer), outBuf2.cbBuffer);
                FreeContextBuffer(outBuf2.pvBuffer);
                if (!sent) return false;
            }
            if (inBufs[1].BufferType == SECBUFFER_EXTRA && inBufs[1].cbBuffer > 0) {
                size_t extra = inBufs[1].cbBuffer;
                std::memmove(inAccum.data(), inAccum.data() + inAccum.size() - extra, extra);
                inAccum.resize(extra);
            } else {
                inAccum.clear();
            }
            if (sc == SEC_E_OK) {
                if (!inAccum.empty()) extraEncrypted_ = std::move(inAccum);
                break;
            }
            if (sc == SEC_I_INCOMPLETE_CREDENTIALS) {
                // Server requested an optional client certificate; retry without one immediately
                skipRecv = true;
                continue;
            }
            if (sc != SEC_I_CONTINUE_NEEDED) {
                return false;
            }
        }

        if (QueryContextAttributesA(&hCtxt_, SECPKG_ATTR_STREAM_SIZES, &sizes_) != SEC_E_OK) {
            return false;
        }
        tlsActive_ = true;
        return true;
    }

    bool SendLine(const std::string& line) {
        std::string data = line + "\r\n";
        return SendAll(data.data(), data.size());
    }

    bool SendAll(const char* data, size_t len) {
        if (!tlsActive_) return SendRaw(data, len);

        size_t offset = 0;
        while (offset < len) {
            size_t chunk = std::min(len - offset, static_cast<size_t>(sizes_.cbMaximumMessage));
            std::vector<uint8_t> msg(sizes_.cbHeader + chunk + sizes_.cbTrailer);
            std::memcpy(msg.data() + sizes_.cbHeader, data + offset, chunk);

            SecBuffer bufs[4]{
                { sizes_.cbHeader, SECBUFFER_STREAM_HEADER, msg.data() },
                { static_cast<ULONG>(chunk), SECBUFFER_DATA, msg.data() + sizes_.cbHeader },
                { sizes_.cbTrailer, SECBUFFER_STREAM_TRAILER, msg.data() + sizes_.cbHeader + chunk },
                { 0, SECBUFFER_EMPTY, nullptr }
            };
            SecBufferDesc desc{ SECBUFFER_VERSION, 4, bufs };
            if (EncryptMessage(&hCtxt_, 0, &desc, 0) != SEC_E_OK) return false;

            size_t total = bufs[0].cbBuffer + bufs[1].cbBuffer + bufs[2].cbBuffer;
            if (!SendRaw(reinterpret_cast<const char*>(msg.data()), total)) return false;
            offset += chunk;
        }
        return true;
    }

    bool ReadLine(std::string& outLine) {
        outLine.clear();
        while (true) {
            size_t pos = plainAccum_.find('\n');
            if (pos != std::string::npos) {
                outLine = plainAccum_.substr(0, pos + 1);
                plainAccum_.erase(0, pos + 1);
                while (!outLine.empty() && (outLine.back() == '\n' || outLine.back() == '\r')) {
                    outLine.pop_back();
                }
                return true;
            }
            if (!ReadMorePlain()) return false;
        }
    }

    bool ReadSmtpResponse(int& outCode, std::string& outText) {
        outCode = 0;
        outText.clear();
        std::string line;
        while (ReadLine(line)) {
            outText += line + "\n";
            if (line.size() >= 3 && std::isdigit(static_cast<unsigned char>(line[0])) &&
                std::isdigit(static_cast<unsigned char>(line[1])) &&
                std::isdigit(static_cast<unsigned char>(line[2]))) {
                outCode = std::stoi(line.substr(0, 3));
                if (line.size() == 3 || line[3] == ' ') return true;
            } else {
                return false;
            }
        }
        return false;
    }

    void Close() {
        if (hasCtxt_) {
            DeleteSecurityContext(&hCtxt_);
            hasCtxt_ = false;
        }
        if (hasCred_) {
            FreeCredentialsHandle(&hCred_);
            hasCred_ = false;
        }
        if (sock_ != INVALID_SOCKET) {
            closesocket(sock_);
            sock_ = INVALID_SOCKET;
        }
        tlsActive_ = false;
    }

private:
    SOCKET sock_ = INVALID_SOCKET;
    bool tlsActive_ = false;
    bool hasCred_ = false;
    bool hasCtxt_ = false;
    CredHandle hCred_{};
    CtxtHandle hCtxt_{};
    SecPkgContext_StreamSizes sizes_{};
    std::vector<uint8_t> extraEncrypted_;
    std::string plainAccum_;

    bool SendRaw(const char* buf, size_t len) {
        size_t sentTotal = 0;
        while (sentTotal < len) {
            int n = send(sock_, buf + sentTotal, static_cast<int>(len - sentTotal), 0);
            if (n <= 0) return false;
            sentTotal += static_cast<size_t>(n);
        }
        return true;
    }

    bool ReadMorePlain() {
        if (!tlsActive_) {
            char buf[4096];
            int n = recv(sock_, buf, sizeof(buf), 0);
            if (n <= 0) return false;
            plainAccum_.append(buf, static_cast<size_t>(n));
            return true;
        }

        while (true) {
            if (!extraEncrypted_.empty()) {
                SecBuffer bufs[4]{
                    { static_cast<ULONG>(extraEncrypted_.size()), SECBUFFER_DATA, extraEncrypted_.data() },
                    { 0, SECBUFFER_EMPTY, nullptr },
                    { 0, SECBUFFER_EMPTY, nullptr },
                    { 0, SECBUFFER_EMPTY, nullptr }
                };
                SecBufferDesc desc{ SECBUFFER_VERSION, 4, bufs };
                SECURITY_STATUS sc = DecryptMessage(&hCtxt_, &desc, 0, nullptr);
                if (sc == SEC_E_OK) {
                    bool gotData = false;
                    std::vector<uint8_t> nextExtra;
                    for (int i = 0; i < 4; ++i) {
                        if (bufs[i].BufferType == SECBUFFER_DATA && bufs[i].cbBuffer > 0) {
                            plainAccum_.append(reinterpret_cast<const char*>(bufs[i].pvBuffer), bufs[i].cbBuffer);
                            gotData = true;
                        } else if (bufs[i].BufferType == SECBUFFER_EXTRA && bufs[i].cbBuffer > 0) {
                            const uint8_t* p = reinterpret_cast<const uint8_t*>(bufs[i].pvBuffer);
                            nextExtra.assign(p, p + bufs[i].cbBuffer);
                        }
                    }
                    extraEncrypted_ = std::move(nextExtra);
                    if (gotData) return true;
                } else if (sc != SEC_E_INCOMPLETE_MESSAGE) {
                    return false;
                }
            }

            uint8_t tmp[4096];
            int n = recv(sock_, reinterpret_cast<char*>(tmp), sizeof(tmp), 0);
            if (n <= 0) return false;
            extraEncrypted_.insert(extraEncrypted_.end(), tmp, tmp + n);
        }
    }
};

inline std::string Base64Text(const std::string& s) {
    std::vector<uint8_t> bytes(s.begin(), s.end());
    return crypto::Base64Encode(bytes);
}

inline SendResult SendEmail(const EmailRequest& req) {
    SendResult res;
    if (req.smtpHost.empty() || req.toEmail.empty()) {
        res.error = "Missing SMTP host or recipient email.";
        return res;
    }

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        res.error = "WSAStartup failed.";
        return res;
    }

    TlsSocket sock;
    if (!sock.ConnectTcp(req.smtpHost, req.smtpPort)) {
        WSACleanup();
        res.error = "Failed to connect to SMTP server.";
        return res;
    }

    int code = 0;
    std::string text;
    if (req.useTls && req.smtpPort == 465) {
        if (!sock.UpgradeToTls(req.smtpHost)) {
            WSACleanup();
            res.error = "TLS handshake failed on port 465.";
            return res;
        }
    }

    if (!sock.ReadSmtpResponse(code, text) || code != 220) {
        WSACleanup();
        res.error = "SMTP greeting error: " + text;
        return res;
    }

    char hostName[128] = "localhost";
    gethostname(hostName, sizeof(hostName) - 1);
    std::string ehloCmd = std::string("EHLO ") + hostName;

    if (!sock.SendLine(ehloCmd) || !sock.ReadSmtpResponse(code, text) || code != 250) {
        WSACleanup();
        res.error = "EHLO failed: " + text;
        return res;
    }

    if (req.useTls && req.smtpPort != 465) {
        if (!sock.SendLine("STARTTLS") || !sock.ReadSmtpResponse(code, text) || code != 220) {
            WSACleanup();
            res.error = "STARTTLS rejected: " + text;
            return res;
        }
        if (!sock.UpgradeToTls(req.smtpHost)) {
            WSACleanup();
            res.error = "TLS upgrade failed after STARTTLS.";
            return res;
        }
        if (!sock.SendLine(ehloCmd) || !sock.ReadSmtpResponse(code, text) || code != 250) {
            WSACleanup();
            res.error = "EHLO after STARTTLS failed: " + text;
            return res;
        }
    }

    if (!req.username.empty()) {
        // Strip spaces, tabs, newlines, and invisible bidi/NBSP characters copied from RTL pages
        std::string cleanPassword = req.password;
        cleanPassword.erase(std::remove_if(cleanPassword.begin(), cleanPassword.end(),
                                           [](unsigned char c) { return c <= 0x20 || c == 0x7F; }),
                            cleanPassword.end());

        std::string cleanUser = req.username;
        cleanUser.erase(std::remove_if(cleanUser.begin(), cleanUser.end(),
                                       [](unsigned char c) { return c <= 0x20 || c == 0x7F; }),
                        cleanUser.end());

        // Use AUTH PLAIN (RFC 4616) first — matches Gmail / modern SMTP clients
        std::string plainSasl;
        plainSasl.push_back('\0');
        plainSasl += cleanUser;
        plainSasl.push_back('\0');
        plainSasl += cleanPassword;

        bool authed = false;
        if (sock.SendLine("AUTH PLAIN " + Base64Text(plainSasl)) && sock.ReadSmtpResponse(code, text)) {
            if (code == 235) {
                authed = true;
            } else if (code == 504 || code == 500 || code == 502) {
                // Server doesn't support AUTH PLAIN; fall back to AUTH LOGIN
                if (!sock.SendLine("AUTH LOGIN") || !sock.ReadSmtpResponse(code, text) || code != 334) {
                    WSACleanup();
                    res.error = "AUTH LOGIN rejected: " + text;
                    return res;
                }
                if (!sock.SendLine(Base64Text(cleanUser)) || !sock.ReadSmtpResponse(code, text) || code != 334) {
                    WSACleanup();
                    res.error = "SMTP username rejected: " + text;
                    return res;
                }
                if (sock.SendLine(Base64Text(cleanPassword)) && sock.ReadSmtpResponse(code, text) && code == 235) {
                    authed = true;
                }
            }
        }
        if (!authed) {
            WSACleanup();
            res.error = "SMTP authentication failed: " + text;
            return res;
        }
    }

    std::string sender = req.fromEmail.empty() ? req.username : req.fromEmail;
    if (!sock.SendLine("MAIL FROM:<" + sender + ">") || !sock.ReadSmtpResponse(code, text) || code != 250) {
        WSACleanup();
        res.error = "MAIL FROM failed: " + text;
        return res;
    }
    if (!sock.SendLine("RCPT TO:<" + req.toEmail + ">") || !sock.ReadSmtpResponse(code, text) ||
        (code != 250 && code != 251)) {
        WSACleanup();
        res.error = "RCPT TO failed: " + text;
        return res;
    }
    if (!sock.SendLine("DATA") || !sock.ReadSmtpResponse(code, text) || code != 354) {
        WSACleanup();
        res.error = "DATA failed: " + text;
        return res;
    }

    std::string mime =
        "From: Qayd Accountability <" + sender + ">\r\n"
        "To: <" + req.toEmail + ">\r\n"
        "Subject: =?UTF-8?B?" + Base64Text(req.subjectUtf8) + "?=\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=UTF-8\r\n"
        "Content-Transfer-Encoding: base64\r\n\r\n" +
        Base64Text(req.bodyUtf8) + "\r\n.\r\n";

    if (!sock.SendAll(mime.data(), mime.size()) || !sock.ReadSmtpResponse(code, text) || code != 250) {
        WSACleanup();
        res.error = "Message body rejected: " + text;
        return res;
    }

    sock.SendLine("QUIT");
    sock.Close();
    WSACleanup();
    res.success = true;
    return res;
}

} // namespace qayd::smtp
