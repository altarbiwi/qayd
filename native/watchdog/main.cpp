#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <wtsapi32.h>
#include <userenv.h>
#include <tlhelp32.h>

#include "../common/acl_guard.hpp"

#include <atomic>
#include <filesystem>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

constexpr wchar_t kGuardServiceName[] = L"QaydGuard";
constexpr wchar_t kCoreServiceName[] = L"QaydService";
constexpr wchar_t kInstallDir[] = L"C:\\Program Files\\Qayd";
constexpr wchar_t kUninstallFlag[] = L"C:\\ProgramData\\Qayd\\uninstall_authorized.flag";

SERVICE_STATUS_HANDLE g_statusHandle = nullptr;
SERVICE_STATUS g_serviceStatus{};
HANDLE g_stopEvent = nullptr;
std::atomic<bool> g_allowStop{ false };

bool IsUninstallAuthorized() {
    return fs::exists(kUninstallFlag);
}

bool IsProcessRunningInSession(const wchar_t* exeName, DWORD sessionId) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;

    bool found = false;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, exeName) == 0) {
                DWORD procSess = 0;
                if (ProcessIdToSessionId(pe.th32ProcessID, &procSess) && procSess == sessionId) {
                    found = true;
                    break;
                }
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

void EnsureAgentInActiveSessions() {
    fs::path agentPath = fs::path(kInstallDir) / L"QaydAgent.exe";
    if (!fs::exists(agentPath)) return;

    PWTS_SESSION_INFOW sessions = nullptr;
    DWORD count = 0;
    if (!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &sessions, &count)) {
        return;
    }

    for (DWORD i = 0; i < count; ++i) {
        if (sessions[i].State != WTSActive) continue;
        DWORD sid = sessions[i].SessionId;
        if (IsProcessRunningInSession(L"QaydAgent.exe", sid)) continue;

        HANDLE hUserToken = nullptr;
        if (!WTSQueryUserToken(sid, &hUserToken)) continue;

        HANDLE hDupToken = nullptr;
        if (DuplicateTokenEx(hUserToken, MAXIMUM_ALLOWED, nullptr,
                             SecurityIdentification, TokenPrimary, &hDupToken)) {
            LPVOID env = nullptr;
            CreateEnvironmentBlock(&env, hDupToken, FALSE);

            STARTUPINFOW si{};
            si.cb = sizeof(si);
            si.lpDesktop = const_cast<LPWSTR>(L"winsta0\\default");
            PROCESS_INFORMATION pi{};

            std::wstring cmd = L"\"" + agentPath.wstring() + L"\"";
            if (CreateProcessAsUserW(
                    hDupToken,
                    agentPath.c_str(),
                    cmd.data(),
                    nullptr, nullptr, FALSE,
                    CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
                    env,
                    kInstallDir,
                    &si, &pi)) {
                CloseHandle(pi.hProcess);
                CloseHandle(pi.hThread);
            }

            if (env) DestroyEnvironmentBlock(env);
            CloseHandle(hDupToken);
        }
        CloseHandle(hUserToken);
    }

    WTSFreeMemory(sessions);
}

void EnsureCoreServiceRunning() {
    SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!hScm) return;
    SC_HANDLE hSvc = OpenServiceW(hScm, kCoreServiceName, SERVICE_QUERY_STATUS | SERVICE_START);
    if (hSvc) {
        SERVICE_STATUS_PROCESS ssp{};
        DWORD bytes = 0;
        if (QueryServiceStatusEx(hSvc, SC_STATUS_PROCESS_INFO,
                                 reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &bytes)) {
            if (ssp.dwCurrentState == SERVICE_STOPPED) {
                StartServiceW(hSvc, 0, nullptr);
            }
        }
        CloseServiceHandle(hSvc);
    }
    CloseServiceHandle(hScm);
}

void ReportState(DWORD state, DWORD exitCode = NO_ERROR, DWORD waitHint = 0) {
    if (!g_statusHandle) return;
    g_serviceStatus.dwCurrentState = state;
    g_serviceStatus.dwWin32ExitCode = exitCode;
    g_serviceStatus.dwWaitHint = waitHint;
    g_serviceStatus.dwControlsAccepted = g_allowStop.load()
                                             ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN)
                                             : SERVICE_ACCEPT_SHUTDOWN;
    SetServiceStatus(g_statusHandle, &g_serviceStatus);
}

DWORD WINAPI GuardCtrlHandler(DWORD ctrl, DWORD, LPVOID, LPVOID) {
    switch (ctrl) {
        case SERVICE_CONTROL_STOP:
            if (!IsUninstallAuthorized() && !g_allowStop.load()) {
                return ERROR_ACCESS_DENIED;
            }
            g_allowStop = true;
            ReportState(SERVICE_STOP_PENDING, NO_ERROR, 3000);
            if (g_stopEvent) SetEvent(g_stopEvent);
            return NO_ERROR;
        case SERVICE_CONTROL_SHUTDOWN:
            g_allowStop = true;
            ReportState(SERVICE_STOP_PENDING, NO_ERROR, 3000);
            if (g_stopEvent) SetEvent(g_stopEvent);
            return NO_ERROR;
        case SERVICE_CONTROL_INTERROGATE:
            return NO_ERROR;
        default:
            return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

void WINAPI GuardServiceMain(DWORD, LPWSTR*) {
    g_statusHandle = RegisterServiceCtrlHandlerExW(kGuardServiceName, GuardCtrlHandler, nullptr);
    if (!g_statusHandle) return;

    g_serviceStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    ReportState(SERVICE_START_PENDING, NO_ERROR, 3000);

    g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    ReportState(SERVICE_RUNNING);

    qayd::acl::ConfigureServiceRecovery(kGuardServiceName);
    qayd::acl::RegisterSafeBootService(kGuardServiceName);
    if (!IsUninstallAuthorized()) {
        qayd::acl::HardenServiceDacl(kGuardServiceName);
    }

    DWORD tick = 0;
    while (WaitForSingleObject(g_stopEvent, 900) == WAIT_TIMEOUT) {
        if (IsUninstallAuthorized()) {
            g_allowStop = true;
            qayd::acl::UnlockServiceDacl(kGuardServiceName);
            break;
        }
        EnsureCoreServiceRunning();
        EnsureAgentInActiveSessions();

        if ((tick % 12) == 0) {
            qayd::acl::RegisterSafeBootService(kGuardServiceName);
            qayd::acl::HardenServiceDacl(kGuardServiceName);
            qayd::acl::HardenServiceDacl(kCoreServiceName);
        }
        ++tick;
    }

    if (g_stopEvent) CloseHandle(g_stopEvent);
    ReportState(SERVICE_STOPPED);
}

} // namespace

int wmain() {
    SERVICE_TABLE_ENTRYW table[] = {
        { const_cast<LPWSTR>(kGuardServiceName), GuardServiceMain },
        { nullptr, nullptr }
    };
    if (!StartServiceCtrlDispatcherW(table)) {
        return 1;
    }
    return 0;
}
