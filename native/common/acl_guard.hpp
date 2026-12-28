#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <string>
#include <vector>

namespace qayd::acl {

inline bool EnablePrivilege(const wchar_t* privName) {
    HANDLE hToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        return false;
    }
    TOKEN_PRIVILEGES tp{};
    LUID luid{};
    bool ok = LookupPrivilegeValueW(nullptr, privName, &luid);
    if (ok) {
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), nullptr, nullptr) &&
             (GetLastError() == ERROR_SUCCESS);
    }
    CloseHandle(hToken);
    return ok;
}

// Hardens a Windows Service DACL so Administrators cannot stop, pause, delete, or alter permissions.
// Only NT AUTHORITY\SYSTEM gets SERVICE_ALL_ACCESS; BA/IU get read-only status query.
inline bool HardenServiceDacl(const wchar_t* serviceName) {
    SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!hScm) return false;
    SC_HANDLE hSvc = OpenServiceW(hScm, serviceName, WRITE_DAC | READ_CONTROL);
    if (!hSvc) {
        CloseServiceHandle(hScm);
        return false;
    }

    // SDDL:
    // D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY) -> SYSTEM full control
    //   (A;;CCLCSWRPLOCRRC;;;BA)             -> Administrators query/read only (NO STOP, NO DELETE, NO WRITE_DAC)
    //   (A;;CCLCSWRPLOCRRC;;;IU)             -> Interactive Users query/read only
    const wchar_t* sddl = L"D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLOCRRC;;;BA)(A;;CCLCSWRPLOCRRC;;;IU)";
    PSECURITY_DESCRIPTOR pSd = nullptr;
    bool ok = false;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &pSd, nullptr)) {
        ok = SetServiceObjectSecurity(hSvc, DACL_SECURITY_INFORMATION, pSd) != FALSE;
        LocalFree(pSd);
    }
    CloseServiceHandle(hSvc);
    CloseServiceHandle(hScm);
    return ok;
}

// Restores standard Administrators full access on the service (used ONLY during authorized uninstall).
inline bool UnlockServiceDacl(const wchar_t* serviceName) {
    SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!hScm) return false;
    SC_HANDLE hSvc = OpenServiceW(hScm, serviceName, WRITE_DAC | WRITE_OWNER);
    if (!hSvc) {
        CloseServiceHandle(hScm);
        return false;
    }
    const wchar_t* sddl = L"D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)";
    PSECURITY_DESCRIPTOR pSd = nullptr;
    bool ok = false;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &pSd, nullptr)) {
        ok = SetServiceObjectSecurity(hSvc, DACL_SECURITY_INFORMATION, pSd) != FALSE;
        LocalFree(pSd);
    }
    CloseServiceHandle(hSvc);
    CloseServiceHandle(hScm);
    return ok;
}

// Configures immediate restart (0 ms delay) if service crashes or is terminated.
inline bool ConfigureServiceRecovery(const wchar_t* serviceName) {
    SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!hScm) return false;
    SC_HANDLE hSvc = OpenServiceW(hScm, serviceName, SERVICE_CHANGE_CONFIG | SERVICE_START);
    if (!hSvc) {
        CloseServiceHandle(hScm);
        return false;
    }

    SC_ACTION actions[3] = {
        { SC_ACTION_RESTART, 0 },
        { SC_ACTION_RESTART, 0 },
        { SC_ACTION_RESTART, 0 }
    };
    SERVICE_FAILURE_ACTIONSW sfa{};
    sfa.dwResetPeriod = 86400;
    sfa.cActions = 3;
    sfa.lpsaActions = actions;

    bool ok = ChangeServiceConfig2W(hSvc, SERVICE_CONFIG_FAILURE_ACTIONS, &sfa) != FALSE;

    SERVICE_FAILURE_ACTIONS_FLAG flag{};
    flag.fFailureActionsOnNonCrashFailures = TRUE;
    ChangeServiceConfig2W(hSvc, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &flag);

    CloseServiceHandle(hSvc);
    CloseServiceHandle(hScm);
    return ok;
}

// Ensures the service starts even in Windows Safe Mode (Minimal & Network).
inline bool RegisterSafeBootService(const wchar_t* serviceName) {
    const wchar_t* roots[2] = {
        L"SYSTEM\\CurrentControlSet\\Control\\SafeBoot\\Minimal\\",
        L"SYSTEM\\CurrentControlSet\\Control\\SafeBoot\\Network\\"
    };
    bool allOk = true;
    for (const wchar_t* root : roots) {
        std::wstring subkey = std::wstring(root) + serviceName;
        HKEY hKey = nullptr;
        LONG rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, subkey.c_str(), 0, nullptr,
                                  REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, nullptr, &hKey, nullptr);
        if (rc == ERROR_SUCCESS) {
            const wchar_t* val = L"Service";
            RegSetValueExW(hKey, nullptr, 0, REG_SZ,
                           reinterpret_cast<const BYTE*>(val),
                           static_cast<DWORD>((wcslen(val) + 1) * sizeof(wchar_t)));
            RegCloseKey(hKey);
        } else {
            allOk = false;
        }
    }
    return allOk;
}

inline void UnregisterSafeBootService(const wchar_t* serviceName) {
    const wchar_t* roots[2] = {
        L"SYSTEM\\CurrentControlSet\\Control\\SafeBoot\\Minimal\\",
        L"SYSTEM\\CurrentControlSet\\Control\\SafeBoot\\Network\\"
    };
    for (const wchar_t* root : roots) {
        std::wstring subkey = std::wstring(root) + serviceName;
        RegDeleteKeyW(HKEY_LOCAL_MACHINE, subkey.c_str());
    }
}

// Locks HKLM\SYSTEM\CurrentControlSet\Services\<name> so Administrators cannot set Start=4 or alter ImagePath.
inline bool HardenServiceRegistryKey(const wchar_t* serviceName) {
    EnablePrivilege(L"SeTakeOwnershipPrivilege");
    std::wstring keyPath = std::wstring(L"MACHINE\\SYSTEM\\CurrentControlSet\\Services\\") + serviceName;
    const wchar_t* sddl = L"O:SYD:P(A;OICI;KA;;;SY)(A;OICI;KR;;;BA)(A;OICI;KR;;;IU)";
    PSECURITY_DESCRIPTOR pSd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &pSd, nullptr)) return false;
    PSID ownerSid = nullptr; BOOL def1 = FALSE; PACL dacl = nullptr; BOOL present = FALSE; BOOL def2 = FALSE;
    GetSecurityDescriptorOwner(pSd, &ownerSid, &def1);
    GetSecurityDescriptorDacl(pSd, &present, &dacl, &def2);
    DWORD rc = SetNamedSecurityInfoW(
        const_cast<LPWSTR>(keyPath.c_str()),
        SE_REGISTRY_KEY,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        ownerSid, nullptr, dacl, nullptr);
    LocalFree(pSd);
    return rc == ERROR_SUCCESS;
}

inline bool UnlockServiceRegistryKey(const wchar_t* serviceName) {
    EnablePrivilege(L"SeTakeOwnershipPrivilege");
    std::wstring keyPath = std::wstring(L"MACHINE\\SYSTEM\\CurrentControlSet\\Services\\") + serviceName;
    const wchar_t* sddl = L"O:BAD:P(A;OICI;KA;;;SY)(A;OICI;KA;;;BA)(A;OICI;KR;;;IU)";
    PSECURITY_DESCRIPTOR pSd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &pSd, nullptr)) return false;
    PSID ownerSid = nullptr; BOOL def1 = FALSE; PACL dacl = nullptr; BOOL present = FALSE; BOOL def2 = FALSE;
    GetSecurityDescriptorOwner(pSd, &ownerSid, &def1);
    GetSecurityDescriptorDacl(pSd, &present, &dacl, &def2);
    DWORD rc = SetNamedSecurityInfoW(
        const_cast<LPWSTR>(keyPath.c_str()),
        SE_REGISTRY_KEY,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        ownerSid, nullptr, dacl, nullptr);
    LocalFree(pSd);
    return rc == ERROR_SUCCESS;
}

// Locks an NTFS file or directory so only SYSTEM has full control; Administrators get Read & Execute only.
inline bool LockNtfsPath(const wchar_t* path, bool allowUsersRead = true) {
    EnablePrivilege(L"SeTakeOwnershipPrivilege");
    EnablePrivilege(L"SeSecurityPrivilege");

    const wchar_t* sddl = allowUsersRead
        ? L"O:SYD:P(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BA)(A;OICI;0x1200a9;;;BU)"
        : L"O:SYD:P(A;OICI;FA;;;SY)";

    PSECURITY_DESCRIPTOR pSd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &pSd, nullptr)) {
        return false;
    }

    PSID ownerSid = nullptr;
    BOOL ownerDefaulted = FALSE;
    PACL dacl = nullptr;
    BOOL daclPresent = FALSE;
    BOOL daclDefaulted = FALSE;

    GetSecurityDescriptorOwner(pSd, &ownerSid, &ownerDefaulted);
    GetSecurityDescriptorDacl(pSd, &daclPresent, &dacl, &daclDefaulted);

    DWORD rc = SetNamedSecurityInfoW(
        const_cast<LPWSTR>(path),
        SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        ownerSid,
        nullptr,
        dacl,
        nullptr);

    LocalFree(pSd);
    return rc == ERROR_SUCCESS;
}

inline bool UnlockNtfsPath(const wchar_t* path) {
    EnablePrivilege(L"SeTakeOwnershipPrivilege");
    const wchar_t* sddl = L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
    PSECURITY_DESCRIPTOR pSd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &pSd, nullptr)) {
        return false;
    }
    PSID ownerSid = nullptr;
    BOOL ownerDefaulted = FALSE;
    PACL dacl = nullptr;
    BOOL daclPresent = FALSE;
    BOOL daclDefaulted = FALSE;
    GetSecurityDescriptorOwner(pSd, &ownerSid, &ownerDefaulted);
    GetSecurityDescriptorDacl(pSd, &daclPresent, &dacl, &daclDefaulted);

    DWORD rc = SetNamedSecurityInfoW(
        const_cast<LPWSTR>(path),
        SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        ownerSid,
        nullptr,
        dacl,
        nullptr);

    LocalFree(pSd);
    return rc == ERROR_SUCCESS;
}

// Writes a DWORD registry policy value under HKLM.
inline bool SetPolicyDword(const wchar_t* subkey, const wchar_t* valueName, DWORD value) {
    HKEY hKey = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, nullptr, REG_OPTION_NON_VOLATILE,
                        KEY_SET_VALUE, nullptr, &hKey, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    LONG rc = RegSetValueExW(hKey, valueName, 0, REG_DWORD,
                             reinterpret_cast<const BYTE*>(&value), sizeof(value));
    RegCloseKey(hKey);
    return rc == ERROR_SUCCESS;
}

inline bool SetPolicyString(const wchar_t* subkey, const wchar_t* valueName, const std::wstring& value) {
    HKEY hKey = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, nullptr, REG_OPTION_NON_VOLATILE,
                        KEY_SET_VALUE, nullptr, &hKey, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    LONG rc = RegSetValueExW(hKey, valueName, 0, REG_SZ,
                             reinterpret_cast<const BYTE*>(value.c_str()),
                             static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(hKey);
    return rc == ERROR_SUCCESS;
}

inline void DeletePolicyValue(const wchar_t* subkey, const wchar_t* valueName) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, KEY_SET_VALUE, &hKey) == ERROR_SUCCESS) {
        RegDeleteValueW(hKey, valueName);
        RegCloseKey(hKey);
    }
}

inline void DeletePolicySubkey(const wchar_t* subkey) {
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, subkey);
}

// Enforces Chrome, Edge, and Firefox anti-bypass policies:
// - Disables DNS-over-HTTPS (DoH) so local DNS filter cannot be bypassed
// - Disables Guest Mode & Incognito (when configured)
// - Blocks chrome://extensions & edge://extensions via URLBlocklist when lockExtensionUi is true
// - Enforces Google/Bing/YouTube SafeSearch policies where supported
inline void EnforceBrowserPolicies(bool blockDoH, bool enforceSafeSearch, bool disableGuestMode,
                                   bool lockExtensionUi = false, bool disableIncognito = false,
                                   const std::wstring& forcedExtEntryChromeEdge = L"") {
    const wchar_t* chromeKey = L"SOFTWARE\\Policies\\Google\\Chrome";
    const wchar_t* edgeKey = L"SOFTWARE\\Policies\\Microsoft\\Edge";
    const wchar_t* braveKey = L"SOFTWARE\\Policies\\BraveSoftware\\Brave";
    const wchar_t* vivaldiKey = L"SOFTWARE\\Policies\\Vivaldi";
    const wchar_t* firefoxKey = L"SOFTWARE\\Policies\\Mozilla\\Firefox";

    for (const wchar_t* k : { chromeKey, edgeKey, braveKey, vivaldiKey }) {
        if (blockDoH) {
            SetPolicyString(k, L"DnsOverHttpsMode", L"off");
            SetPolicyDword(k, L"BuiltInDnsClientEnabled", 0);
        }
        if (disableGuestMode) {
            SetPolicyDword(k, L"BrowserGuestModeEnabled", 0);
            SetPolicyDword(k, L"BrowserAddPersonEnabled", 0);
        }
        if (disableIncognito) {
            if (wcsstr(k, L"Edge") != nullptr) {
                SetPolicyDword(k, L"InPrivateModeAvailability", 1);
            } else {
                SetPolicyDword(k, L"IncognitoModeAvailability", 1);
            }
        } else {
            DeletePolicyValue(k, L"IncognitoModeAvailability");
            DeletePolicyValue(k, L"InPrivateModeAvailability");
        }

        // NOTE: Do NOT block chrome://extensions via URLBlocklist — blocking it deadlocks
        // users who try to re-add the Qayd extension! Enforcement relies on QaydAgent's
        // authenticated heartbeat watchdog closing the browser within 12s if removed.
        std::wstring blocklistKey = std::wstring(k) + L"\\URLBlocklist";
        (void)lockExtensionUi;
        DeletePolicySubkey(blocklistKey.c_str());

        if (enforceSafeSearch) {
            SetPolicyDword(k, L"ForceGoogleSafeSearch", 1);
            SetPolicyDword(k, L"ForceYouTubeRestrict", 2); // 2 = Strict Restricted Mode
        }
        if (!forcedExtEntryChromeEdge.empty()) {
            std::wstring forceKey = std::wstring(k) + L"\\ExtensionInstallForcelist";
            SetPolicyString(forceKey.c_str(), L"1", forcedExtEntryChromeEdge);
        }
    }

    if (blockDoH) {
        std::wstring ffDns = std::wstring(firefoxKey) + L"\\DNSOverHTTPS";
        SetPolicyDword(ffDns.c_str(), L"Enabled", 0);
        SetPolicyDword(ffDns.c_str(), L"Locked", 1);
    }
}

} // namespace qayd::acl
