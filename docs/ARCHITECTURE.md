# قَيد (Qayd) — Windows Architecture & Security Blueprint

## 1. Core Components

| Component | Language / Runtime | Privilege / Context | Responsibility |
| :--- | :--- | :--- | :--- |
| `QaydService.exe` | C++20 (Win32 Native) | `NT AUTHORITY\SYSTEM` (Windows Service + SafeBoot) | Local DNS Proxy, SafeSearch/DoH enforcement, Config & ACL self-healing, Named Pipe IPC, Process/Tamper monitor, Accountability token verification & SMTP dispatch |
| `QaydGuard.exe` | C++20 (Win32 Native) | `NT AUTHORITY\SYSTEM` (Secondary Service + SafeBoot) | Watchdog for `QaydService`, binary integrity verification, Service DACL repair, launches `QaydAgent` in active user sessions |
| `QaydAgent.exe` | C++20 (Win32 Native) | Interactive User Session (launched by `SYSTEM`) | Windows UI Automation (UIA) keyword & URL scanner, Scoped Keyword Exceptions evaluator, Unsupported Browser blocker, New App blocker, Focus Mode enforcer |
| `QaydUI.exe` | C# / .NET 10 WPF | Interactive User Session | Arabic RTL Dashboard, Scoped Keyword Exception editor, Blocklists, Focus Mode scheduler, Email Accountability approval UI, Multi-monitor Topmost Block Overlay |
| `extension/` | Manifest V3 (JS) | Forced Browser Extension (Chrome/Edge/Firefox) | Real-time DOM & URL keyword scanning, Incognito enforcement, YouTube Restricted/Search filtering, communicates with local authenticated loopback endpoint |

---

## 2. Scoped Keyword Blocking Model

Default behavior: every keyword in `global_keywords` is blocked **everywhere** (browsers, desktop apps, search queries, titles, DOM).

To prevent false positives on legitimate sites/apps (e.g., technical, medical, educational, or news sites):
- **Domain Exceptions (`domain_exceptions`)**:
  - `domain`: e.g. `stackoverflow.com` (matches subdomains `*.stackoverflow.com`)
  - `mode`: `exempt_keywords` (exempt specific keywords) or `exempt_all_keywords` (exempt all keyword scanning on this trusted domain, while still enforcing adult URL blocklist)
  - `keywords`: list of keywords exempted on this domain
- **Application Exceptions (`app_exceptions`)**:
  - `process_name` / `exe_path`: e.g. `Code.exe`, `WINWORD.EXE`
  - `mode`: `exempt_keywords` or `exempt_all_keywords`
  - `keywords`: list of keywords exempted inside this app
- **Scoped-Only Keywords (`scoped_keywords`)** (optional):
  - Keywords that trigger ONLY inside specific apps or specific domains.

**Security Rule:** Adding or editing any exception requires **Accountability Partner Email Approval** when Accountability Lock is enabled.

---

## 3. Five-Layer Anti-Uninstall & Tamper Protection

1. **Dual `SYSTEM` Services + Recovery**:
   - `QaydService` and `QaydGuard` mutually monitor each other every 500 ms and restart each other immediately if terminated.
   - Windows SCM Recovery Actions set to `Restart Service` (0 ms delay) on 1st, 2nd, and subsequent failures.
2. **Hardened Service DACL**:
   - Removes `SERVICE_STOP`, `SERVICE_PAUSE_CONTINUE`, `DELETE`, `WRITE_DAC`, and `WRITE_OWNER` from `Administrators` (`BA`) and `Users` (`BU`) when protection is locked.
3. **Safe Mode Continuity (`SafeBoot`)**:
   - Both services are registered under `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal` and `SafeBoot\Network` so protection remains active even in Safe Mode.
4. **NTFS & Registry ACL Hardening + Self-Healing**:
   - Installation directory (`C:\ProgramData\Qayd` & `C:\Program Files\Qayd`) owned by `SYSTEM` with `Deny Delete/Write` for non-SYSTEM when locked.
   - Browser Group Policies (`ExtensionInstallForcelist`, `DnsOverHttpsMode`, `BrowserGuestModeEnabled`) and `hosts`/adapter DNS settings are continuously verified and restored by `QaydService`.
5. **Smart Anti-Tamper Guard & Clock Integrity**:
   - Detects command-line attempts targeting service removal, ACL modification (`icacls`, `takeown`, `sc stop`, `sc delete`, `reg delete` on Qayd keys), or system clock tampering (monotonic uptime + NTP drift check).

---

## 4. Email Accountability (Challenge-Response HMAC-SHA256)

1. Each installation generates a high-entropy `DeviceMasterSecret` stored encrypted under `SYSTEM` DPAPI (`CryptProtectData` with `CRYPTPROTECT_LOCAL_MACHINE`), never exposed directly in plain text to the user UI.
2. When the user requests an action (`UNLOCK_SETTINGS`, `ADD_EXCEPTION`, `DISABLE_STRICT`, `UNINSTALL`), `QaydService`:
   - Generates a random 8-char `RequestId` + timestamp + action code.
   - Computes an 8-character human-typable `UnlockCode = Base32(HMAC-SHA256(PartnerSecret, DeviceId | RequestId | Action | ExpiryBucket))[0..7]` **only verifiable locally**, while emailing the **Approval Link / Unlock Code** directly to the **Accountability Partner's Email** via SMTP TLS (never showing the Unlock Code to the user on the PC!).
   - Note: `PartnerSecret` is split/derived or encrypted such that the local service emails the partner directly via SMTP without displaying the outgoing code locally. Wait — even stronger: we can support **two modes**:
     - **Mode A (Direct Partner Email):** `QaydService` (running as `SYSTEM`) sends the one-time `UnlockCode` directly to the Partner's email via TLS SMTP; the local user cannot read `SYSTEM`'s memory or SMTP queue easily and must obtain the code from their Partner.
     - **Mode B (Offline Partner Key / Zero-Knowledge):** The Partner holds a `PartnerPassphrase` on their own device (or web/script) and uses a tiny standalone verifier/generator with the `ChallengeCode` shown on screen to produce the `UnlockCode` offline — works even with zero internet!
