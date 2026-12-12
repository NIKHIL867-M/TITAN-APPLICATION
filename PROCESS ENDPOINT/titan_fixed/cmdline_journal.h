#pragma once
// ============================================================================
// CmdlineJournal -- the command line of programs that exit too fast to be read.
//
// The ETW process-start event carries no command line, so the monitor used to read it from the
// process itself (PEB). Programs such as whoami, net, ipconfig, certutil or cmd /c finish within
// tens of milliseconds, before that read can happen: in a live simulation 95 of 101 such launches
// were logged with an EMPTY command line, so no rule that looks at arguments could ever fire.
//
// Windows itself records the full command line at the moment of creation in Security event 4688
// (when "Audit Process Creation" and "Include command line" are on). This class
//   1. switches those two settings on when it is allowed to (administrator) and says what it did,
//   2. subscribes to new 4688 events and keeps the latest command line per PID in a small bounded map,
//   3. lets HandleProcessStart() fetch it when the PEB read came back empty.
// If auditing cannot be enabled or the subscription fails, nothing changes: Lookup() just returns
// an empty string, exactly the old behaviour.
//
// Everything from wevtapi/advapi32 is loaded at run time, so no new link dependency is needed.
// ============================================================================
#include <windows.h>
#include <winevt.h>

#include <algorithm>
#include <atomic>
#include <cwctype>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_map>

namespace titan {

class CmdlineJournal {
public:
    static CmdlineJournal& Instance() {
        static CmdlineJournal j;
        return j;
    }

    // Pulls pid / image / command line out of one 4688 event rendered as XML. Pure function (testable).
    static bool ParseEvent4688(const std::wstring& xml, DWORD& pid, std::wstring& image, std::wstring& cmdline) {
        const std::wstring pid_text = DataField(xml, L"NewProcessId");
        if (pid_text.empty()) return false;
        wchar_t* end = nullptr;
        const unsigned long v = std::wcstoul(pid_text.c_str(), &end, 0);   // "0x1a2c" or decimal
        if (end == pid_text.c_str() || v == 0) return false;
        pid = static_cast<DWORD>(v);
        image = DataField(xml, L"NewProcessName");
        cmdline = DataField(xml, L"CommandLine");
        return true;
    }

    // Stores one observed command line (used by the subscription callback; public for tests).
    void Record(DWORD pid, const std::wstring& image, const std::wstring& cmdline) {
        if (pid == 0 || cmdline.empty()) return;
        const ULONGLONG now = GetTickCount64();
        std::lock_guard<std::mutex> lock(mu_);
        auto it = by_pid_.find(pid);
        if (it == by_pid_.end()) {
            order_.push_back(pid);
        }
        by_pid_[pid] = Entry{cmdline, image, now};
        while (by_pid_.size() > kMaxEntries && !order_.empty()) {   // bounded: oldest goes first
            by_pid_.erase(order_.front());
            order_.pop_front();
        }
        ++recorded_;
    }

    // The command line recorded for this PID, if it belongs to the same program and is recent.
    // Waits at most wait_ms for it to arrive (it normally already has: ETW delivery lags behind).
    std::wstring Lookup(DWORD pid, const std::wstring& image_hint, DWORD wait_ms) {
        if (!Active()) return {};
        const ULONGLONG deadline = GetTickCount64() + wait_ms;
        for (;;) {
            {
                std::lock_guard<std::mutex> lock(mu_);
                auto it = by_pid_.find(pid);
                if (it != by_pid_.end() && GetTickCount64() - it->second.tick <= kMaxAgeMs &&
                    SameProgram(it->second.image, image_hint)) {
                    ++served_;
                    return it->second.cmdline;
                }
            }
            if (GetTickCount64() >= deadline) break;
            Sleep(4);
        }
        return {};
    }

    bool Active() const { return subscription_ != nullptr || test_active_; }
    bool AuditingEnabledByUs() const { return enabled_by_us_; }
    unsigned long long Recorded() const { return recorded_.load(); }
    unsigned long long Served() const { return served_.load(); }
    const char* Source() const { return Active() ? "security_4688" : "process_memory_only"; }
    void ForceActiveForTest(bool on) { test_active_ = on; }

    // Enables auditing (if allowed and asked) and starts listening. Safe to call more than once.
    bool Start(bool enable_auditing = true) {
        if (subscription_ != nullptr) return true;
        EnableSecurityPrivilege();
        if (enable_auditing) EnsureAuditing();
        HMODULE wevt = LoadLibraryW(L"wevtapi.dll");
        if (!wevt) return false;
        auto subscribe = reinterpret_cast<EvtSubscribeFn>(GetProcAddress(wevt, "EvtSubscribe"));
        render_ = reinterpret_cast<EvtRenderFn>(GetProcAddress(wevt, "EvtRender"));
        close_ = reinterpret_cast<EvtCloseFn>(GetProcAddress(wevt, "EvtClose"));
        if (!subscribe || !render_ || !close_) return false;
        subscription_ = subscribe(nullptr, nullptr, L"Security", L"*[System[(EventID=4688)]]", nullptr, this,
                                  &CmdlineJournal::OnEvent, EvtSubscribeToFutureEvents);
        return subscription_ != nullptr;
    }

    void Stop() {
        if (subscription_ != nullptr && close_ != nullptr) {
            close_(subscription_);
        }
        subscription_ = nullptr;
    }

private:
    using EvtSubscribeFn = EVT_HANDLE(WINAPI*)(EVT_HANDLE, HANDLE, LPCWSTR, LPCWSTR, EVT_HANDLE, PVOID,
                                               EVT_SUBSCRIBE_CALLBACK, DWORD);
    using EvtRenderFn = BOOL(WINAPI*)(EVT_HANDLE, EVT_HANDLE, DWORD, DWORD, PVOID, PDWORD, PDWORD);
    using EvtCloseFn = BOOL(WINAPI*)(EVT_HANDLE);

    struct Entry {
        std::wstring cmdline;
        std::wstring image;
        ULONGLONG tick = 0;
    };
    static constexpr size_t kMaxEntries = 4096;
    static constexpr ULONGLONG kMaxAgeMs = 120000;

    CmdlineJournal() = default;

    static std::wstring Basename(const std::wstring& path) {
        const size_t slash = path.find_last_of(L"\\/");
        std::wstring name = slash == std::wstring::npos ? path : path.substr(slash + 1);
        std::transform(name.begin(), name.end(), name.begin(), [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
        return name;
    }
    // PID numbers get reused: only trust the stored line if it belongs to the same program.
    static bool SameProgram(const std::wstring& recorded_image, const std::wstring& hint) {
        if (recorded_image.empty() || hint.empty()) return true;
        return Basename(recorded_image) == Basename(hint);
    }

    static std::wstring Unescape(std::wstring s) {
        static const std::pair<const wchar_t*, wchar_t> kEntities[] = {
            {L"&lt;", L'<'}, {L"&gt;", L'>'}, {L"&quot;", L'"'}, {L"&apos;", L'\''}, {L"&amp;", L'&'}};
        for (const auto& e : kEntities) {
            const std::wstring from = e.first;
            size_t pos = 0;
            while ((pos = s.find(from, pos)) != std::wstring::npos) {
                s.replace(pos, from.size(), 1, e.second);
                ++pos;
            }
        }
        return s;
    }

    // <Data Name='X'>value</Data>   (Windows uses single quotes; double quotes are accepted too)
    static std::wstring DataField(const std::wstring& xml, const std::wstring& name) {
        for (const wchar_t quote : {L'\'', L'"'}) {
            const std::wstring key = L"Name=" + std::wstring(1, quote) + name + std::wstring(1, quote) + L">";
            const size_t at = xml.find(key);
            if (at == std::wstring::npos) continue;
            const size_t from = at + key.size();
            const size_t to = xml.find(L"</Data>", from);
            if (to == std::wstring::npos) continue;
            return Unescape(xml.substr(from, to - from));
        }
        return {};
    }

    static DWORD WINAPI OnEvent(EVT_SUBSCRIBE_NOTIFY_ACTION action, PVOID context, EVT_HANDLE event) {
        auto* self = static_cast<CmdlineJournal*>(context);
        if (action != EvtSubscribeActionDeliver || self == nullptr || event == nullptr) return 0;
        try {
            DWORD used = 0, props = 0;
            std::wstring buf(4096, L'\0');
            BOOL ok = self->render_(nullptr, event, EvtRenderEventXml, static_cast<DWORD>(buf.size() * sizeof(wchar_t)),
                                    buf.data(), &used, &props);
            if (!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER && used <= 262144) {
                buf.assign(used / sizeof(wchar_t) + 1, L'\0');
                ok = self->render_(nullptr, event, EvtRenderEventXml, static_cast<DWORD>(buf.size() * sizeof(wchar_t)),
                                   buf.data(), &used, &props);
            }
            if (!ok) return 0;
            buf.resize(used / sizeof(wchar_t));
            DWORD pid = 0;
            std::wstring image, cmd;
            if (ParseEvent4688(buf, pid, image, cmd)) self->Record(pid, image, cmd);
        } catch (...) {
        }
        return 0;
    }

    // Administrator tokens carry SeSecurityPrivilege switched off; reading the Security log and changing
    // the audit policy both need it switched on.
    static void EnableSecurityPrivilege() {
        HANDLE token = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) return;
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        if (LookupPrivilegeValueW(nullptr, L"SeSecurityPrivilege", &tp.Privileges[0].Luid)) {
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            AdjustTokenPrivileges(token, FALSE, &tp, 0, nullptr, nullptr);
        }
        CloseHandle(token);
    }

    // Audit Process Creation (success) + "Include command line in process creation events".
    void EnsureAuditing() {
        HMODULE adv = LoadLibraryW(L"advapi32.dll");
        if (!adv) return;
        struct AuditInfo {
            GUID SubCategory;
            ULONG Auditing;
            GUID Category;
        };
        using QueryFn = BOOLEAN(WINAPI*)(const GUID*, ULONG, AuditInfo**);
        using SetFn = BOOLEAN(WINAPI*)(const AuditInfo*, ULONG);
        using FreeFn = VOID(WINAPI*)(PVOID);
        auto query = reinterpret_cast<QueryFn>(GetProcAddress(adv, "AuditQuerySystemPolicy"));
        auto set = reinterpret_cast<SetFn>(GetProcAddress(adv, "AuditSetSystemPolicy"));
        auto free_fn = reinterpret_cast<FreeFn>(GetProcAddress(adv, "AuditFree"));
        // {0CCE922B-69AE-11D9-BED3-505054503030} = Detailed Tracking > Process Creation
        const GUID sub = {0x0CCE922B, 0x69AE, 0x11D9, {0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30}};
        const GUID cat = {0x6997984C, 0x797A, 0x11D9, {0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30}};
        if (query && set) {
            AuditInfo* cur = nullptr;
            ULONG now = 0;
            if (query(&sub, 1, &cur) && cur) {
                now = cur->Auditing;
                if (free_fn) free_fn(cur);
            }
            if ((now & 1u) == 0) {                      // success auditing is off -> turn it on, keep failure bit
                AuditInfo want{sub, (now & 2u) | 1u, cat};
                if (set(&want, 1)) enabled_by_us_ = true;
            }
        }
        HKEY key = nullptr;
        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit", 0,
                            nullptr, 0, KEY_SET_VALUE | KEY_QUERY_VALUE, nullptr, &key, nullptr) == ERROR_SUCCESS) {
            DWORD value = 0, size = sizeof(value), type = 0;
            const bool have = RegQueryValueExW(key, L"ProcessCreationIncludeCmdLine_Enabled", nullptr, &type,
                                               reinterpret_cast<LPBYTE>(&value), &size) == ERROR_SUCCESS;
            if (!have || value != 1) {
                const DWORD one = 1;
                if (RegSetValueExW(key, L"ProcessCreationIncludeCmdLine_Enabled", 0, REG_DWORD,
                                   reinterpret_cast<const BYTE*>(&one), sizeof(one)) == ERROR_SUCCESS)
                    enabled_by_us_ = true;
            }
            RegCloseKey(key);
        }
    }

    std::mutex mu_;
    std::unordered_map<DWORD, Entry> by_pid_;
    std::deque<DWORD> order_;
    EVT_HANDLE subscription_ = nullptr;
    EvtRenderFn render_ = nullptr;
    EvtCloseFn close_ = nullptr;
    bool enabled_by_us_ = false;
    bool test_active_ = false;
    std::atomic<unsigned long long> recorded_{0};
    std::atomic<unsigned long long> served_{0};
};

}  // namespace titan
