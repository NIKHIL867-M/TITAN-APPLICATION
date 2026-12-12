#pragma once
#include <chrono>
#include <cstdint>
#include <string>
#include <unordered_set>
#include <vector>

#include "file_processor.h"
#include "_file_scope.h"

namespace titan::fim
{
    // =========================================================================
    // DropRescue
    //
    // When the event queue overflows, the oldest unprocessed events are
    // discarded (FileMonitor::SubmitEvent). Most of those are routine
    // open/close churn, but one of them could be the event that mattered.
    //
    // Instead of keeping them all, a compact copy of each dropped event goes
    // into a small fixed ring (it overwrites the oldest copy when full, so it
    // never grows). Once enough drops have accumulated, or after a short time,
    // the ring is scanned ONCE with a strict pattern set built from this
    // endpoint's own classifiers. Only strong matches are written back to the
    // log, marked "rescued_from_drop", where the Correlator, the known-rule
    // engine and the GUI see them like any other record. Everything else is
    // let go, exactly as before.
    //
    // Cost: Hold() is a bounded copy under the queue lock that is already
    // held; the scan runs on the consumer thread, at most once per
    // SCAN_EVERY_DROPS drops or SCAN_EVERY_SECONDS, over at most RING_SIZE
    // entries. Not thread-safe by itself: the caller holds its queue lock for
    // Hold() and TakeIfDue().
    // =========================================================================
    class DropRescue
    {
    public:
        static constexpr size_t   RING_SIZE = 4096;
        static constexpr uint64_t SCAN_EVERY_DROPS = 1000;
        static constexpr int64_t  SCAN_EVERY_SECONDS = 30;
        static constexpr size_t   MAX_RESCUED_PER_SCAN = 64;

        void Hold(const FileEvent& event)
        {
            if (event.path.empty()) return;
            // The cheapest exclusion first: a plain close/read of a
            // non-executable file in a non-sensitive place can never be a
            // strong match, so it is not even copied.
            if ((event.action == FileAction::CLOSE || event.action == FileAction::READ) &&
                !IsExecutableExtension(event.path) && !IsStartupPath(event.path))
            {
                ++since_scan_;
                return;
            }
            if (ring_.size() < RING_SIZE) ring_.push_back(Compact(event));
            else ring_[next_++ % RING_SIZE] = Compact(event);
            ++since_scan_;
        }

        // Hands the held events to the caller when a scan is due; empties the ring.
        std::vector<FileEvent> TakeIfDue(std::chrono::steady_clock::time_point now)
        {
            if (since_scan_ == 0) return {};
            const bool due = since_scan_ >= SCAN_EVERY_DROPS ||
                now - last_scan_ >= std::chrono::seconds(SCAN_EVERY_SECONDS);
            if (!due) return {};
            last_scan_ = now;
            since_scan_ = 0;
            next_ = 0;
            ++scans_;
            std::vector<FileEvent> out;
            out.swap(ring_);
            return out;
        }

        // The strong-match pattern set. Deliberately narrow: a rescued record
        // must be one TITAN would have treated as high-signal anyway.
        static const wchar_t* StrongMatch(const FileEvent& e)
        {
            const bool changes = e.action == FileAction::CREATE || e.action == FileAction::WRITE ||
                e.action == FileAction::RENAME || e.action == FileAction::DELETE_F;
            if (!changes) return nullptr;
            if (IsStartupPath(e.path))
                return L"change in a startup (autorun) folder";
            const bool executable = IsExecutableExtension(e.path);
            if (executable && IsProtectedPath(e.path))
                return L"executable changed in a protected system folder";
            if (executable && e.action != FileAction::DELETE_F)
            {
                const std::wstring p = ToLower(e.path);
                const std::wstring proc = ToLower(e.process_name);
                const bool landing = p.find(L"\\downloads\\") != std::wstring::npos ||
                    p.find(L"\\appdata\\local\\temp\\") != std::wstring::npos ||
                    p.find(L"\\users\\public\\") != std::wstring::npos ||
                    p.find(L"\\programdata\\") != std::wstring::npos;
                static const wchar_t* const kScriptHosts[] = {
                    L"powershell", L"pwsh", L"cmd.exe", L"wscript", L"cscript", L"mshta",
                    L"rundll32", L"regsvr32", L"certutil", L"bitsadmin" };
                for (const wchar_t* host : kScriptHosts)
                    if (landing && proc.find(host) != std::wstring::npos)
                        return L"script host or system tool wrote an executable into a user/temp folder";
            }
            return nullptr;
        }

        // Scans one taken batch: strong matches only, one per (action, path).
        static std::vector<std::pair<FileEvent, const wchar_t*>> Scan(const std::vector<FileEvent>& held)
        {
            std::vector<std::pair<FileEvent, const wchar_t*>> found;
            std::unordered_set<std::wstring> seen;
            for (const auto& e : held)
            {
                const wchar_t* why = StrongMatch(e);
                if (!why) continue;
                if (!seen.insert(std::to_wstring(static_cast<int>(e.action)) + L"|" + ToLower(e.path)).second)
                    continue;
                found.emplace_back(e, why);
                if (found.size() >= MAX_RESCUED_PER_SCAN) break;
            }
            return found;
        }

        uint64_t Scans() const { return scans_; }

    private:
        static FileEvent Compact(const FileEvent& e)
        {
            FileEvent c;
            c.action = e.action;
            c.path = e.path;
            c.old_path = e.old_path;
            c.pid = e.pid;
            c.tid = e.tid;
            c.process_name = e.process_name;
            c.file_key = e.file_key;
            c.repeat = e.repeat;
            c.timestamp = e.timestamp;
            return c;
        }

        std::vector<FileEvent> ring_;
        size_t   next_ = 0;
        uint64_t since_scan_ = 0;
        uint64_t scans_ = 0;
        std::chrono::steady_clock::time_point last_scan_ = std::chrono::steady_clock::now();
    };
}
