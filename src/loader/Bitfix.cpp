#include "Bitfix.h"
#include "AnalysisCommon.h"

#include <charconv>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <map>
#include <string_view>

namespace bpc::bitfix
{
    namespace
    {
        using shared::ReadLines;
        using shared::StartsWith;

        constexpr std::string_view kMarker = "--- bitfix patches (written by bpcrash.exe from bitfix.txt) ---";

        // Leading hex digits of `text` (after an optional "0x"), and how far they ran.
        bool Hex(std::string_view text, std::uint64_t& out, size_t* used = nullptr)
        {
            const size_t skip = StartsWith(text, "0x") ? 2 : 0;
            const auto* first = text.data() + skip;
            const auto [end, ec] = std::from_chars(first, text.data() + text.size(), out, 16);
            if (ec != std::errc{} || end == first) return false;
            if (used) *used = static_cast<size_t>(end - text.data());
            return true;
        }

        // What the report's native context says about the crash.
        struct Crash
        {
            std::string                time;      // "2026-11-15 18:00:32", local, as the log writes it
            std::uint64_t              base = 0;  // main module, which is the image bitfix patches
            std::uint64_t              size = 0;
            std::uint64_t              rip = 0;   // 0 when the report has no exception context
            std::vector<std::uint8_t>  bytes;     // memory at rip when it crashed
            std::vector<std::uint64_t> frames;    // main-module values on the stack, innermost first
        };

        bool ParseReport(const std::vector<std::string>& lines, Crash& c)
        {
            bool inStack = false;
            for (const auto& line : lines)
            {
                const std::string_view v = line;
                if (StartsWith(v, kMarker)) return false;   // already has the section
                if (inStack)
                {
                    inStack = !v.empty() && v.front() == ' ';
                    for (size_t at = v.find('+'); inStack && at != v.npos; at = v.find('+', at + 1))
                        if (std::uint64_t rva = 0; Hex(v.substr(at + 1), rva) && rva) c.frames.push_back(c.base + rva);
                    continue;
                }
                if (StartsWith(v, "time    : ")) c.time = v.substr(10, 19);
                else if (StartsWith(v, "module  : "))
                {
                    const auto size = v.find("size ");
                    if (!Hex(v.substr(10), c.base) || size == v.npos || !Hex(v.substr(size + 5), c.size)) return false;
                }
                else if (StartsWith(v, "rip     : ")) Hex(v.substr(10), c.rip);
                else if (StartsWith(v, "bytes   :"))
                {
                    for (size_t at = 9; at + 2 < v.size(); at += 3)
                        if (std::uint64_t b = 0; Hex(v.substr(at + 1, 2), b)) c.bytes.push_back(static_cast<std::uint8_t>(b));
                }
                else if (StartsWith(v, "stack   :")) inStack = true;
            }
            return c.size != 0 && !c.time.empty();
        }

        struct Write { std::uint64_t address; std::uint8_t value; size_t patch; };

        // One run of bitfix: from its "bitfix v... loaded" line to the next one.
        struct Session
        {
            std::string              time;
            std::string              version;
            std::vector<std::string> patches;   // "script/label", in the order they ran
            std::vector<Write>       writes;    // in the order they were made
        };

        /* The last session that started no later than the crash and patched inside the crashed
           process's main module. The log has no pid, so the module's load address is what ties a
           session to a process: it changes from launch to launch.
           The log's rolled-over files are not read. bitfix rolls at 100 MB, which is years of launches. */
        bool FindSession(const std::vector<std::string>& log, const Crash& c, Session& out)
        {
            Session cur;
            bool found = false, open = false;
            const auto close = [&]
            {
                if (!open || cur.time > c.time) return;
                found = false;   // a newer session replaces an older match, whether or not it fits
                if (cur.writes.empty()) return;
                for (const auto& w : cur.writes)
                    if (w.address < c.base || w.address >= c.base + c.size) return;
                out = cur;
                found = true;
            };
            for (const auto& line : log)
            {
                const std::string_view v = line;
                const auto at = v.find(">:");
                if (at == v.npos || v.size() < 19) continue;
                const std::string_view msg = v.substr(at + 2);
                if (StartsWith(msg, "bitfix v") && msg.ends_with(" loaded"))
                {
                    close();
                    cur = Session{ std::string(v.substr(0, 19)), std::string(msg.substr(7, msg.size() - 14)), {}, {} };
                    open = true;
                }
                else if (StartsWith(msg, "calling patcher "))
                {
                    const auto end = msg.rfind(": on ");
                    if (end != msg.npos && end > 16) cur.patches.emplace_back(msg.substr(16, end - 16));
                }
                else if (StartsWith(msg, "writing ") && !cur.patches.empty())
                {
                    std::uint64_t value = 0, address = 0;
                    const auto to = msg.find(" to ");
                    if (to != msg.npos && Hex(msg.substr(8), value) && Hex(msg.substr(to + 4), address))
                        cur.writes.push_back({ address, static_cast<std::uint8_t>(value), cur.patches.size() - 1 });
                }
            }
            close();
            return found;
        }

        std::string Fmt(const char* format, auto... args)
        {
            char buf[512];
            std::snprintf(buf, sizeof(buf), format, args...);
            return buf;
        }

        std::uint64_t Distance(std::uint64_t a, std::uint64_t b) { return a > b ? a - b : b - a; }
    }

    std::string Section(const std::vector<std::string>& report, const std::vector<std::string>& log)
    {
        Crash c;
        Session s;
        if (!ParseReport(report, c) || !FindSession(log, c, s)) return {};

        // What each address held once bitfix was done: a later patch can overwrite an earlier one.
        std::map<std::uint64_t, Write> final;
        for (const auto& w : s.writes) final[w.address] = w;

        std::string out = std::string(kMarker) + "\n";
        out += Fmt("session : %s  bitfix %s, %zu patches ran, %zu bytes written\n",
                   s.time.c_str(), s.version.c_str(), s.patches.size(), final.size());

        // First we look at the bytes the crash happened on. A patched byte that the report still
        // shows is the one piece of evidence here that is observed, not inferred.
        std::map<size_t, std::pair<int, int>> onCrash;   // patch -> bytes still there, bytes since changed
        for (size_t i = 0; c.rip && i < c.bytes.size(); ++i)
            if (const auto hit = final.find(c.rip + i); hit != final.end())
                ++(hit->second.value == c.bytes[i] ? onCrash[hit->second.patch].first : onCrash[hit->second.patch].second);
        int observed = 0, candidates = 0;
        for (const auto& [patch, n] : onCrash)
        {
            if (n.first)
            {
                ++observed;
                out += Fmt("observed: %s wrote %d of the %zu bytes at the crash address, and they were still there\n",
                           s.patches[patch].c_str(), n.first, c.bytes.size());
            }
            if (n.second)
                out += Fmt("changed : %s wrote %d of the bytes at the crash address, but the crash shows other values there\n",
                           s.patches[patch].c_str(), n.second);
        }

        // Then the patches that only sit close by: next to the crash address, or next to code the
        // stack says was running. Closeness is not a cause, so these are candidates and say so.
        std::map<size_t, std::pair<std::uint64_t, std::uint64_t>> near;   // patch -> distance, patched address
        std::map<size_t, std::pair<size_t, std::uint64_t>> frames;        // patch -> stack entry, patched address
        for (const auto& [address, w] : final)
        {
            if (c.rip && !onCrash.count(w.patch) && Distance(address, c.rip) <= kNear)
                if (const auto d = Distance(address, c.rip); !near.count(w.patch) || d < near[w.patch].first)
                    near[w.patch] = { d, address };
            for (size_t i = 0; i < c.frames.size(); ++i)
                if (Distance(address, c.frames[i]) <= kNear && (!frames.count(w.patch) || i < frames[w.patch].first))
                    frames[w.patch] = { i, address };
        }
        for (const auto& [patch, hit] : near)
        {
            ++candidates;
            out += Fmt("near    : %s patched +0x%llX, 0x%llX bytes from the crash address\n", s.patches[patch].c_str(),
                       static_cast<unsigned long long>(hit.second - c.base), static_cast<unsigned long long>(hit.first));
        }
        for (const auto& [patch, hit] : frames)
        {
            if (onCrash.count(patch) || near.count(patch)) continue;
            ++candidates;
            out += Fmt("frame   : %s patched +0x%llX, beside stack entry %zu (+0x%llX)\n", s.patches[patch].c_str(),
                       static_cast<unsigned long long>(hit.second - c.base), hit.first,
                       static_cast<unsigned long long>(c.frames[hit.first] - c.base));
        }

        if (observed)
            out += "verdict : the crash is on code a bitfix script rewrote (observed above). Disable that script to confirm.\n\n";
        else if (candidates)
            out += Fmt("verdict : no script rewrote the crashing bytes. %d patch(es) are close to this crash: candidates, not causes.\n\n",
                       candidates);
        else
            out += "verdict : no bitfix patch is at or near this crash.\n\n";
        return out;
    }

    bool AppendTo(const fs::path& report, const fs::path& gameExe)
    {
        std::error_code ec;
        const fs::path log = gameExe.parent_path() / "bitfix.txt";
        if (!fs::is_regular_file(log, ec)) return true;
        const std::string section = Section(ReadLines(report), ReadLines(log));
        if (section.empty()) return true;
        std::ofstream out(report, std::ios::binary | std::ios::app);
        out << shared::RedactReportText(section);
        out.flush();
        return static_cast<bool>(out);
    }
}
