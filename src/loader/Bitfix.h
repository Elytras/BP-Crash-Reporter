#pragma once
/*
Bitfix.h

What bpcrash.exe adds to a crash report when bitfix patched the crashed game: which script's
patch, if any, wrote the code the crash is in.

bitfix (a proxy DLL beside the game exe) runs Lua scripts that rewrite bytes of the main module at
startup, and logs every one of them to `bitfix.txt` in the same folder:

    2026-11-15 18:00:31.878 [INFO] <bitfix:24>:bitfix v0.1.0-7cd8ee9 loaded
    2026-11-15 18:00:31.901 [INFO] <bitfix:291>:calling patcher terrain_fix/1: on 7FF721AF52CD
    2026-11-15 18:00:31.901 [INFO] <bitfix:142>:writing 75 to 7FF721AF52CD

So the log is a record of what the crashed session really patched, at that session's addresses, and
nothing has to be replayed. The section compares those writes with the report's own native context:
the 16 bytes at the faulting address, and the main-module return addresses on the stack.

It needs no mintfixed context and no bitfix install: with no `bitfix.txt`, or no session in it that
belongs to the crashed process, nothing is written.
*/

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace bpc::bitfix
{
    namespace fs = std::filesystem;

    // A patch within this many bytes of the crash address or of a return address is listed as a candidate.
    inline constexpr std::uint64_t kNear = 0x100;

    /* The report section for the crash in `report`, from bitfix's log. Empty when the report has no
       native context or the log holds no session of the crashed process. */
    std::string Section(const std::vector<std::string>& report, const std::vector<std::string>& log);

    // Append Section() to the report, once. The log is `bitfix.txt` beside the game exe.
    bool AppendTo(const fs::path& report, const fs::path& gameExe);
}
