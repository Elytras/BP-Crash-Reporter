/*
main.cpp

The whole loader: read one line of config, then watch for the target process and inject the DLL
into each one that appears. There is no REPL and no command surface, because everything the tool
does happens inside the injected DLL.

It keeps running after the first injection so that restarting the game does not mean restarting
the loader as well. Close the window, or Ctrl+C, when you are done.

	bpcrash.cfg:  process = FSD-Win64-Shipping.exe

--once injects into whatever matches right now (or within a few seconds) and exits immediately,
instead of watching forever. Real Windows never needs this -- Steam-on-Windows does not infer
"is this game still running" from this process's lifetime -- but under Proton, this loader is
itself a Wine client, and wineserver (and so Steam's own running/relaunch tracking for that
prefix) does not consider the session over while a client is still attached. A loader that
watches forever therefore quietly wedges Steam's UI, even though the game and its crash dialog
are long closed. --once exists so a Linux-native watcher (outside Wine entirely, so it never
touches wineserver) can invoke this only for the moment injection actually takes, then let it
disconnect, and do the "watch forever, re-inject on every relaunch" part itself instead.

When a watched process exits, the loader appends a load triage to the crash report it left (see
Triage.h): for an async-load fatal, the asset, its missing parent and the paks holding each. That
needs the game gone, so --once, which has left by then, does not do it;

	bpcrash.exe --triage <report.txt> <path to the game exe>

does the same by hand.

--no-selftest-logs leaves out the self-test reports the DLL writes at every game start. The
self-test still runs, and one that failed is still reported.

	bpcrash.cfg:  paks = D:\more\paks;E:\other    (optional) folders searched besides the game's own
	bpcrash.cfg:  static_analysis = 1             (optional, off by default; 5 s scan budget)
	bpcrash.cfg:  selftest_logs = 0               (optional, on by default) --no-selftest-logs for every run
*/

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <windows.h>

#include <tlhelp32.h>

#include "../SelftestLogs.h"
#include "resource.h"
#include "Triage.h"

namespace fs = std::filesystem;

namespace
{
    // True when the file at `path` holds exactly these bytes. A loaded DLL stays readable, so this
    // works while a game has the live copy locked.
    bool SameBytes(const fs::path& path, const void* data, size_t size)
    {
        std::error_code ec;
        if (fs::file_size(path, ec) != size || ec) return false;
        std::string have(size, '\0');
        std::ifstream in(path, std::ios::binary);
        return in.read(have.data(), size) && std::memcmp(have.data(), data, size) == 0;
    }

    // How staging went. Stale means the live copy is an older build we could not replace, so the
    // watch loop stages again before its next injection.
    enum class Staged { Fresh, Stale, Failed };

    // The live copy differs from this build but could not be replaced (a running game holds it):
    // keep injecting it, but say so.
    Staged KeepStaleLive(const fs::path& live)
    {
        if (!fs::exists(live)) return Staged::Failed;
        std::printf("Warning: could not update %ls (a running game probably has it loaded), so the "
                    "old build is injected for now. Close the game; the next launch gets the new build.\n",
                    live.c_str());
        return Staged::Stale;
    }

    /*
    Produces the DLL that actually gets injected, bpcrash_live.dll, beside this exe.

    The payload travels inside this exe as an RCDATA resource, or as a loose bpcrash.dll next to it
    in a build with -DBPC_EMBED_DLL=OFF. Either way we write it out to a separate live copy, since
    LoadLibrary keeps the injected file locked for as long as the game runs and injecting the build
    output directly would make the next compile fail with LNK1104.

    We use LoadLibraryW rather than manual mapping, because that is what makes the DLL a real,
    walkable module and lets the crash handler report its own base and RVAs. It therefore has to
    exist as a file, and it goes beside the exe rather than in %TEMP% so that the crash reports,
    which land next to the DLL, appear where you launched from.
    */
    Staged StageLiveDll(const fs::path& src, const fs::path& live)
    {
        std::error_code ec;

        HRSRC res = ::FindResourceW(nullptr, MAKEINTRESOURCEW(IDR_BPDLL), reinterpret_cast<LPCWSTR>(RT_RCDATA));
        if (res)
        {
            const DWORD size = ::SizeofResource(nullptr, res);
            HGLOBAL blob = ::LoadResource(nullptr, res);
            const void* data = blob ? ::LockResource(blob) : nullptr;
            if (data && size)
            {
                // Same bytes means same build, so leave it alone; a re-run then works while it is loaded.
                // Size alone is not enough: PE files are padded, so a small fix often keeps the size.
                if (SameBytes(live, data, size)) return Staged::Fresh;
                std::ofstream out(live, std::ios::binary | std::ios::trunc);
                if (out) { out.write(static_cast<const char*>(data), size); return Staged::Fresh; }
                return KeepStaleLive(live);
            }
        }

        // No embedded payload: stage from the loose DLL beside us.
        if (!fs::exists(src)) return fs::exists(live) ? Staged::Fresh : Staged::Failed;
        std::string bytes;
        {
            std::ifstream in(src, std::ios::binary);
            bytes.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
        }
        if (SameBytes(live, bytes.data(), bytes.size())) return Staged::Fresh;
        fs::copy_file(src, live, fs::copy_options::overwrite_existing, ec);
        return !ec ? Staged::Fresh : KeepStaleLive(live);
    }

    std::string Trim(std::string s)
    {
        const auto ws = " \t\r\n";
        const auto a = s.find_first_not_of(ws);
        if (a == std::string::npos) return {};
        return s.substr(a, s.find_last_not_of(ws) - a + 1);
    }

    // `key = value`, plus `#` and `//` comments.
    std::string ReadConfig(const fs::path& file, const std::string& key)
    {
        std::ifstream in(file);
        std::string line;
        while (std::getline(in, line))
        {
            line = Trim(line);
            if (line.empty() || line[0] == '#' || line.starts_with("//")) continue;
            const auto eq = line.find('=');
            if (eq == std::string::npos) continue;
            if (Trim(line.substr(0, eq)) == key) return Trim(line.substr(eq + 1));
        }
        return {};
    }

    bool StaticAnalysisEnabled(const fs::path& cfg)
    {
        return ReadConfig(cfg, "static_analysis") == "1";
    }

    bool SelftestLogsEnabled(const fs::path& cfg)
    {
        return ReadConfig(cfg, "selftest_logs") != "0";
    }

    DWORD FindProcess(const std::wstring& name)
    {
        HANDLE snap = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) return 0;

        PROCESSENTRY32W pe{ sizeof(pe) };
        DWORD pid = 0;
        if (::Process32FirstW(snap, &pe))
        {
            do
            {
                if (::_wcsicmp(pe.szExeFile, name.c_str()) == 0) { pid = pe.th32ProcessID; break; }
            } while (::Process32NextW(snap, &pe));
        }
        ::CloseHandle(snap);
        return pid;
    }

    // `paks = a;b` from the cfg.
    std::vector<fs::path> ExtraPaks(const fs::path& cfg)
    {
        std::vector<fs::path> out;
        std::stringstream in(ReadConfig(cfg, "paks"));
        for (std::string one; std::getline(in, one, ';'); )
            if (!(one = Trim(one)).empty()) out.emplace_back(one);
        return out;
    }

    bool AlreadyInjected(DWORD pid, const std::wstring& dllName)
    {
        HANDLE snap = ::CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (snap == INVALID_HANDLE_VALUE) return false;

        MODULEENTRY32W me{ sizeof(me) };
        bool found = false;
        if (::Module32FirstW(snap, &me))
        {
            do
            {
                if (::_wcsicmp(me.szModule, dllName.c_str()) == 0) { found = true; break; }
            } while (::Module32NextW(snap, &me));
        }
        ::CloseHandle(snap);
        return found;
    }

    bool Inject(DWORD pid, const fs::path& dll, bool selftestLogs)
    {
        HANDLE proc = ::OpenProcess(
            PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION |
            PROCESS_VM_WRITE | PROCESS_VM_READ, FALSE, pid);
        if (!proc) { std::printf("OpenProcess failed (%lu) -- run as administrator?\n", ::GetLastError()); return false; }

        const std::wstring path = dll.wstring();
        const SIZE_T bytes = (path.size() + 1) * sizeof(wchar_t);

        // DllMain looks for this event, so it has to outlive the remote LoadLibrary below.
        HANDLE noLogs = selftestLogs ? nullptr : bpc::selftest_logs::TurnOff(pid);

        void* remote = ::VirtualAllocEx(proc, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        bool ok = false;
        if (remote && ::WriteProcessMemory(proc, remote, path.c_str(), bytes, nullptr))
        {
            auto loadLib = reinterpret_cast<LPTHREAD_START_ROUTINE>(
                ::GetProcAddress(::GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW"));
            HANDLE thread = ::CreateRemoteThread(proc, nullptr, 0, loadLib, remote, 0, nullptr);
            if (thread)
            {
                ::WaitForSingleObject(thread, 30000);
                DWORD result = 0;
                ::GetExitCodeThread(thread, &result);
                ok = result != 0;   // LoadLibraryW's HMODULE, truncated; nonzero means it mapped
                ::CloseHandle(thread);
            }
        }
        if (noLogs) ::CloseHandle(noLogs);
        if (remote) ::VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
        ::CloseHandle(proc);
        return ok;
    }
}

int wmain(int argc, wchar_t** argv)
{
    // The options may appear anywhere; the first remaining argument, if any, is still the
    // process-name override (the one-off case argv[1] always meant).
    bool once = false;
    bool noSelftestLogs = false;
    std::wstring targetArg;
    for (int i = 1; i < argc; ++i)
    {
        if (::_wcsicmp(argv[i], L"--triage") == 0 && i + 2 < argc)
        {
            wchar_t self[MAX_PATH]{};
            ::GetModuleFileNameW(nullptr, self, MAX_PATH);
            const auto cfg = fs::path(self).parent_path() / "bpcrash.cfg";
            const bool ok = bpc::triage::AppendTo(argv[i + 1], argv[i + 2],
                                                  ExtraPaks(cfg), StaticAnalysisEnabled(cfg));
            std::printf(ok ? "Triage appended to %ls\n" : "Could not write %ls\n", argv[i + 1]);
            return ok ? 0 : 1;
        }
        if (::_wcsicmp(argv[i], L"--once") == 0) once = true;
        else if (::_wcsicmp(argv[i], L"--no-selftest-logs") == 0) noSelftestLogs = true;
        else if (targetArg.empty()) targetArg = argv[i];
    }

    wchar_t self[MAX_PATH]{};
    ::GetModuleFileNameW(nullptr, self, MAX_PATH);
    const fs::path dir = fs::path(self).parent_path();
    const fs::path dll = dir / L"bpcrash.dll";        // the build output / shipped payload
    const fs::path live = dir / L"bpcrash_live.dll";  // the copy that actually gets injected

    std::string target = !targetArg.empty() ? fs::path(targetArg).string() : ReadConfig(dir / "bpcrash.cfg", "process");
    if (target.empty())
    {
        std::printf("No target. Put `process = YourGame.exe` in bpcrash.cfg, or pass it as an argument.\n");
        return 1;
    }
    Staged staged = StageLiveDll(dll, live);
    if (staged == Staged::Failed)
    {
        std::printf("Could not place %ls next to the loader.\n", live.c_str());
        return 1;
    }

    const std::wstring wtarget = fs::path(target).wstring();
    if (!once) std::printf("BPCrashHandler -- watching for %s (Ctrl+C to stop) ...\n", target.c_str());

    /*
    We stay alive and keep polling rather than exiting after the first injection, so that
    restarting the game picks the tool back up without restarting the loader too. `handled` is the
    pid we last acted on: a process only gets one attempt, whether it succeeded, failed, or was
    already injected, and a new pid is what triggers the next one. Retrying the same pid in a loop
    would only spin on a permissions or antivirus problem that another second will not fix.

    --once still polls (the caller may invoke this right as the process appears, before it is
    visible yet) but bounded to a few seconds, and returns instead of continuing to watch.
    */
    DWORD handled = 0;
    HANDLE watched = nullptr;   // the handled process, kept to see it exit and triage its crash
    fs::path watchedExe;
    for (int attempt = 0; !once || attempt < 25; ++attempt)
    {
        if (watched && ::WaitForSingleObject(watched, 0) == WAIT_OBJECT_0)
        {
            const auto cfg = dir / "bpcrash.cfg";
            const fs::path report = bpc::triage::AppendToReport(::GetProcessId(watched), dir, watchedExe,
                                                                ExtraPaks(cfg), StaticAnalysisEnabled(cfg));
            if (!report.empty()) std::printf("Game exited; load triage appended to %ls\n", report.c_str());
            ::CloseHandle(watched);
            watched = nullptr;
        }

        const DWORD pid = FindProcess(wtarget);
        if (!pid) handled = 0;   // gone; the next launch is a fresh target even if Windows reuses the pid
        else if (pid != handled)
        {
            handled = pid;
            if (!once && !watched)
            {
                watched = ::OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
                wchar_t exe[MAX_PATH]{};
                DWORD len = MAX_PATH;
                if (watched && ::QueryFullProcessImageNameW(watched, 0, exe, &len)) watchedExe = exe;
            }
            if (AlreadyInjected(pid, L"bpcrash_live.dll"))
            {
                std::printf("Already loaded in pid %lu.\n", pid);
                if (once) return 0;
            }
            else
            {
                // The live copy was stale because an earlier game held it. That game has usually
                // exited by now, so try once more to put this build in place before injecting.
                if (staged == Staged::Stale) staged = StageLiveDll(dll, live);
                std::printf("Found pid %lu, injecting ...\n", pid);
                const bool ok = Inject(pid, live, !noSelftestLogs && SelftestLogsEnabled(dir / "bpcrash.cfg"));
                std::printf(ok ? "Injected. Reports will be written next to the DLL.\n"
                                : "Injection failed. Waiting for the next launch.\n");
                if (once) return ok ? 0 : 1;
            }
            std::printf("Watching for the next %s ...\n", target.c_str());
        }
        ::Sleep(once ? 200 : 1000);
    }
    std::printf("--once: %s never appeared.\n", target.c_str());
    return 1;
}
