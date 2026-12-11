#include "Symbols.h"

#include <cstdio>
#include <cstring>
#include <windows.h>

#include <dbghelp.h>      // structs only; nothing is linked against dbghelp.lib
#include <psapi.h>

#include "Platform.h"

namespace
{
    using PFN_SymSetOptions   = DWORD   (WINAPI*)(DWORD);
    using PFN_SymInitializeW  = BOOL    (WINAPI*)(HANDLE, PCWSTR, BOOL);
    using PFN_SymFromAddr     = BOOL    (WINAPI*)(HANDLE, DWORD64, PDWORD64, PSYMBOL_INFO);
    using PFN_SymRefresh      = BOOL    (WINAPI*)(HANDLE);
    using PFN_SymLoadModuleExW= DWORD64 (WINAPI*)(HANDLE, HANDLE, PCWSTR, PCWSTR, DWORD64, DWORD, PMODLOAD_DATA, DWORD);
    using PFN_SymUnloadModule = BOOL    (WINAPI*)(HANDLE, DWORD64);
    using PFN_SymGetModInfoW  = BOOL    (WINAPI*)(HANDLE, DWORD64, PIMAGEHLP_MODULEW64);
    using PFN_SymFromName     = BOOL    (WINAPI*)(HANDLE, PCSTR, PSYMBOL_INFO);
    using PFN_SymSrvIndexW    = BOOL    (WINAPI*)(PCWSTR, PSYMSRV_INDEX_INFOW, DWORD);

    PFN_SymSetOptions    p_SymSetOptions = nullptr;
    PFN_SymInitializeW   p_SymInitializeW = nullptr;
    PFN_SymFromAddr      p_SymFromAddr = nullptr;
    PFN_SymRefresh       p_SymRefreshModuleList = nullptr;
    PFN_SymLoadModuleExW p_SymLoadModuleExW = nullptr;
    PFN_SymUnloadModule  p_SymUnloadModule64 = nullptr;
    PFN_SymGetModInfoW   p_SymGetModuleInfoW64 = nullptr;
    PFN_SymFromName      p_SymFromName = nullptr;
    PFN_SymSrvIndexW     p_SymSrvGetFileIndexInfoW = nullptr;

    // Set only once Init is done with dbghelp, so a crashing thread never meets a half-built session.
    volatile bool g_ready = false;
    char g_status[1024] = "symbols: not initialised";

    HANDLE Self() { return ::GetCurrentProcess(); }

    /*
    dbghelp is single-threaded, and after Init two threads can be in it at once: the startup
    worker (the endpoint's lookups) and a crashing thread (the report's symbol pass). Every call
    after Init goes through this gate. It spins on the owner's thread id rather than locking: a
    fault inside dbghelp re-enters on the owning thread, which must skip symbols rather than wait
    on itself, and a report must not hang on a stuck owner. A caller that cannot get in falls back
    to module+RVA. Every gated call is boxed, so a fault never leaves the gate held.
    */
    volatile LONG g_symOwner = 0;
    volatile LONG g_symStuck = 0;   // an owner already waited out once: not waited for again
    volatile LONG g_symRefusals = 0;   // entries refused because another thread held dbghelp

    bool EnterSym()
    {
        const LONG me = static_cast<LONG>(::GetCurrentThreadId());
        const ULONGLONG deadline = ::GetTickCount64() + 2000;
        for (;;)
        {
            const LONG owner = ::InterlockedCompareExchange(&g_symOwner, me, 0);
            if (owner == 0) { g_symStuck = 0; return true; }
            if (owner == me) return false;   // recursion, not contention
            if (owner == g_symStuck) { ::InterlockedIncrement(&g_symRefusals); return false; }
            if (::GetTickCount64() >= deadline)
            {
                g_symStuck = owner;
                ::InterlockedIncrement(&g_symRefusals);
                return false;
            }
            ::Sleep(1);
        }
    }

    void LeaveSym() { ::InterlockedExchange(&g_symOwner, 0); }

    bool SymAt(const void* addr, DWORD64* disp, PSYMBOL_INFO si)
    {
        __try { return p_SymFromAddr(Self(), reinterpret_cast<DWORD64>(addr), disp, si) && si->Name[0]; }
        __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
    }

    /* LOAD_ANYTHING is for a generated PDB beside an exe with no CodeView record, which dbghelp
       would otherwise reject. LoadMainModulePdb drops it again when the exe has one. */
    constexpr DWORD kSymOptions = SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS | SYMOPT_LOAD_ANYTHING |
                                  SYMOPT_FAIL_CRITICAL_ERRORS | SYMOPT_NO_PROMPTS;

    bool SameIndex(const SYMSRV_INDEX_INFOW& a, const SYMSRV_INDEX_INFOW& b)
    {
        return ::memcmp(&a.guid, &b.guid, sizeof(GUID)) == 0 && a.age == b.age;
    }

    /*
    Picks the main module's PDB and loads it by hand. Returns the path it loaded, or null, and
    leaves a note in `why` for the status line when it skipped one.

    Two places, in this order:
      1. <this DLL's dir>\symbols\<pdb>\<GUID><age>\<pdb> -- a symstore-layout cache, keyed by the
         exe's own CodeView (RSDS) record. A mod manager fills it with the game's official PDB
         for the exact build, so release and experimental can sit side by side.
      2. <exe>.pdb beside the exe -- where a generated (binfold) PDB lives.

    When the exe carries an RSDS record (DRG's does), a candidate is loaded only if its GUID and
    age match it. A PDB left from the previous game build would otherwise name every frame wrong,
    and SYMOPT_LOAD_ANYTHING would let it. With no RSDS record there is nothing to compare, and
    <exe>.pdb is taken on trust as before.

    Passing the .pdb itself as SymLoadModuleExW's ImageName skips dbghelp's own lookup and binds
    those symbols to the module's real base.
    */
    const wchar_t* LoadMainModulePdb(char* why, size_t whyCap)
    {
        static wchar_t chosen[MAX_PATH];
        if (!p_SymLoadModuleExW) return nullptr;

        wchar_t exe[MAX_PATH]{};
        ::GetModuleFileNameW(nullptr, exe, MAX_PATH);

        SYMSRV_INDEX_INFOW want{};
        want.sizeofstruct = sizeof(want);
        const bool hasIndex = p_SymSrvGetFileIndexInfoW &&
                              p_SymSrvGetFileIndexInfoW(exe, &want, 0) && want.pdbfile[0];

        /* With a record to match against, dbghelp's own check is the right one: without this, its
           fallback search would still take a stale <exe>.pdb that we skipped below. */
        if (hasIndex) p_SymSetOptions(kSymOptions & ~SYMOPT_LOAD_ANYTHING);

        wchar_t cands[2][MAX_PATH]{};
        if (hasIndex)
        {
            wchar_t dir[MAX_PATH]{};
            HMODULE self = nullptr;
            ::GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                 reinterpret_cast<LPCWSTR>(&LoadMainModulePdb), &self);
            ::GetModuleFileNameW(self, dir, MAX_PATH);
            if (wchar_t* s = ::wcsrchr(dir, L'\\')) *s = 0;
            const wchar_t* slash = ::wcsrchr(want.pdbfile, L'\\');   // RSDS may hold a full build path
            const wchar_t* file = slash ? slash + 1 : want.pdbfile;
            const GUID& g = want.guid;
            ::_snwprintf_s(cands[0], _TRUNCATE, L"%s\\symbols\\%s\\%08X%04X%04X%02X%02X%02X%02X%02X%02X%02X%02X%X\\%s",
                           dir, file, g.Data1, g.Data2, g.Data3, g.Data4[0], g.Data4[1], g.Data4[2],
                           g.Data4[3], g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7], want.age, file);
        }
        ::wcscpy_s(cands[1], exe);
        wchar_t* dot = ::wcsrchr(cands[1], L'.');
        if (dot) ::wcscpy_s(dot, MAX_PATH - (dot - cands[1]), L".pdb");
        else cands[1][0] = 0;

        for (const wchar_t* pdb : cands)
        {
            if (!pdb[0] || ::GetFileAttributesW(pdb) == INVALID_FILE_ATTRIBUTES) continue;
            if (hasIndex)
            {
                SYMSRV_INDEX_INFOW got{};
                got.sizeofstruct = sizeof(got);
                if (!p_SymSrvGetFileIndexInfoW(pdb, &got, 0) || !SameIndex(want, got))
                {
                    const size_t used = ::strlen(why);
                    ::_snprintf_s(why + used, whyCap - used, _TRUNCATE,
                                   "; skipped PDB %s (built for another exe)",
                                   pdb == cands[0] ? "in symbol cache" : "beside exe");
                    continue;
                }
            }

            const auto base = reinterpret_cast<DWORD64>(bpc::plat::ModuleBase());
            if (p_SymUnloadModule64) p_SymUnloadModule64(Self(), base);   // drop the symbol-less entry
            if (p_SymLoadModuleExW(Self(), nullptr, pdb, nullptr, base,
                                   static_cast<DWORD>(bpc::plat::ModuleSize()), nullptr, 0) == 0)
                continue;
            ::wcscpy_s(chosen, pdb);
            return chosen;
        }
        return nullptr;
    }

    // What dbghelp ended up with for a module, so the status line reports it rather than guesses.
    const char* SymTypeName(DWORD64 base)
    {
        if (!p_SymGetModuleInfoW64) return "unknown";
        IMAGEHLP_MODULEW64 mi{};
        mi.SizeOfStruct = sizeof(mi);
        if (!p_SymGetModuleInfoW64(Self(), base, &mi)) return "not loaded";
        switch (mi.SymType)
        {
        case SymPdb:      return "PDB";
        case SymExport:   return "exports only";
        case SymDeferred: return "deferred";
        case SymCoff:     return "COFF";
        case SymCv:       return "CodeView";
        case SymNone:     return "none";
        default:          return "other";
        }
    }

    /*
    Base name of the main module, no extension -- the form dbghelp wants on the left of a
    "module!symbol" query. Computed once; the main module never moves.
    */
    const char* MainModuleName()
    {
        static char name[MAX_PATH]{};
        if (!name[0])
        {
            char path[MAX_PATH]{};
            ::GetModuleFileNameA(reinterpret_cast<HMODULE>(const_cast<uint8_t*>(bpc::plat::ModuleBase())),
                                 path, MAX_PATH);
            const char* slash = ::strrchr(path, '\\');
            ::strcpy_s(name, slash ? slash + 1 : path);
            if (char* dot = ::strrchr(name, '.')) *dot = 0;
            if (!name[0]) ::strcpy_s(name, "*");
        }
        return name;
    }

    bool LookUp(const char* query, PSYMBOL_INFO si)
    {
        __try { return p_SymFromName(Self(), query, si) && si->Address; }
        __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
    }

    void UnloadAllBut(DWORD64 keep)
    {
        bpc::sym::ForEachModule([](const char*, const void* base, size_t, void* ctx)
        {
            const auto b = reinterpret_cast<DWORD64>(base);
            if (b != *static_cast<const DWORD64*>(ctx)) p_SymUnloadModule64(Self(), b);
        }, &keep);
    }
}

bool bpc::sym::Init()
{
    if (g_ready) return true;

    /* Kill switch. Symbols are the one part of the tool that pulls in a large, slow, third-party
       component, so BPCRASH_SYMBOLS=0 rules it out when diagnosing a startup problem. */
    wchar_t off[8]{};
    if (::GetEnvironmentVariableW(L"BPCRASH_SYMBOLS", off, 8) && off[0] == L'0')
    {
        ::strcpy_s(g_status, "symbols: disabled by BPCRASH_SYMBOLS=0 -- addresses stay numeric");
        return false;
    }

    /* System32 only. Game folders do ship their own dbghelp.dll, and binding to one would mean
       running someone else's code inside our crash path. */
    HMODULE dbg = ::LoadLibraryExW(L"dbghelp.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!dbg)
    {
        ::strcpy_s(g_status, "symbols: dbghelp.dll not available -- addresses stay numeric");
        return false;
    }

    p_SymSetOptions        = reinterpret_cast<PFN_SymSetOptions>(::GetProcAddress(dbg, "SymSetOptions"));
    p_SymInitializeW       = reinterpret_cast<PFN_SymInitializeW>(::GetProcAddress(dbg, "SymInitializeW"));
    p_SymFromAddr          = reinterpret_cast<PFN_SymFromAddr>(::GetProcAddress(dbg, "SymFromAddr"));
    p_SymRefreshModuleList = reinterpret_cast<PFN_SymRefresh>(::GetProcAddress(dbg, "SymRefreshModuleList"));
    p_SymLoadModuleExW     = reinterpret_cast<PFN_SymLoadModuleExW>(::GetProcAddress(dbg, "SymLoadModuleExW"));
    p_SymUnloadModule64    = reinterpret_cast<PFN_SymUnloadModule>(::GetProcAddress(dbg, "SymUnloadModule64"));
    p_SymGetModuleInfoW64  = reinterpret_cast<PFN_SymGetModInfoW>(::GetProcAddress(dbg, "SymGetModuleInfoW64"));
    p_SymFromName          = reinterpret_cast<PFN_SymFromName>(::GetProcAddress(dbg, "SymFromName"));
    p_SymSrvGetFileIndexInfoW = reinterpret_cast<PFN_SymSrvIndexW>(::GetProcAddress(dbg, "SymSrvGetFileIndexInfoW"));

    if (!p_SymSetOptions || !p_SymInitializeW || !p_SymFromAddr)
    {
        ::strcpy_s(g_status, "symbols: dbghelp is missing entry points -- addresses stay numeric");
        return false;
    }

    p_SymSetOptions(kSymOptions);

    /* We set the search path explicitly rather than take dbghelp's default, which inherits
       _NT_SYMBOL_PATH. On a machine used for reverse engineering that usually names a symbol
       server, and a network fetch is unacceptable both at load (a startup stall) and at crash
       time (a hang in the handler). Two local directories only: the exe's, and this DLL's. */
    wchar_t search[MAX_PATH * 2 + 2]{};
    {
        wchar_t buf[MAX_PATH];
        ::GetModuleFileNameW(nullptr, buf, MAX_PATH);
        if (wchar_t* s = ::wcsrchr(buf, L'\\')) *s = 0;
        ::wcscpy_s(search, buf);

        HMODULE self = nullptr;
        ::GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                             reinterpret_cast<LPCWSTR>(&Init), &self);
        ::GetModuleFileNameW(self, buf, MAX_PATH);
        if (wchar_t* s = ::wcsrchr(buf, L'\\')) *s = 0;
        ::wcscat_s(search, L";");
        ::wcscat_s(search, buf);
    }

    /* invade = FALSE. Invading enumerates and registers every module in the process, 250 or more
       in a shipping UE game, and that work belongs at crash time in the single guarded Refresh()
       rather than in the game's startup path. */
    if (!p_SymInitializeW(Self(), search, FALSE))
    {
        ::sprintf_s(g_status, "symbols: SymInitialize failed (%lu) -- addresses stay numeric", ::GetLastError());
        return false;
    }
    // Not g_ready yet: until it is set, this thread is the only one allowed into dbghelp.
    if (p_SymRefreshModuleList) p_SymRefreshModuleList(Self());   // the modules loaded so far, locally

    char why[MAX_PATH + 64]{};
    const wchar_t* pdb = LoadMainModulePdb(why, sizeof(why));

    /* Force the game module's symbols resident now. With deferred loading the first lookup would
       happen inside the crash handler, parsing tens of MB through a heap that is a prime suspect
       at that moment. */
    {
        alignas(8) uint8_t storage[sizeof(SYMBOL_INFO) + 1024]{};
        auto* si = reinterpret_cast<PSYMBOL_INFO>(storage);
        si->SizeOfStruct = sizeof(SYMBOL_INFO);
        si->MaxNameLen = 1023;
        DWORD64 disp = 0;
        SymAt(plat::ModuleBase() + 0x1000, &disp, si);
    }

    ::_snprintf_s(g_status, _TRUNCATE, "symbols: ready -- main module: %s%s%s",
                SymTypeName(reinterpret_cast<DWORD64>(plat::ModuleBase())),
                pdb ? " (loaded by explicit path)" : "", why);
    g_ready = true;
    return true;
}

bool bpc::sym::Ready() { return g_ready; }

const char* bpc::sym::Status() { return g_status; }

unsigned bpc::sym::Refusals() { return static_cast<unsigned>(g_symRefusals); }

void bpc::sym::Refresh()
{
    if (!g_ready || !p_SymRefreshModuleList || !EnterSym()) return;
    __try { p_SymRefreshModuleList(Self()); }
    __except (EXCEPTION_EXECUTE_HANDLER) { }
    LeaveSym();
}

bool bpc::sym::Resolve(const void* addr, char* out, size_t cap)
{
    out[0] = 0;
    if (!addr) return false;

    HMODULE mod = nullptr;
    if (!::GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                              reinterpret_cast<LPCWSTR>(addr), &mod) || !mod)
        return false;   // not in any loaded module: heap, stack, or JIT

    wchar_t wpath[MAX_PATH]{};
    ::GetModuleFileNameW(mod, wpath, MAX_PATH);
    const wchar_t* wname = ::wcsrchr(wpath, L'\\');
    wname = wname ? wname + 1 : wpath;

    char name[128];
    if (!::WideCharToMultiByte(CP_UTF8, 0, wname, -1, name, sizeof(name), nullptr, nullptr))
        ::strncpy_s(name, "?", _TRUNCATE);   // name over 127 UTF-8 bytes: the buffer is left unterminated

    const auto rva = reinterpret_cast<uintptr_t>(addr) - reinterpret_cast<uintptr_t>(mod);

    if (g_ready && EnterSym())
    {
        // SYMBOL_INFO is variable-length: the name lives past the struct.
        alignas(8) uint8_t storage[sizeof(SYMBOL_INFO) + 1024]{};
        auto* si = reinterpret_cast<PSYMBOL_INFO>(storage);
        si->SizeOfStruct = sizeof(SYMBOL_INFO);
        si->MaxNameLen = 1023;

        DWORD64 disp = 0;
        const bool hit = SymAt(addr, &disp, si);   // a fault falls through to module+RVA
        LeaveSym();
        if (hit)
        {
            /* Sanity-check the displacement. These PDBs are generated and have gaps, so
               dbghelp attributes an address to whatever public symbol precedes it, and
               +0x1B13 into "CheatGodMode_Implementation" is a guess rather than a fact. Past
               a plausible function size we lead with module+RVA and demote the symbol to a
               hint, and drop it entirely if the displacement is nonsense. */
            // Truncating formats: a long template name overflowing `out` would make sprintf_s
            // call the CRT's invalid-parameter handler, which fastfails the whole process.
            if (disp == 0)              ::_snprintf_s(out, cap, _TRUNCATE, "%s!%s", name, si->Name);
            else if (disp <= 0x1000)    ::_snprintf_s(out, cap, _TRUNCATE, "%s!%s+0x%llX", name, si->Name, disp);
            else if (disp <= 0x100000)  ::_snprintf_s(out, cap, _TRUNCATE, "%s+0x%zX  (nearest: %s+0x%llX)",
                                                      name, rva, si->Name, disp);
            else                        ::_snprintf_s(out, cap, _TRUNCATE, "%s+0x%zX", name, rva);
            return true;
        }
    }

    ::_snprintf_s(out, cap, _TRUNCATE, "%s+0x%zX", name, rva);
    return true;
}

void bpc::sym::ReleaseInjected()
{
    if (!g_ready || !p_SymUnloadModule64 || !EnterSym()) return;
    __try { UnloadAllBut(reinterpret_cast<DWORD64>(bpc::plat::ModuleBase())); }
    __except (EXCEPTION_EXECUTE_HANDLER) { }
    LeaveSym();
}

void bpc::sym::ForEachModule(void (*fn)(const char*, const void*, size_t, void*), void* ctx)
{
    HMODULE mods[512];
    DWORD needed = 0;
    if (!::EnumProcessModules(::GetCurrentProcess(), mods, sizeof(mods), &needed)) return;

    const DWORD count = needed / sizeof(HMODULE);
    for (DWORD i = 0; i < count && i < 512; ++i)
    {
        wchar_t wpath[MAX_PATH]{};
        ::GetModuleFileNameW(mods[i], wpath, MAX_PATH);
        const wchar_t* wname = ::wcsrchr(wpath, L'\\');
        wname = wname ? wname + 1 : wpath;

        char name[128];
        ::WideCharToMultiByte(CP_UTF8, 0, wname, -1, name, sizeof(name), nullptr, nullptr);

        MODULEINFO mi{};
        ::GetModuleInformation(::GetCurrentProcess(), mods[i], &mi, sizeof(mi));
        fn(name, mods[i], mi.SizeOfImage, ctx);
    }
}

const void* bpc::sym::AddressOf(const char* symbol)
{
    if (!g_ready || !p_SymFromName || !symbol) return nullptr;

    alignas(8) uint8_t storage[sizeof(SYMBOL_INFO) + 1024]{};
    auto* si = reinterpret_cast<PSYMBOL_INFO>(storage);
    si->SizeOfStruct = sizeof(SYMBOL_INFO);
    si->MaxNameLen = 1023;

    /*
    Qualified first, and this is not a nicety: we run with SYMOPT_DEFERRED_LOADS, and under it
    dbghelp will NOT page in a module's symbols to satisfy a bare global name. SymFromAddr works
    regardless because the address names the module for it; SymFromName without a "module!"
    prefix simply misses, which is why ProcessLocalScriptFunction read as absent while sitting in
    the PDB at the right address the whole time. The bare form stays as the fallback for a symbol
    that lives somewhere other than the main module.
    */
    char qualified[512];
    ::sprintf_s(qualified, "%s!%s", MainModuleName(), symbol);
    if (!EnterSym()) return nullptr;
    bool found = LookUp(qualified, si);
    if (!found)
    {
        si->SizeOfStruct = sizeof(SYMBOL_INFO);
        si->MaxNameLen = 1023;
        found = LookUp(symbol, si);
    }
    LeaveSym();
    return found ? reinterpret_cast<const void*>(si->Address) : nullptr;
}
