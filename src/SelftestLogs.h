#pragma once
/*
SelftestLogs.h

How `bpcrash.exe --no-selftest-logs` gets into the game. LoadLibrary hands a DLL no arguments, and
the DLL's worker is already running by the time the loader hears back. So the loader holds an event
named after the game's pid while LoadLibrary runs, and DllMain looks for it.
*/

#include <cstdio>
#include <windows.h>

namespace bpc::selftest_logs
{
    struct EventName
    {
        wchar_t text[64];
        explicit EventName(DWORD pid) { ::swprintf_s(text, L"bpcrash_no_selftest_logs_%lu", pid); }
    };

    // The loader's half. It closes the handle once LoadLibrary has returned.
    inline HANDLE TurnOff(DWORD pid)
    {
        return ::CreateEventW(nullptr, TRUE, FALSE, EventName(pid).text);
    }

    /* The DLL's half, for DllMain to call. Access denied means the event is there too: one made by
       an elevated loader may not open for the game. */
    inline bool Wanted()
    {
        HANDLE off = ::OpenEventW(SYNCHRONIZE, FALSE, EventName(::GetCurrentProcessId()).text);
        if (!off) return ::GetLastError() != ERROR_ACCESS_DENIED;
        ::CloseHandle(off);
        return false;
    }
}
