#pragma once

#include <windows.h>
#include "NativeUnwind.h"
#include "Platform.h"

namespace bpc::native_unwind
{
    // Dynamically bound once before the crash handler is armed, not under the handler.
    // The original x64 APIs work on older Windows and Wine; the optional newer API supplies
    // a status, stack limits and machine-frame information on systems that implement it.
    struct Win32
    {
        using Lookup = PRUNTIME_FUNCTION (WINAPI*)(DWORD64, PDWORD64, PUNWIND_HISTORY_TABLE);
        using Unwind1 = PEXCEPTION_ROUTINE (WINAPI*)(DWORD, DWORD64, DWORD64,
            PRUNTIME_FUNCTION, PCONTEXT, PVOID*, PDWORD64, PKNONVOLATILE_CONTEXT_POINTERS);
        using Unwind2 = LONG (WINAPI*)(DWORD, DWORD64, DWORD64, PRUNTIME_FUNCTION, PCONTEXT,
            PBOOLEAN, PVOID*, PDWORD64, PKNONVOLATILE_CONTEXT_POINTERS, PDWORD64, PDWORD64,
            PEXCEPTION_ROUTINE*, DWORD);
        using AfterCall = bool (*)(const uint8_t*);

        Lookup lookup = nullptr;
        Unwind1 unwind1 = nullptr;
        Unwind2 unwind2 = nullptr;
        AfterCall afterCall = nullptr;

        void Init(AfterCall check)
        {
            afterCall = check;
            const HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
            if (!ntdll) return;
            lookup = reinterpret_cast<Lookup>(::GetProcAddress(ntdll, "RtlLookupFunctionEntry"));
            unwind1 = reinterpret_cast<Unwind1>(::GetProcAddress(ntdll, "RtlVirtualUnwind"));
            unwind2 = reinterpret_cast<Unwind2>(::GetProcAddress(ntdll, "RtlVirtualUnwind2"));
        }
        bool Ready() const { return lookup && unwind1; }
        static Bounds CurrentBounds()
        {
            const auto* tib = reinterpret_cast<const NT_TIB*>(NtCurrentTeb());
            return {reinterpret_cast<Address>(tib->StackLimit), reinterpret_cast<Address>(tib->StackBase)};
        }
        bool ReadableSlot(Address sp) const
        {
            return !plat::BadRead(reinterpret_cast<const void*>(sp), sizeof(DWORD64));
        }
        bool Executable(Address pc) const
        {
            return plat::IsExecutable(reinterpret_cast<const void*>(pc));
        }
        static bool ValidEntry(PRUNTIME_FUNCTION entry, DWORD64 base, DWORD64 pc)
        {
            return entry && !plat::BadRead(entry, sizeof(*entry)) && pc >= base &&
                   entry->BeginAddress < entry->EndAddress && pc - base >= entry->BeginAddress &&
                   pc - base < entry->EndAddress;
        }

        Step Unwind(CONTEXT& cx, Bounds bounds, bool first) const
        {
            const DWORD64 pc = cx.Rip;
            const DWORD64 sp = cx.Rsp;
            DWORD64 base = 0;
            auto entry = lookup(pc, &base, nullptr);
            if (entry && !ValidEntry(entry, base, pc))
                return {Stop::InvalidMetadata, Kind::Metadata, false};

            // Use the real PC for x64 prologue/epilogue interpretation. A recovered PC at
            // the start of a different function (or just outside a table entry) may instead
            // be the return address of a call ending at the previous function's boundary.
            // Do not unwind the wrong function or guess a leaf in that ambiguous case.
            if (!first && pc && (!entry || pc - base == entry->BeginAddress) && Executable(pc - 1))
            {
                DWORD64 previousBase = 0;
                const auto previous = lookup(pc - 1, &previousBase, nullptr);
                if (previous && !ValidEntry(previous, previousBase, pc - 1))
                    return {Stop::InvalidMetadata, Kind::Metadata, false};
                if (previous && pc - previousBase == previous->EndAddress)
                    return {Stop::AmbiguousBoundary, Kind::Metadata, false};
            }
            if (!entry)
            {
                // No entry is permitted for a true ABI leaf, but can also mean an unregistered
                // trampoline. Only try the pop for image-backed code and a plausible call site.
                // All dependent frames are explicitly speculative; always retain the scanner.
                MEMORY_BASIC_INFORMATION mbi{};
                if (!::VirtualQuery(reinterpret_cast<const void*>(pc), &mbi, sizeof(mbi)) ||
                    mbi.Type != MEM_IMAGE || !afterCall)
                    return {Stop::MissingMetadata, Kind::AssumedLeaf, false};
                const auto ret = *reinterpret_cast<const DWORD64*>(sp);
                if (ret < 8 || !Executable(ret) || !afterCall(reinterpret_cast<const uint8_t*>(ret)))
                    return {Stop::MissingMetadata, Kind::AssumedLeaf, false};
                cx.Rip = ret;
                cx.Rsp = sp + sizeof(DWORD64);
                return {Stop::Continue, Kind::AssumedLeaf, true};
            }

            PVOID handlerData = nullptr;
            DWORD64 establisher = 0;
            if (unwind2)
            {
                CONTEXT next = cx;
                BOOLEAN machineFrame = FALSE;
                DWORD64 low = bounds.low, high = bounds.high;
                const LONG status = unwind2(UNW_FLAG_NHANDLER, base, pc, entry, &next,
                    &machineFrame, &handlerData, &establisher, nullptr, &low, &high, nullptr, 0);
                if (status == 0)
                {
                    cx = next;
                    return {Stop::Continue, Kind::Metadata, !machineFrame};
                }
                // Some compatibility layers expose a stub. Retry only an explicit unsupported
                // status, on the untouched context, not a bad-stack/function-table error.
                const auto code = static_cast<DWORD>(status);
                if (code != 0xC0000002u && code != 0xC00000BBu) // NOT_IMPLEMENTED / NOT_SUPPORTED
                    return {Stop::UnwindFailed, Kind::Metadata, false};
                handlerData = nullptr;
                establisher = 0;
            }
            // RtlVirtualUnwind v1 has no status or input stack limits, and its return value
            // is an exception-handler pointer, not a success flag. The caller validates the
            // resulting context and guards this call with SEH; internal reads cannot be bounded
            // by this API. PC provenance is unknown, so do not blindly subtract one for symbols.
            unwind1(UNW_FLAG_NHANDLER, base, pc, entry, &cx, &handlerData, &establisher, nullptr);
            return {Stop::Continue, Kind::Metadata, false};
        }
    };
}
