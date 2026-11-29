#pragma once
/*
PendingCall.h

Finds the Blueprint call the VM was still setting up when the thread faulted.

A scripted call is made in two steps. ProcessScriptFunction first builds the callee's FFrame on the
native stack and evaluates the caller's argument expressions into it, and only then runs the
callee, which is where the ProcessInternal hook records a frame. A fault in the first step
therefore leaves a Blueprint stack that ends at the caller and never names the function being
called. The commonest such fault is an argument count mismatch: the caller passes one argument
more than the callee has properties, the loop that pairs them walks off the end of the property
list, and the read of the null property's flags is the crash.

The callee's frame is still on the stack, though, and it is recognisable without unwind data or a
per-build offset. It links back to the caller's FFrame (PreviousFrame), its Node is a UFunction,
and its Code still points at the first byte of that function's script, which is only true of a
frame that has not started running. Dump.cpp scans up from RSP for that shape, the same way it
scans for return addresses.
*/

#include <cstddef>
#include <cstdint>

#include "Platform.h"
#include "Ue.h"

namespace bpc::pending
{
    /* Where the PreviousFrame link may sit, in 8-byte words from the start of the FFrame. It is at
       +0x70 in 4.27 (word 14); 5.x has moved it, so any slot past Locals and inside the frame
       counts. The other three tests are what make a match, this one only finds candidates. */
    constexpr size_t kLinkFirst = 6;
    constexpr size_t kLinkLast  = 20;

    // A frame ProcessScriptFunction has built but not yet run: a real function, at its first byte.
    inline bool NotYetStarted(const ue::FFrame* f)
    {
        using namespace ue;
        if (plat::BadRead(f, sizeof(FFrame))) return false;

        const UFunction* node = f->Node;
        if (plat::BadRead(node, sizeof(UFunction)) || plat::BadRead(node->Class, sizeof(UClass))) return false;
        if (!(node->Class->CastFlags & CAST_UFunction)) return false;
        if (!node->ScriptData || f->Code != node->ScriptData) return false;

        const UObject* obj = f->Object;
        return !plat::BadRead(obj, sizeof(UObject)) && !plat::BadRead(obj->Class, sizeof(UClass));
    }

    /* The frame being built for a call out of `caller`, or null. `sp` is the faulting thread's
       stack pointer; the frame lives in ProcessScriptFunction's own locals, so it is the first
       match above it. */
    inline const ue::FFrame* Find(const uintptr_t* sp, size_t words, const ue::FFrame* caller)
    {
        if (!caller) return nullptr;
        const auto link = reinterpret_cast<uintptr_t>(caller);
        for (size_t i = 0; i < words; ++i)
        {
            if (plat::BadRead(sp + i, 8)) break;
            if (sp[i] != link) continue;
            for (size_t back = kLinkFirst; back <= kLinkLast && back <= i; ++back)
            {
                const auto* f = reinterpret_cast<const ue::FFrame*>(sp + i - back);
                if (f != caller && NotYetStarted(f)) return f;
            }
        }
        return nullptr;
    }

    /* Did the argument loop run out of properties? That read is `Property->PropertyFlags` on a
       null Property, so the fault address is the field's offset, and the caller's next byte is an
       argument expression rather than the end of the list. */
    constexpr uint8_t kEndFunctionParms = 0x16;

    inline bool RanOutOfProperties(bool nullRead, uintptr_t faultAddress, const ue::FFrame* caller)
    {
        return nullRead && faultAddress == offsetof(ue::FProperty, PropertyFlags) &&
               !plat::BadRead(caller->Code, 1) && *caller->Code != kEndFunctionParms;
    }
}
