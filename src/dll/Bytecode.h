#pragma once
/*
Bytecode.h

Names the instruction the VM was about to execute, for the offset line of each Blueprint frame in
the report.

There is no full Kismet disassembler here, and none is needed. A disassembler exists to render a
whole function from offset 0, because bytecode is variable-length and not self-synchronising and
you therefore cannot decode from an arbitrary offset. At crash time we are not at an arbitrary
offset: `FFrame::Code` is the VM's instruction pointer and so always sits on an instruction
boundary, and one byte read tells us which node failed.

  Limitation: opcode name and callee name only, no operand rendering, so a report says
  "EX_FinalFunction -> Foo" rather than the argument expressions. If a dump ever leaves you
  guessing, add the recursive operand skip table and render the function from offset 0.
*/

#include <cstdint>
#include <cstdio>

#include "NamePool.h"
#include "Platform.h"
#include "Ue.h"
#include "../OpcodeNames.h"

namespace bpc::bytecode
{
    /*
    Describe the instruction at `code` into `out`. Every read is protection-checked first, so a
    torn or bogus Code pointer degrades to a short string rather than faulting inside the handler.
    */
    inline void Describe(const uint8_t* code, char* out, size_t cap)
    {
        if (plat::BadRead(code, 1)) { ::strncpy_s(out, cap, "<code?>", _TRUNCATE); return; }

        const uint8_t op = *code;
        const char* name = OpName(op);
        char callee[256] = {};

        switch (op)
        {
        // Direct UFunction pointer operand.
        case 0x1C: case 0x46: case 0x68:
            if (!plat::BadRead(code + 1, 8))
            {
                auto* fn = *reinterpret_cast<ue::UObject* const*>(code + 1);
                if (!plat::BadRead(fn, sizeof(ue::UObject))) names::Of(fn, callee, sizeof(callee));
            }
            break;

        // FScriptName operand: {ComparisonIndex, DisplayIndex, Number}, 12 bytes in every 4.27 build.
        case 0x1B: case 0x45:
            if (!plat::BadRead(code + 1, 12))
            {
                const auto* w = reinterpret_cast<const int32_t*>(code + 1);
                names::Decode(ue::FName{ w[0], w[2] }, callee, sizeof(callee));
            }
            break;

        case 0x20:   // EX_ObjectConst
            if (!plat::BadRead(code + 1, 8))
            {
                auto* o = *reinterpret_cast<ue::UObject* const*>(code + 1);
                if (!plat::BadRead(o, sizeof(ue::UObject))) names::Of(o, callee, sizeof(callee));
            }
            break;

        default: break;
        }

        if (callee[0]) ::_snprintf_s(out, cap, _TRUNCATE, "%s -> %s", name, callee);
        else           ::_snprintf_s(out, cap, _TRUNCATE, "%s", name);
    }
}
