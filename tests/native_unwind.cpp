#include "../src/dll/NativeUnwind.h"
#include <cstdio>
#include <cstring>
#include <vector>

#ifdef _WIN32
#include "../src/dll/NativeUnwindWin32.h"
#ifdef _MSC_VER
#include <intrin.h>
#endif
#endif

namespace nu = bpc::native_unwind;
using nu::Address;
using nu::Kind;
using nu::Stop;

namespace
{
    int failures = 0;
    int checks = 0;
    void Check(bool ok, const char* expression, int line)
    {
        ++checks;
        if (!ok) { std::printf("FAIL native_unwind.cpp:%d: %s\n", line, expression); ++failures; }
    }
#define CHECK(x) Check(!!(x), #x, __LINE__)

    struct Context { Address Rip, Rsp, marker; };
    struct Action
    {
        Address pc, sp;
        nu::Step step = {Stop::Continue, Kind::Metadata, true};
    };
    struct Fake
    {
        std::vector<Action> actions;
        size_t used = 0;
        Address unreadable = 0;
        bool wrongFirst = false;
        bool ReadableSlot(Address sp) const { return sp != unreadable; }
        bool Executable(Address pc) const { return pc >= 0x10000 && pc < 0x20000; }
        nu::Step Unwind(Context& cx, nu::Bounds, bool first)
        {
            if (first != (used == 0)) wrongFirst = true;
            if (used == actions.size()) return {Stop::MissingMetadata, Kind::Metadata, false};
            const auto& a = actions[used++];
            cx.Rip = a.pc; cx.Rsp = a.sp; cx.marker = 0;
            return a.step;
        }
    };

    constexpr nu::Bounds bounds{0x1000, 0x2000};
    constexpr Context original{0x10100, 0x1100, 0x1234};

    void TestPolicy()
    {
        CHECK(bounds.Slot(0x1000));
        CHECK(bounds.Slot(0x1ff8));
        CHECK(!bounds.Slot(0x2000));
        CHECK(!bounds.Slot(0xff8));
        CHECK(!bounds.Slot(0x1001));
        CHECK((!nu::Bounds{0x2000, 0x1000}.Slot(0x1000)));
        CHECK((!nu::Bounds{0, 4}.Slot(0)));
        CHECK((nu::Bounds{0, ~Address{0}}.Slot(~Address{0} - 15)));

        nu::Result result;
        CHECK(result.NeedsFallback());
        Fake good{{{0x10200, 0x1120}, {0x10300, 0x1200}, {0, 0x2000}}};
        Context input = original;
        nu::Walk(input, bounds, good, result);
        CHECK(input.Rip == original.Rip && input.Rsp == original.Rsp && input.marker == original.marker);
        CHECK(good.used == 3 && !good.wrongFirst);
        CHECK(result.count == 3 && result.stop == Stop::StackEnd && !result.NeedsFallback());
        CHECK(result.frames[0].kind == Kind::Exception && result.frames[0].symbolPc == original.Rip);
        CHECK(result.frames[1].pc == 0x10200 && result.frames[1].symbolPc == 0x101ff);
        CHECK(result.frames[2].sp == 0x1200);

        Fake belowBase{{{0x10200, 0x1120}, {0x10300, 0x1200}, {0, 0x1ff0}}};
        nu::Walk(original, bounds, belowBase, result);
        CHECK(belowBase.used == 3 && !belowBase.wrongFirst);
        CHECK(result.count == 3 && result.stop == Stop::StackEnd && !result.NeedsFallback());

        // The original one-page fixture cannot exercise a zero more than a page
        // below StackBase. Use a larger stack for corrupted-return-slot regressions.
        constexpr nu::Bounds wideBounds{0x1000, 0x3000};
        Fake earlyZero{{{0, 0x1120}}};
        nu::Walk(original, wideBounds, earlyZero, result);
        CHECK(result.count == 1 && !result.speculative && result.stop == Stop::AmbiguousZero && result.NeedsFallback());

        // A corrupted return slot can also be close to StackBase. Do not suppress
        // fallback when the first unwind step yields zero, even at the boundary.
        for (Address remaining : {Address{0}, Address{0x10}, Address{0x1000}})
        {
            Fake firstZero{{{0, wideBounds.high - remaining}}};
            nu::Walk(original, wideBounds, firstZero, result);
            CHECK(result.count == 1 && !result.speculative && result.stop == Stop::AmbiguousZero && result.NeedsFallback());
        }

        // Check real-world thread-root offsets and both sides of the inclusive limit.
        for (Address remaining : {Address{0}, Address{0x10}, Address{0x3c0}, Address{0x5f0}, Address{0x1000}})
        {
            Fake nearRoot{{{0x10200, 0x1120}, {0x10300, 0x1200}, {0, wideBounds.high - remaining}}};
            nu::Walk(original, wideBounds, nearRoot, result);
            CHECK(result.count == 3 && !result.speculative && result.stop == Stop::StackEnd && !result.NeedsFallback());
        }
        Fake deepZero{{{0x10200, 0x1120}, {0x10300, 0x1200}, {0, 0x1ff8}}};
        nu::Walk(original, wideBounds, deepZero, result);
        CHECK(result.count == 3 && !result.speculative && result.stop == Stop::AmbiguousZero && result.NeedsFallback());
        CHECK(result.frames[2].pc == 0x10300);

        Fake speculativeRoot{{{0x10200, 0x1128, {Stop::Continue, Kind::AssumedLeaf, true}}, {0, 0x2000}}};
        nu::Walk(original, wideBounds, speculativeRoot, result);
        CHECK(result.count == 2 && result.speculative && result.stop == Stop::AmbiguousZero && result.NeedsFallback());

        Fake assumedZero{{{0, 0x1120, {Stop::Continue, Kind::AssumedLeaf, true}}}};
        nu::Walk(original, bounds, assumedZero, result);
        CHECK(result.count == 1 && result.speculative && result.stop == Stop::AmbiguousZero && result.NeedsFallback());

        for (Address badSp : {Address{0x1100}, Address{0x10f8}, Address{0x1121}, Address{0x2008}})
        {
            Fake badZero{{{0, badSp}}};
            nu::Walk(original, bounds, badZero, result);
            CHECK(result.count == 1 && result.stop == Stop::InvalidCallerStack && result.NeedsFallback());
        }

        for (const auto why : {Stop::MissingMetadata, Stop::InvalidMetadata, Stop::AmbiguousBoundary, Stop::UnwindFailed})
        {
            Fake failed{{{0x10200, 0x1120}, {0x10300, 0x1140, {why, Kind::Metadata, false}}}};
            nu::Walk(original, bounds, failed, result);
            CHECK(result.count == 2 && result.stop == why && result.NeedsFallback());
        }
        for (Address badSp : {Address{0x1100}, Address{0x10f8}, Address{0x1121}, Address{0x2008}, Address{0x2000}})
        {
            Fake bad{{{0x10200, badSp}}};
            nu::Walk(original, bounds, bad, result);
            CHECK(result.count == 1 && result.stop == Stop::InvalidCallerStack && result.NeedsFallback());
        }
        Fake badPc{{{0x42, 0x1120}}};
        nu::Walk(original, bounds, badPc, result);
        CHECK(result.count == 1 && result.stop == Stop::InvalidCallerPc && result.NeedsFallback());
        Fake unreadable{{{0x10200, 0x1120}}}; unreadable.unreadable = 0x1120;
        nu::Walk(original, bounds, unreadable, result);
        CHECK(result.count == 1 && result.stop == Stop::InvalidCallerStack && result.NeedsFallback());
        Fake outside{};
        nu::Walk(Context{original.Rip, 0xff8, 0}, bounds, outside, result);
        CHECK(outside.used == 0 && result.stop == Stop::InvalidContext && result.NeedsFallback());
        Fake executeFault{};
        nu::Walk(Context{0x42, original.Rsp, 0}, bounds, executeFault, result);
        CHECK(executeFault.used == 0 && result.count == 1 && result.frames[0].pc == 0x42);
        CHECK(result.stop == Stop::InvalidContext && result.NeedsFallback());

        Fake leaf{{{0x10200, 0x1120}, {0x10300, 0x1128, {Stop::Continue, Kind::AssumedLeaf, true}},
                   {0x10400, 0x1200}, {0, 0x2000}}};
        nu::Walk(original, bounds, leaf, result);
        CHECK(result.count == 4 && result.stop == Stop::AmbiguousZero && result.NeedsFallback());
        CHECK(!result.frames[1].speculative && result.frames[2].speculative && result.frames[3].speculative);
        CHECK(result.frames[2].kind == Kind::AssumedLeaf && result.frames[3].kind == Kind::Metadata);
        CHECK(std::strstr(nu::Label(result.frames[3]), "speculative") != nullptr);
        leaf.actions.back().sp = 0x1ff0;
        leaf.used = 0;
        nu::Walk(original, bounds, leaf, result);
        CHECK(result.count == 4 && result.speculative && result.stop == Stop::AmbiguousZero && result.NeedsFallback());
        Fake unknownPc{{{0x10200, 0x1120, {Stop::Continue, Kind::Metadata, false}},
                        {0, 0x1ff0, {Stop::Continue, Kind::Metadata, false}}}};
        nu::Walk(original, bounds, unknownPc, result);
        CHECK(!result.speculative && result.frames[1].symbolPc == result.frames[1].pc);
        CHECK(result.count == 2 && result.stop == Stop::StackEnd && !result.NeedsFallback());

        Fake many;
        for (int i = 1; i < nu::kMaxFrames + 5; ++i)
            many.actions.push_back({0x10100 + static_cast<Address>(i), 0x1100 + 8 * static_cast<Address>(i)});
        nu::Walk(original, bounds, many, result);
        CHECK(result.count == nu::kMaxFrames && many.used == nu::kMaxFrames - 1);
        CHECK(result.stop == Stop::FrameLimit && !result.NeedsFallback());
        CHECK(std::strstr(nu::Reason(result.stop), "truncated") != nullptr);
        many.actions[0].step.kind = Kind::AssumedLeaf; many.used = 0;
        nu::Walk(original, bounds, many, result);
        CHECK(result.count == nu::kMaxFrames && result.stop == Stop::FrameLimit && result.NeedsFallback());
        CHECK(result.frames[result.count - 1].speculative);

        result.Reset(Stop::Faulted);
        CHECK(result.count == 0 && !result.speculative && result.NeedsFallback());
    }

#ifdef _WIN32
    // Same production backend, real x64 metadata and captured register context; no PDB needed.
    // Test both the native preferred path and the older API explicitly (e.g. Wine 9).
    __declspec(noinline) void CaptureAndCheck(nu::Win32& api)
    {
#ifdef _MSC_VER
        const auto caller = reinterpret_cast<Address>(_ReturnAddress());
#else
        const auto caller = reinterpret_cast<Address>(__builtin_return_address(0));
#endif
        CONTEXT cx{};
        ::RtlCaptureContext(&cx);
        const auto savedPc = cx.Rip, savedSp = cx.Rsp;
        nu::Result result;
        nu::Walk(cx, nu::Win32::CurrentBounds(), api, result);
        CHECK(cx.Rip == savedPc && cx.Rsp == savedSp);
        CHECK(result.count >= 2);
        if (result.count >= 2)
        {
            CHECK(result.frames[0].pc == savedPc && result.frames[0].sp == savedSp);
            CHECK(result.frames[1].pc == caller);
            CHECK(result.frames[1].kind == Kind::Metadata && !result.frames[1].speculative);
        }
    }

    LONG WINAPI UnsupportedUnwind2(DWORD, DWORD64, DWORD64, PRUNTIME_FUNCTION,
        PCONTEXT cx, PBOOLEAN, PVOID*, PDWORD64, PKNONVOLATILE_CONTEXT_POINTERS,
        PDWORD64, PDWORD64, PEXCEPTION_ROUTINE*, DWORD)
    {
        // A compatibility stub is allowed to leave the temporary context changed.
        cx->Rip = 0;
        cx->Rsp = 0;
        return static_cast<LONG>(0xC0000002u); // STATUS_NOT_IMPLEMENTED
    }

    LONG WINAPI BadStackUnwind2(DWORD, DWORD64, DWORD64, PRUNTIME_FUNCTION,
        PCONTEXT, PBOOLEAN, PVOID*, PDWORD64, PKNONVOLATILE_CONTEXT_POINTERS,
        PDWORD64, PDWORD64, PEXCEPTION_ROUTINE*, DWORD)
    {
        return static_cast<LONG>(0xC0000028u); // STATUS_BAD_STACK
    }

    int unexpectedOldCalls = 0;
    PEXCEPTION_ROUTINE WINAPI UnexpectedOldUnwind(DWORD, DWORD64, DWORD64,
        PRUNTIME_FUNCTION, PCONTEXT, PVOID*, PDWORD64, PKNONVOLATILE_CONTEXT_POINTERS)
    {
        ++unexpectedOldCalls;
        return nullptr;
    }

    __declspec(noinline) void TestBadStack(nu::Win32 api)
    {
        api.unwind2 = &BadStackUnwind2;
        api.unwind1 = &UnexpectedOldUnwind;
        CONTEXT cx{};
        ::RtlCaptureContext(&cx);
        nu::Result result;
        nu::Walk(cx, nu::Win32::CurrentBounds(), api, result);
        CHECK(result.count == 1 && result.stop == Stop::UnwindFailed && result.NeedsFallback());
        CHECK(unexpectedOldCalls == 0);
    }

    __declspec(noinline) void TestWindowsBackend()
    {
        nu::Win32 api;
        // Missing metadata is intentionally not guessed in this test: assert the real first
        // frame, not an arbitrary depth through the Windows or Wine startup thunks.
        api.Init(nullptr);
        CHECK(api.Ready());
        if (!api.Ready()) return;
        CaptureAndCheck(api);
        api.unwind2 = nullptr;
        CaptureAndCheck(api);
        api.unwind2 = &UnsupportedUnwind2;
        CaptureAndCheck(api);
        TestBadStack(api);
    }
#endif
}

int main()
{
    TestPolicy();
#ifdef _WIN32
    TestWindowsBackend();
#endif
    std::printf("native unwind: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
