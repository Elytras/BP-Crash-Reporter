#pragma once

#include <cstddef>
#include <cstdint>

namespace bpc::native_unwind
{
    using Address = std::uint64_t;
    constexpr int kMaxFrames = 40;
    constexpr Address kSlot = 8; // Windows x64 stack slot, independent of the test host.

    struct Bounds
    {
        Address low, high; // [low, high)
        bool Slot(Address sp) const
        {
            return high > low && high - low >= kSlot && sp >= low &&
                   sp <= high - kSlot && (sp & (kSlot - 1)) == 0;
        }
        bool Progress(Address oldSp, Address newSp) const
        {
            return newSp > oldSp && newSp <= high && (newSp & (kSlot - 1)) == 0;
        }
    };

    enum class Stop
    {
        NotAttempted, Continue, ApiUnavailable, StackOverflow, IncompleteContext, Faulted,
        InvalidContext, MissingMetadata, InvalidMetadata, AmbiguousBoundary, UnwindFailed,
        InvalidCallerStack, InvalidCallerPc, AmbiguousZero, StackEnd, FrameLimit
    };
    enum class Kind { Exception, Metadata, AssumedLeaf };
    struct Frame
    {
        Address pc, sp, symbolPc;
        Kind kind;
        bool speculative;
    };
    struct Result
    {
        Frame frames[kMaxFrames];
        int count = 0;
        Stop stop = Stop::NotAttempted;
        bool speculative = false;

        void Reset(Stop why = Stop::NotAttempted)
        {
            count = 0;
            stop = why;
            speculative = false;
        }
        // A frame budget is a deliberate truncation, not proof of reaching the root.
        bool NeedsFallback() const
        {
            return speculative || (stop != Stop::StackEnd && stop != Stop::FrameLimit);
        }
    };

    struct Step
    {
        // Continue means the backend successfully produced a candidate caller.
        Stop failure;
        Kind kind;
        bool knownReturnAddress; // false for a machine frame or unknown PC provenance.
    };

    inline const char* Reason(Stop stop)
    {
        switch (stop)
        {
        case Stop::NotAttempted:      return "not attempted";
        case Stop::Continue:          return "walk in progress";
        case Stop::ApiUnavailable:    return "unwind exports unavailable";
        case Stop::StackOverflow:     return "skipped on stack overflow";
        case Stop::IncompleteContext: return "missing control or integer registers";
        case Stop::Faulted:           return "unwind pass faulted";
        case Stop::InvalidContext:    return "invalid or unreadable frame context";
        case Stop::MissingMetadata:   return "missing metadata; leaf not established";
        case Stop::InvalidMetadata:   return "invalid function table entry";
        case Stop::AmbiguousBoundary: return "ambiguous function boundary";
        case Stop::UnwindFailed:      return "OS unwinder failed";
        case Stop::InvalidCallerStack:return "invalid caller stack pointer";
        case Stop::InvalidCallerPc:   return "caller PC not executable";
        case Stop::AmbiguousZero:     return "zero caller PC after speculative unwind";
        case Stop::StackEnd:          return "zero caller PC; end of stack";
        case Stop::FrameLimit:        return "frame limit reached; trace truncated";
        }
        return "unknown";
    }

    inline const char* Label(const Frame& f)
    {
        if (f.kind == Kind::Exception) return "exception context";
        if (f.kind == Kind::AssumedLeaf) return "assumed leaf; speculative";
        return f.speculative ? "metadata after assumed leaf; speculative" : "unwind metadata";
    }

    // Kept independent of Win32 so the same decision logic can be regression-tested without
    // a game, PDB, or even a Windows host. The backend owns all memory and OS calls. A caller
    // must guard those calls with SEH in a crash handler. Result is caller-owned so partial
    // frames survive a fault; no heap allocation or mutation of the original context.
    template <class Context, class Backend>
    void Walk(const Context& original, Bounds bounds, Backend& backend, Result& result)
    {
        result.Reset(Stop::Faulted);
        Context cx = original;
        result.frames[result.count++] = {cx.Rip, cx.Rsp, cx.Rip, Kind::Exception, false};
        for (int i = 1; i < kMaxFrames; ++i)
        {
            const Address oldSp = cx.Rsp;
            if (!bounds.Slot(oldSp) || !backend.ReadableSlot(oldSp) || !backend.Executable(cx.Rip))
            {
                result.stop = Stop::InvalidContext;
                return;
            }
            const Step step = backend.Unwind(cx, bounds, i == 1);
            if (step.failure != Stop::Continue)
            {
                result.stop = step.failure;
                return;
            }
            if (!bounds.Progress(oldSp, cx.Rsp))
            {
                result.stop = Stop::InvalidCallerStack;
                return;
            }
            if (step.kind == Kind::AssumedLeaf) result.speculative = true;
            if (!cx.Rip)
            {
                // A thread's initial frame can end below StackBase. A validated metadata
                // step returning zero terminates a clean walk, but an assumed leaf taints
                // every dependent frame and must not suppress the fallback scanner.
                result.stop = step.kind == Kind::Metadata && !result.speculative
                    ? Stop::StackEnd : Stop::AmbiguousZero;
                return;
            }
            if (!bounds.Slot(cx.Rsp) || !backend.ReadableSlot(cx.Rsp))
            {
                result.stop = Stop::InvalidCallerStack;
                return;
            }
            if (!backend.Executable(cx.Rip))
            {
                result.stop = Stop::InvalidCallerPc;
                return;
            }
            const Address symbolPc = step.knownReturnAddress ? cx.Rip - 1 : cx.Rip;
            result.frames[result.count++] = {cx.Rip, cx.Rsp, symbolPc, step.kind, result.speculative};
        }
        result.stop = Stop::FrameLimit;
    }
}
