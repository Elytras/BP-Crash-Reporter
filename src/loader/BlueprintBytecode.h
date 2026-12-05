// Adapted from AssetGen/tools/uasset.py (class W) and AssetGen/Cooked.cpp.
// Copyright (c) 2026 Dmytro Shestopal
// MIT License
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
#pragma once
#include "PackageReader.h"
#include <limits>
#include <span>

namespace bpc::bytecode {
struct FieldPath {
    std::vector<std::string> segments; // serialized order: innermost first
    std::int32_t owner = 0;
    bool operator==(const FieldPath&) const = default;
};
struct Expression {
    std::size_t diskOffset = 0, memoryOffset = 0, diskSize = 0, memorySize = 0;
    std::uint8_t opcode = 0;
};
enum class Receiver { Local, CurrentObject, ExplicitContext, DefaultObject, PersistentFrame };
struct Destination {
    FieldPath field;
    Receiver receiver = Receiver::CurrentObject;
};
struct Write {
    std::size_t diskOffset = 0, memoryOffset = 0;
    std::uint8_t opcode = 0;
    Destination destination;
};
struct Result {
    bool complete = false;
    std::string error;
    std::size_t errorOffset = 0;
    std::vector<Expression> expressions;
    std::vector<Write> writes;
};

// Strict UE4.27 x64 disk/memory grammar port of AssetGen W. A malformed
// expression never causes byte-scanning resynchronization. Publish evidence
// only after consuming the declared stream and matching both sizes.
class Walker {
    std::span<const char> bytes_;
    const package::Tables& tables_;
    std::size_t disk_ = 0, memory_ = 0, expected_;
    Result result_;
    shared::Deadline deadline_;
    static constexpr std::size_t kMaxExpressions = 200000;
    static constexpr unsigned kMaxDepth = 128;
    static constexpr std::size_t kMaxPathText = 4096, kMaxDecodedPathText = 16 * 1024 * 1024;
    std::size_t decodedPathText_ = 0;
    struct Node { std::uint8_t op = 0; std::optional<Destination> target; };

    bool Fail(const char* reason) {
        if (result_.error.empty()) {
            result_.error = reason;
            result_.errorOffset = disk_;
        }
        return false;
    }
    bool Advance(std::size_t disk, std::size_t mem) {
        if (disk > bytes_.size() - disk_ || mem > expected_ - memory_)
            return Fail("truncated operand or memory-size mismatch");
        disk_ += disk;
        memory_ += mem;
        return true;
    }
    template<class T> bool Read(T& value, std::size_t mem = sizeof(T)) {
        const auto start = disk_;
        if (!Advance(sizeof(T), mem)) return false;
        std::memcpy(&value, bytes_.data() + start, sizeof(T));
        return true;
    }
    bool Raw(std::size_t n) { return Advance(n, n); }
    bool Count(std::int32_t& n) {
        return Read(n) && (n >= 0 || Fail("negative operand count"));
    }
    bool Pointer() {
        std::int32_t index = 0;
        return Read(index, 8) && (tables_.ValidIndex(index) || Fail("invalid object index"));
    }
    bool Name() {
        package::Name n;
        return Read(n.index, 0) && Read(n.number, 12) &&
               (tables_.Valid(n) || Fail("invalid FName"));
    }
    bool Path(FieldPath& path) {
        std::int32_t count = 0;
        if (!Read(count, 0) || count < 0 || count > 64) return Fail("invalid field path count");
        std::size_t pathText = 0;
        for (std::int32_t i = 0; i < count; ++i) {
            package::Name n;
            if (!Read(n.index, 0) || !Read(n.number, 0) || !tables_.Valid(n))
                return Fail("invalid field path FName");
            auto text = tables_.Text(n);
            if (text.empty() || text.size() > kMaxPathText - pathText ||
                text.size() > kMaxDecodedPathText - decodedPathText_)
                return Fail("field path text limit");
            pathText += text.size();
            decodedPathText_ += text.size();
            path.segments.push_back(std::move(text));
        }
        return Read(path.owner, 8) &&
               (tables_.ValidIndex(path.owner) || Fail("invalid field path owner"));
    }
    bool CString(bool wide) {
        if (wide) {
            std::uint16_t ch = 0;
            do { if (!Read(ch)) return false; } while (ch);
        } else {
            std::uint8_t ch = 0;
            do { if (!Read(ch)) return false; } while (ch);
        }
        return true;
    }
    static bool Terminator(std::uint8_t op) {
        switch (op) {
        case 0x16: case 0x30: case 0x32: case 0x3a:
        case 0x3c: case 0x3e: case 0x40: case 0x53: case 0x66: return true;
        default: return false;
        }
    }

    bool Expr(Node& node, unsigned depth, bool context, int allowedEnd = -1) {
        if ((result_.expressions.size() & 255) == 0 && shared::Expired(deadline_))
            return Fail("time limit");
        if (depth >= kMaxDepth || result_.expressions.size() >= kMaxExpressions)
            return Fail("expression/depth limit");
        const auto record = result_.expressions.size();
        const auto diskStart = disk_, memStart = memory_;
        if (!Read(node.op)) return false;
        result_.expressions.push_back({diskStart, memStart, 0, 0, node.op});
        if (Terminator(node.op) && node.op != allowedEnd)
            return Fail("unexpected terminator");
        auto child = [&](Node& n, bool ctx) { return Expr(n, depth + 1, ctx); };
        auto one = [&]() { Node n; return child(n, context); };
        auto two = [&]() { return one() && one(); };
        auto seq = [&](std::uint8_t end) {
            for (;;) {
                Node n;
                if (!Expr(n, depth + 1, context, end)) return false;
                if (n.op == end) return true;
            }
        };
        auto field = [&]() { FieldPath ignored; return Path(ignored); };
        auto count = [&]() { std::int32_t n; return Count(n); };
        auto recordWrite = [&](const Node& n) {
            if (n.target && !n.target->field.segments.empty() && n.target->field.owner &&
                n.target->receiver != Receiver::Local)
                result_.writes.push_back({diskStart, memStart, node.op, *n.target});
        };
        bool ok = true;
        switch (node.op) {
        case 0x00: case 0x01: case 0x02: case 0x48: case 0x6c: case 0x33: {
            FieldPath path;
            ok = Path(path);
            if (ok && node.op != 0x33 && node.op != 0x6c) {
                Receiver receiver = context ? Receiver::ExplicitContext : Receiver::CurrentObject;
                if (node.op == 0x00 || node.op == 0x48) receiver = Receiver::Local;
                else if (node.op == 0x02) receiver = Receiver::DefaultObject;
                node.target = Destination{std::move(path), receiver};
            }
            break;
        }
        case 0x04: case 0x51: case 0x4e: case 0x4f: case 0x67: case 0x6d:
            ok = one(); break;
        case 0x06: case 0x4c: case 0x5b: ok = Raw(4); break;
        case 0x07: case 0x18: ok = Raw(4) && one(); break;
        case 0x09: ok = Raw(3) && one(); break;
        case 0x0b: case 0x15: case 0x16: case 0x17: case 0x25: case 0x26:
        case 0x27: case 0x28: case 0x2a: case 0x2d: case 0x30: case 0x32:
        case 0x3a: case 0x3c: case 0x3e: case 0x40: case 0x4d: case 0x50:
        case 0x53: case 0x5a: case 0x5e: case 0x66: break;
        case 0x0f: case 0x14: case 0x43: case 0x44: case 0x5f: case 0x60: {
            FieldPath descriptor;
            Node lhs;
            ok = (node.op != 0x0f || Path(descriptor)) && child(lhs, context) && one();
            // The assignment's actual LHS, not the EX_Let type descriptor,
            // identifies the destination. Unsupported complex lvalues do
            // not acquire a guessed write. Locals are never external writes.
            if (ok) recordWrite(lhs);
            break;
        }
        case 0x13: case 0x2e: case 0x52: case 0x54: case 0x55:
            ok = Pointer() && one(); break;
        case 0x19: case 0x1a: case 0x12: {
            Node object, inner;
            ok = child(object, context) && Raw(4) && field() &&
                 child(inner, context || object.op != 0x17);
            if (ok) node.target = std::move(inner.target);
            break;
        }
        case 0x1b: case 0x45: ok = Name() && seq(0x16); break;
        case 0x1c: case 0x46: case 0x68: ok = Pointer() && seq(0x16); break;
        case 0x63: ok = Pointer() && one() && seq(0x16); break;
        case 0x1d: case 0x1e: ok = Raw(4); break;
        case 0x1f: ok = CString(false); break;
        case 0x34: ok = CString(true); break;
        case 0x20: ok = Pointer(); break;
        case 0x21: case 0x4b: ok = Name(); break;
        case 0x22: case 0x23: ok = Raw(12); break;
        case 0x2b: ok = Raw(40); break;
        case 0x24: case 0x2c: ok = Raw(1); break;
        case 0x29: {
            std::uint8_t type = 0;
            ok = Read(type);
            if (!ok) break;
            switch (type) {
            case 0: break;
            case 1: ok = one() && two(); break;
            case 2: case 3: ok = one(); break;
            case 4: ok = Pointer() && two(); break;
            default: ok = Fail("unsupported text literal"); break;
            }
            break;
        }
        case 0x2f: ok = Pointer() && Raw(4) && seq(0x30); break;
        case 0x31: ok = one() && seq(0x32); break;
        case 0x35: case 0x36: ok = Raw(8); break;
        case 0x38: ok = Raw(1) && one(); break;
        case 0x39: ok = one() && count() && seq(0x3a); break;
        case 0x3b: ok = one() && count() && seq(0x3c); break;
        case 0x3d: ok = field() && count() && seq(0x3e); break;
        case 0x3f: ok = field() && field() && count() && seq(0x40); break;
        case 0x65: ok = field() && count() && seq(0x66); break;
        case 0x42:
            // Struct member access can alias a local, native reference or
            // temporary. Decode it, but do not claim a direct property write.
            ok = field() && one(); break;
        case 0x5c: case 0x62: case 0x6b: ok = two(); break;
        case 0x5d: ok = one(); break;
        case 0x61: ok = Name() && two(); break;
        case 0x64: {
            FieldPath path;
            ok = Path(path) && one();
            if (ok && path.owner && !path.segments.empty())
                result_.writes.push_back({diskStart, memStart, node.op,
                    {std::move(path), Receiver::PersistentFrame}});
            break;
        }
        case 0x69: {
            std::uint16_t cases = 0;
            ok = Read(cases) && Raw(4) && one();
            for (std::uint16_t i = 0; ok && i < cases; ++i)
                ok = one() && Raw(4) && one();
            if (ok) ok = one();
            break;
        }
        case 0x6a: ok = Advance(0, 1); break;
        default: ok = Fail("unknown UE4.27 opcode"); break;
        }
        if (!ok) return false;
        auto& expr = result_.expressions[record];
        expr.diskSize = disk_ - diskStart;
        expr.memorySize = memory_ - memStart;
        return true;
    }
public:
    Walker(std::span<const char> bytes, const package::Tables& tables, std::size_t memorySize,
           shared::Deadline deadline = shared::NoDeadline)
        : bytes_(bytes), tables_(tables), expected_(memorySize), deadline_(deadline) {}

    Result Run() {
        constexpr std::size_t limit = 8 * 1024 * 1024;
        if (shared::Expired(deadline_)) Fail("time limit");
        else if (bytes_.size() > limit || expected_ > limit * 8) Fail("script size limit");
        else if (bytes_.empty() && expected_ == 0) result_.complete = true;
        else {
            bool ended = false;
            while (disk_ < bytes_.size()) {
                Node n;
                if (!Expr(n, 0, false, 0x53)) break;
                if (n.op == 0x53) { ended = true; break; }
            }
            if (result_.error.empty() && ended && disk_ == bytes_.size() && memory_ == expected_)
                result_.complete = true;
            else if (result_.error.empty()) Fail("missing end-of-script or declared-size mismatch");
        }
        if (shared::Expired(deadline_)) { Fail("time limit"); result_.complete = false; }
        if (!result_.complete) {
            result_.writes.clear();
            result_.expressions.clear();
        }
        return std::move(result_);
    }
};

// Exact expression-start mapping only. A pointer into an operand or a
// runtime offset from a different installed function is not a match.
inline const Expression* AtMemoryOffset(const Result& result, std::size_t offset) {
    if (!result.complete) return nullptr;
    const auto it = std::lower_bound(result.expressions.begin(), result.expressions.end(), offset,
        [](const Expression& expr, std::size_t value) { return expr.memoryOffset < value; });
    return it != result.expressions.end() && it->memoryOffset == offset ? &*it : nullptr;
}
} // namespace bpc::bytecode
