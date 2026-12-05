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
#include "BlueprintBytecode.h"
#include <string_view>

namespace bpc::bytecode {
struct ScriptView {
    std::span<const char> bytes;
    std::size_t memorySize = 0, exportOffset = 0;
};

// UE4.27 cooked, tagged UStruct/UFunction envelope, adapted from
// AssetGen's ReadStructHead/ReadFunctionLayout. No speculative scan for
// plausible size words. Unversioned property schemas are not inferred.
class FunctionReader {
    std::span<const char> bytes_;
    const package::Tables& tables_;
    std::size_t at_ = 0;
    shared::Deadline deadline_;
    bool Skip(std::size_t n) {
        if (n > bytes_.size() - at_) return false;
        at_ += n;
        return true;
    }
    template<class T> bool Read(T& value) {
        const auto start = at_;
        if (!Skip(sizeof(T))) return false;
        std::memcpy(&value, bytes_.data() + start, sizeof(T));
        return true;
    }
    bool Name(std::string* out = nullptr) {
        package::Name name;
        if (!Read(name.index) || !Read(name.number) || !tables_.Valid(name)) return false;
        if (out) {
            *out = tables_.Text(name);
            for (char& ch : *out)
                if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch + ('a' - 'A'));
        }
        return true;
    }
    bool Index() {
        std::int32_t i;
        return Read(i) && tables_.ValidIndex(i);
    }
    bool Count(std::int32_t& n, std::size_t minBytes) {
        return Read(n) && n >= 0 && n <= package::kMaxRecords &&
            static_cast<std::size_t>(n) <= (bytes_.size() - at_) / minBytes;
    }
    bool GuidFlag(bool wide) {
        std::uint32_t flag = 0;
        if (wide) { if (!Read(flag)) return false; }
        else { std::uint8_t b = 0; if (!Read(b)) return false; flag = b; }
        return flag <= 1 && (!flag || Skip(16));
    }
    bool Tags() {
        for (std::int32_t n = 0; n < package::kMaxRecords; ++n) {
            if ((n & 255) == 0 && shared::Expired(deadline_)) return false;
            std::string name, type;
            if (!Name(&name)) return false;
            if (name == "none") return true;
            std::int32_t size = 0, arrayIndex = 0;
            if (!Name(&type) || !Read(size) || size < 0 ||
                !Read(arrayIndex) || arrayIndex < 0) return false;
            if (type == "structproperty") { if (!Name() || !Skip(16)) return false; }
            else if (type == "boolproperty") { if (!Skip(1)) return false; }
            else if (type == "byteproperty" || type == "enumproperty" ||
                     type == "arrayproperty" || type == "setproperty") {
                if (!Name()) return false;
            } else if (type == "mapproperty") { if (!Name() || !Name()) return false; }
            if (!GuidFlag(false) || !Skip(static_cast<std::size_t>(size))) return false;
        }
        return false;
    }
    bool Property(unsigned depth) {
        if (depth > 8) return false;
        std::string type;
        if (!Name(&type) || !Name() || !Skip(4 + 4 + 4 + 8 + 2) ||
            !Name() || !Skip(1)) return false;
        constexpr std::string_view plain[] = {
            "int8property", "int16property", "intproperty", "int64property",
            "uint16property", "uint32property", "uint64property", "floatproperty",
            "doubleproperty", "strproperty", "nameproperty", "textproperty"};
        constexpr std::string_view oneIndex[] = {
            "objectproperty", "weakobjectproperty", "lazyobjectproperty", "softobjectproperty",
            "interfaceproperty", "structproperty", "byteproperty", "delegateproperty",
            "multicastinlinedelegateproperty", "multicastsparsedelegateproperty"};
        for (auto s : plain) if (s == type) return true;
        for (auto s : oneIndex) if (s == type) return Index();
        if (type == "classproperty" || type == "softclassproperty") return Index() && Index();
        if (type == "boolproperty") return Skip(6);
        if (type == "fieldpathproperty") return Name();
        if (type == "enumproperty") return Index() && Property(depth + 1);
        if (type == "arrayproperty" || type == "setproperty") return Property(depth + 1);
        if (type == "mapproperty") return Property(depth + 1) && Property(depth + 1);
        return false;
    }
public:
    FunctionReader(std::span<const char> bytes, const package::Tables& tables,
                   shared::Deadline deadline = shared::NoDeadline)
        : bytes_(bytes), tables_(tables), deadline_(deadline) {}

    std::optional<ScriptView> ReadScript() {
        if (shared::Expired(deadline_) || !tables_.editorFiltered || tables_.unversionedProperties) return std::nullopt;
        if (!Tags() || !GuidFlag(true) || !Index()) return std::nullopt;
        std::int32_t children = 0, properties = 0;
        if (!Count(children, 4)) return std::nullopt;
        for (std::int32_t i = 0; i < children; ++i) if (!Index()) return std::nullopt;
        if (!Count(properties, 47)) return std::nullopt;
        for (std::int32_t i = 0; i < properties; ++i) {
            if (((i & 255) == 0 && shared::Expired(deadline_)) || !Property(0)) return std::nullopt;
        }
        std::int32_t mem = 0, stored = 0;
        if (!Read(mem) || !Read(stored) || mem < 0 || stored < 0) return std::nullopt;
        const auto start = at_;
        if (!Skip(static_cast<std::size_t>(stored))) return std::nullopt;
        std::uint32_t flags = 0;
        if (!Read(flags) || ((flags & 0x40) && !Skip(2)) ||
            !Index() || !Skip(4) || at_ != bytes_.size()) return std::nullopt;
        return ScriptView{bytes_.subspan(start, static_cast<std::size_t>(stored)),
                          static_cast<std::size_t>(mem), start};
    }
};
} // namespace bpc::bytecode
