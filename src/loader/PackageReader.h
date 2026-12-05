#pragma once
// Bounded reader for the UE4.27 (object version 522) loose cooked-package
// summary and resource maps. No property or bytecode deserialization.
// Unversioned packages are interpreted using the same UE4.27 layout.
// Unknown versions and inconsistent offsets fail closed.
#include "ExportPayload.h"
#include "AnalysisDeadline.h"
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace bpc::package {
constexpr std::int32_t kMaxRecords = 65536;
constexpr std::size_t kMaxNameUnits = 4096;

struct Cursor {
    const std::vector<char>& data;
    std::size_t at, end;

    bool Skip(std::size_t n) {
        if (at > end || n > end - at) return false;
        at += n;
        return true;
    }

    template<class T> bool Read(T& value) {
        const auto start = at;
        if (!Skip(sizeof(T))) return false;
        // The reporter targets little-endian Windows x64, including Proton.
        std::memcpy(&value, data.data() + start, sizeof(T));
        return true;
    }

    static void Utf8(std::string& out, std::uint32_t cp) {
        if (cp <= 0x7f) out.push_back(static_cast<char>(cp));
        else if (cp <= 0x7ff) {
            out.push_back(static_cast<char>(0xc0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 63)));
        } else if (cp <= 0xffff) {
            out.push_back(static_cast<char>(0xe0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 63)));
            out.push_back(static_cast<char>(0x80 | (cp & 63)));
        } else {
            out.push_back(static_cast<char>(0xf0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 63)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 63)));
            out.push_back(static_cast<char>(0x80 | (cp & 63)));
        }
    }

    bool FString(std::string& out) {
        std::int32_t count = 0;
        if (!Read(count)) return false;
        out.clear();
        if (!count) return true;
        const auto n = static_cast<std::size_t>(count < 0 ?
            -static_cast<std::int64_t>(count) : count);
        if (n > kMaxNameUnits) return false;
        if (count > 0) {
            const auto start = at;
            if (!Skip(n) || data[at - 1] != '\0') return false;
            // UE's positive-length FString is ANSI. Preserve non-ASCII bytes
            // as Latin-1 codepoints rather than emitting malformed UTF-8.
            for (std::size_t i = 0; i + 1 < n; ++i) {
                const auto ch = static_cast<unsigned char>(data[start + i]);
                if (!ch) return false;
                Utf8(out, ch);
            }
            return true;
        }
        for (std::size_t i = 0; i < n; ++i) {
            std::uint16_t unit = 0;
            if (!Read(unit)) return false;
            if (i == n - 1) return unit == 0;
            if (!unit) return false;
            std::uint32_t cp = unit;
            if (unit >= 0xd800 && unit <= 0xdbff) {
                std::uint16_t low = 0;
                if (++i >= n - 1 || !Read(low) || low < 0xdc00 || low > 0xdfff) return false;
                cp = 0x10000 + ((unit - 0xd800u) << 10) + (low - 0xdc00u);
            } else if (unit >= 0xdc00 && unit <= 0xdfff) return false;
            Utf8(out, cp);
        }
        return false;
    }
};

struct Name {
    std::int32_t index = 0, number = 0;
};
struct Import {
    Name classPackage, className, objectName, packageName;
    std::int32_t outer = 0;
};
struct Export {
    std::int32_t classIndex = 0, superIndex = 0, templateIndex = 0, outer = 0;
    Name objectName;
    std::int64_t serialSize = 0, serialOffset = 0;
};
struct Tables {
    std::vector<std::string> names;
    std::vector<Import> imports;
    std::vector<Export> exports;
    std::size_t headerSize = 0;
    bool unversioned = false, editorFiltered = false, unversionedProperties = false;

    bool Valid(Name n) const {
        return n.index >= 0 && static_cast<std::size_t>(n.index) < names.size() && n.number >= 0;
    }
    bool ValidIndex(std::int32_t n) const {
        if (n < 0) return static_cast<std::uint64_t>(-static_cast<std::int64_t>(n)) <= imports.size();
        return static_cast<std::uint64_t>(n) <= exports.size();
    }
    std::string Text(Name n) const {
        if (!Valid(n)) return {};
        auto text = names[static_cast<std::size_t>(n.index)];
        if (n.number) text += "_" + std::to_string(n.number - 1);
        return text;
    }
    // A package import normally names /Game/... (or /Script/...). Follow
    // negative import and positive export indices; do not guess a root from
    // a short name. Bounded traversal prevents cyclic or hostile outer chains.
    std::string Identity(std::int32_t index, const std::string& ownPackage = {}) const {
        std::vector<std::string> parts;
        std::string explicitRoot;
        for (unsigned depth = 0; index && depth < 32; ++depth) {
            if (!ValidIndex(index)) return {};
            if (index < 0) {
                const auto& item = imports[static_cast<std::size_t>(-static_cast<std::int64_t>(index) - 1)];
                parts.push_back(Text(item.objectName));
                index = item.outer;
                if (!editorFiltered && Valid(item.packageName)) {
                    auto root = Text(item.packageName);
                    if (root.starts_with("/")) {
                        if (!explicitRoot.empty() && explicitRoot != root) return {};
                        explicitRoot = std::move(root);
                        if (!index && explicitRoot != parts.back()) parts.push_back(explicitRoot);
                    }
                }
            } else {
                const auto& item = exports[static_cast<std::size_t>(index - 1)];
                parts.push_back(Text(item.objectName));
                index = item.outer;
                if (!index && !ownPackage.empty()) parts.push_back(ownPackage);
            }
        }
        if (index || parts.empty() || !parts.back().starts_with("/") ||
            (!explicitRoot.empty() && explicitRoot != parts.back())) return {};
        std::string result = parts.back();
        for (auto it = parts.rbegin() + 1; it != parts.rend(); ++it) {
            if (it->empty() || it->starts_with("/") || result.size() + it->size() + 1 > 4096) return {};
            result += '.';
            result += *it;
        }
        return result;
    }
};

// Keep UFunction discovery independent of script deserialization. A function
// name or a name-map string is not sufficient: its export class must resolve
// to the actual CoreUObject Function type.
struct FunctionExport {
    std::size_t exportIndex = 0; // zero-based in Tables::exports
    std::string identity;
    std::string declaringObject;
};

inline std::vector<FunctionExport> FindFunctions(const Tables& tables,
                                                  const std::string& ownPackage,
                                                  shared::Deadline deadline = shared::NoDeadline) {
    std::vector<FunctionExport> result;
    std::map<std::int32_t, bool> functionClasses;
    for (std::size_t i = 0; i < tables.exports.size(); ++i) {
        if ((i & 255) == 0 && shared::Expired(deadline)) return {};
        const auto& item = tables.exports[i];
        if (!item.classIndex || !item.outer) continue;
        auto [it, inserted] = functionClasses.try_emplace(item.classIndex, false);
        if (inserted) {
            auto identity = tables.Identity(item.classIndex, ownPackage);
            for (auto& ch : identity)
                if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch + ('a' - 'A'));
            it->second = identity == "/script/coreuobject.function";
        }
        if (!it->second) continue;
        auto owner = tables.Identity(item.outer, ownPackage);
        auto identity = tables.Identity(static_cast<std::int32_t>(i + 1), ownPackage);
        if (!identity.empty() && !owner.empty())
            result.push_back({i, std::move(identity), std::move(owner)});
    }
    return result;
}

// A view into the complete serialized UFunction export, NOT its script
// bytes. The caller must retain the input buffers, and the walker must
// decode the UFunction/UStruct envelope before inspecting expressions.
inline std::optional<std::span<const char>> FunctionPayload(
    const Tables& tables, const FunctionExport& function,
    std::span<const char> asset, std::optional<std::span<const char>> sidecar) {
    if (function.exportIndex >= tables.exports.size()) return std::nullopt;
    const auto& item = tables.exports[function.exportIndex];
    if (!item.serialSize) return std::nullopt;
    return ExportPayload(asset, sidecar, tables.headerSize, item.serialOffset, item.serialSize);
}

inline bool ReadName(Cursor& c, Name& n, const Tables& t) {
    return c.Read(n.index) && c.Read(n.number) && t.Valid(n);
}

struct Region { std::int32_t count = 0, offset = 0; };
inline bool ReadRegion(Cursor& c, Region& r) {
    return c.Read(r.count) && c.Read(r.offset) && r.count >= 0 &&
           r.count <= kMaxRecords && r.offset >= 0;
}

// Only the early summary fields needed for the name/import/export maps are
// consumed. The declared header size and the nearest following table bound
// every table read, independently of any serialized export payload offsets.
inline std::optional<Tables> Parse(const std::vector<char>& bytes,
                                   shared::Deadline deadline = shared::NoDeadline) {
    if (shared::Expired(deadline)) return std::nullopt;
    Cursor c{bytes, 0, bytes.size()};
    std::uint32_t tag = 0, flags = 0;
    std::int32_t legacy = 0, ue3 = 0, version = 0, licensee = 0, customCount = 0, header = 0;
    if (!c.Read(tag) || tag != 0x9e2a83c1u || !c.Read(legacy) ||
        (legacy != -7 && legacy != -6) || !c.Read(ue3) || !c.Read(version) ||
        (version != 0 && version != 522) || !c.Read(licensee) ||
        !c.Read(customCount) || customCount < 0 || customCount > 4096 ||
        !c.Skip(static_cast<std::size_t>(customCount) * 20) ||
        !c.Read(header) || header <= 0 || static_cast<std::size_t>(header) > bytes.size())
        return std::nullopt;
    c.end = static_cast<std::size_t>(header);
    std::string folder, localization;
    Tables tables;
    tables.headerSize = static_cast<std::size_t>(header);
    tables.unversioned = version == 0;
    if (!c.FString(folder) || !c.Read(flags)) return std::nullopt;
    tables.editorFiltered = (flags & 0x80000000u) != 0;
    tables.unversionedProperties = (flags & 0x2000u) != 0;
    Region names, gather, exports, imports, soft;
    std::int32_t depends = 0, searchable = 0, thumbnail = 0;
    if (!ReadRegion(c, names) || (!tables.editorFiltered && !c.FString(localization)) ||
        !ReadRegion(c, gather) || !ReadRegion(c, exports) || !ReadRegion(c, imports) ||
        !c.Read(depends) || !ReadRegion(c, soft) || !c.Read(searchable) || !c.Read(thumbnail))
        return std::nullopt;
    const auto summaryEnd = c.at;
    const std::vector<std::int32_t> offsets{
        names.offset, gather.offset, exports.offset, imports.offset, depends,
        soft.offset, searchable, thumbnail, header
    };
    for (auto offset : offsets) {
        if (offset < 0 || offset > header ||
            (offset && static_cast<std::size_t>(offset) < summaryEnd)) return std::nullopt;
    }
    const auto bound = [&](Region region, std::size_t minStride) -> std::optional<Cursor> {
        if (!region.count) return Cursor{bytes, 0, 0};
        if (!region.offset || region.offset >= header) return std::nullopt;
        auto limit = header;
        for (const auto offset : offsets)
            if (offset > region.offset) limit = (std::min)(limit, offset);
        if (static_cast<std::size_t>(region.count) > static_cast<std::size_t>(limit - region.offset) / minStride)
            return std::nullopt;
        return Cursor{bytes, static_cast<std::size_t>(region.offset), static_cast<std::size_t>(limit)};
    };
    // Empty maps may share offsets. Nonempty resource maps must not alias
    // each other or any other nonempty table.
    const std::vector<Region> regions{names, gather, exports, imports, soft};
    for (std::size_t i = 0; i < regions.size(); ++i)
        if (regions[i].count)
            for (std::size_t j = i + 1; j < regions.size(); ++j)
                if (regions[j].count && regions[i].offset == regions[j].offset) return std::nullopt;
    auto nc = bound(names, 9);
    auto ic = bound(imports, tables.editorFiltered ? 28 : 36);
    auto ec = bound(exports, 104);
    if (!nc || !ic || !ec || (!names.count && (imports.count || exports.count))) return std::nullopt;
    tables.names.reserve(static_cast<std::size_t>(names.count));
    for (std::int32_t i = 0; i < names.count; ++i) {
        if ((i & 255) == 0 && shared::Expired(deadline)) return std::nullopt;
        std::string name;
        // UE4.27 writes a pair of uint16 hashes after every name-map FString.
        if (!nc->FString(name) || name.empty() || !nc->Skip(4)) return std::nullopt;
        tables.names.push_back(std::move(name));
    }
    tables.imports.reserve(static_cast<std::size_t>(imports.count));
    for (std::int32_t i = 0; i < imports.count; ++i) {
        if ((i & 255) == 0 && shared::Expired(deadline)) return std::nullopt;
        Import item;
        if (!ReadName(*ic, item.classPackage, tables) || !ReadName(*ic, item.className, tables) ||
            !ic->Read(item.outer) || !ReadName(*ic, item.objectName, tables) ||
            (!tables.editorFiltered && !ReadName(*ic, item.packageName, tables))) return std::nullopt;
        tables.imports.push_back(item);
    }
    tables.exports.reserve(static_cast<std::size_t>(exports.count));
    for (std::int32_t i = 0; i < exports.count; ++i) {
        if ((i & 255) == 0 && shared::Expired(deadline)) return std::nullopt;
        Export item;
        if (!ec->Read(item.classIndex) || !ec->Read(item.superIndex) || !ec->Read(item.templateIndex) ||
            !ec->Read(item.outer) || !ReadName(*ec, item.objectName, tables) ||
            !ec->Skip(4) || !ec->Read(item.serialSize) || !ec->Read(item.serialOffset) ||
            item.serialSize < 0 || item.serialOffset < 0 ||
            (item.serialSize && item.serialOffset < header) ||
            !ec->Skip(60)) return std::nullopt;
        tables.exports.push_back(item);
    }
    for (const auto& item : tables.imports)
        if (!tables.ValidIndex(item.outer)) return std::nullopt;
    for (const auto& item : tables.exports)
        if (!tables.ValidIndex(item.classIndex) || !tables.ValidIndex(item.superIndex) ||
            !tables.ValidIndex(item.templateIndex) || !tables.ValidIndex(item.outer)) return std::nullopt;
    return tables;
}
} // namespace bpc::package
