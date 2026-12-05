#pragma once
// Static evidence from decoded UE4.27 name and resource maps. Imports
// establish a serialized relationship, not an executed call or property write.
#include "PackageReader.h"
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cmath>
#include <map>
#include <regex>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace bpc::symbols {
struct Symbol {
    std::string name;
    int relevance = 0;
};

inline char Fold(char c) {
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c;
}

inline std::string Folded(std::string text) {
    for (auto& ch : text) ch = Fold(ch);
    return text;
}

inline std::vector<Symbol> FromReport(const std::string& report) {
    constexpr std::size_t kMaxSymbols = 24, kMaxLines = 150000;
    std::vector<Symbol> result;
    std::map<std::string, std::size_t> seen;
    const auto add = [&](std::string name, int relevance) {
        if (name.size() < 3 || name.size() > 128) return;
        auto key = Folded(name);
        if (key.starts_with("executeubergraph") || key.starts_with("callfunc_") ||
            key == "none" || key == "receivepreconstruct" || key == "preconstruct") return;
        if (const auto it = seen.find(key); it != seen.end()) {
            result[it->second].relevance = (std::max)(result[it->second].relevance, relevance);
        } else if (result.size() < 256) {
            seen.emplace(std::move(key), result.size());
            result.push_back({std::move(name), relevance});
        }
    };
    const std::regex frame(R"(^#[0-9]+\s+/(?:Game|Engine)/[A-Za-z0-9_./-]+\.([A-Za-z0-9_]+):([A-Za-z0-9_]+))");
    const std::regex pending(R"(^callee\s*:\s*/(?:Game|Engine)/[A-Za-z0-9_./-]+\.([A-Za-z0-9_]+):([A-Za-z0-9_]+))");
    const std::regex objectLocal(R"(^\s*(?:local|in|out|in/out|ret)\s+[^=]{1,256}=\s*([A-Za-z0-9_]+_C)')");
    const std::regex badReturn(R"(^\s*(?:local|in|out|in/out|ret)\s+CallFunc_([A-Za-z0-9_]+)_ReturnValue(?:_[0-9]+)?\s*=\s*0x[0-9a-fA-F]+\s+<bad>)");
    bool inStack = false, inPending = false;
    std::size_t depth = 0, lines = 0;
    std::istringstream input(report);
    for (std::string line; lines++ < kMaxLines && std::getline(input, line);) {
        if (line.starts_with("--- ")) {
            inStack = line.starts_with("--- blueprint call stack");
            inPending = line.starts_with("--- pending call");
            if (inStack) depth = 0;
            continue;
        }
        if ((!inStack && !inPending) || line.size() > 4096) continue;
        std::smatch m;
        if (inStack && std::regex_search(line, m, frame)) {
            if (++depth <= 8) {
                add(m[1].str(), 1);
                add(m[2].str(), depth <= 2 ? 2 : 1);
            }
        } else if (inStack && depth > 0 && depth <= 8) {
            if (std::regex_search(line, m, badReturn)) add(m[1].str(), 3);
            if (std::regex_search(line, m, objectLocal)) add(m[1].str(), 1);
        } else if (inPending && std::regex_search(line, m, pending)) {
            add(m[1].str(), 1);
            add(m[2].str(), 3);
        }
    }
    std::stable_sort(result.begin(), result.end(), [](const Symbol& a, const Symbol& b) {
        return a.relevance > b.relevance;
    });
    if (result.size() > kMaxSymbols) result.resize(kMaxSymbols);
    return result;
}

enum class Kind { NameMap, Export, Import };
struct Match {
    std::size_t symbol = 0;
    Kind kind = Kind::NameMap;
    std::string identity;
    std::string type;
};
inline const char* Label(Kind kind) {
    switch (kind) {
    case Kind::Import: return "resolved_import";
    case Kind::Export: return "export_definition";
    default: return "name_map";
    }
}
inline double Strength(Kind kind) {
    return kind == Kind::Import ? 3.0 : kind == Kind::Export ? 2.0 : 1.0;
}

class Matcher {
    std::map<std::string, std::size_t> names_;
public:
    explicit Matcher(const std::vector<Symbol>& symbols) {
        for (std::size_t i = 0; i < symbols.size(); ++i)
            names_.emplace(Folded(symbols[i].name), i);
    }

    std::vector<Match> MatchTables(const package::Tables& tables,
                                   const std::string& ownPackage) const {
        std::map<std::size_t, Match> best;
        const auto add = [&](const std::string& name, Kind kind, std::string identity, std::string type) {
            const auto wanted = names_.find(Folded(name));
            if (wanted == names_.end()) return;
            auto [it, inserted] = best.try_emplace(wanted->second,
                Match{wanted->second, kind, identity, type});
            if (inserted) return;
            if (Strength(kind) > Strength(it->second.kind))
                it->second = {wanted->second, kind, std::move(identity), std::move(type)};
            else if (kind == it->second.kind && kind != Kind::NameMap &&
                     it->second.identity != identity) {
                // Multiple distinct object identities share the crash's short
                // symbol. Do not select one arbitrarily or score it twice.
                it->second.identity = "multiple_matching_identities";
                it->second.type = "ambiguous";
            }
        };
        for (const auto& name : tables.names)
            add(name, Kind::NameMap, {}, {});
        for (std::size_t i = 0; i < tables.imports.size(); ++i) {
            const auto& item = tables.imports[i];
            const auto name = tables.Text(item.objectName);
            if (!names_.contains(Folded(name))) continue;
            const auto identity = tables.Identity(-static_cast<std::int32_t>(i + 1), ownPackage);
            if (!identity.empty())
                add(name, Kind::Import, identity, tables.Text(item.className));
        }
        for (std::size_t i = 0; i < tables.exports.size(); ++i) {
            const auto& item = tables.exports[i];
            const auto name = tables.Text(item.objectName);
            if (!names_.contains(Folded(name))) continue;
            const auto identity = tables.Identity(static_cast<std::int32_t>(i + 1), ownPackage);
            if (!identity.empty())
                add(name, Kind::Export, identity, tables.Identity(item.classIndex, ownPackage));
        }
        std::vector<Match> result;
        for (auto& [index, match] : best) result.push_back(std::move(match));
        return result;
    }
};

// Rarity is relative to the successfully inspected package copies, not a
// probability. Common names have a baseline weight, rarer names rank higher.
inline double Weight(int relevance, std::size_t inspected, std::size_t hits) {
    if (!hits || hits > inspected) return 0.0;
    return relevance * (1.0 + std::log2((static_cast<double>(inspected) + 1.0) /
                                        (static_cast<double>(hits) + 1.0)));
}
} // namespace bpc::symbols
