#pragma once
// Static evidence from decoded UE4.27 name and resource maps. Imports
// establish a serialized relationship, not an executed call or property write.
#include "PackageReader.h"
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cmath>
#include <charconv>
#include <map>
#include <regex>
#include <set>
#include <utility>
#include <tuple>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace bpc::symbols {
struct Symbol {
    std::string name;
    int relevance = 0;
    std::set<std::string> identities; // lowercase package-qualified crash symbols
    bool hasUnqualifiedEvidence = false;
};

inline char Fold(char c) {
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c;
}

inline std::string Folded(std::string text) {
    for (auto& ch : text) ch = Fold(ch);
    return text;
}

// Stack order is innermost first. These are heuristic relevance tiers, not probabilities.
inline int FrameRelevance(std::size_t depth) {
    return depth <= 2 ? 3 : depth <= 4 ? 2 : 1;
}

inline std::vector<Symbol> FromReport(const std::string& report,
                                      shared::Deadline deadline = shared::NoDeadline) {
    constexpr std::size_t kMaxSymbols = 24, kMaxLines = 150000;
    std::vector<Symbol> result;
    std::map<std::string, std::size_t> seen;
    const auto add = [&](std::string name, int relevance, std::string identity = {}) {
        if (name.size() < 3 || name.size() > 128) return;
        auto key = Folded(name);
        if (key.starts_with("executeubergraph") || key.starts_with("callfunc_") ||
            key == "none" || key == "receivepreconstruct" || key == "preconstruct" ||
            key == "receivetick" || key == "receivebeginplay" || key == "receiveendplay" ||
            key == "userconstructionscript" || key == "construct" || key == "destruct" ||
            key == "oninitialized" || key == "tick" || key == "receivehit" ||
            key == "receiveactorbeginoverlap" || key == "receiveactorendoverlap" ||
            key == "receivedestroyed" || key == "receiveanydamage" ||
            key == "receivepointdamage" || key == "receiveradialdamage") return;
        if (const auto it = seen.find(key); it != seen.end()) {
            auto& symbol = result[it->second];
            symbol.relevance = (std::max)(symbol.relevance, relevance);
            if (identity.empty()) symbol.hasUnqualifiedEvidence = true;
            else symbol.identities.insert(Folded(std::move(identity)));
        } else if (result.size() < 256) {
            seen.emplace(std::move(key), result.size());
            Symbol symbol;
            symbol.name = std::move(name);
            symbol.relevance = relevance;
            symbol.hasUnqualifiedEvidence = identity.empty();
            if (!identity.empty()) symbol.identities.insert(Folded(std::move(identity)));
            result.push_back(std::move(symbol));
        }
    };
    const std::regex frame(R"(^#[0-9]+\s+(/(?:Game|Engine)/[A-Za-z0-9_./-]+\.[A-Za-z0-9_]+):([A-Za-z0-9_]+))");
    const std::regex pending(R"(^callee\s*:\s*(/(?:Game|Engine)/[A-Za-z0-9_./-]+\.[A-Za-z0-9_]+):([A-Za-z0-9_]+))");
    const std::regex missingFunction(R"(^assert\s*:\s*.*Failed to find function ([A-Za-z0-9_]+) in ([A-Za-z0-9_]+)(?:\s|$))");
    const std::regex missingSuper(R"(^assert\s*:\s*.*Could not find SuperStruct ([A-Za-z0-9_]+) to create ([A-Za-z0-9_]+)(?:\s|$))");
    const std::regex objectLocal(R"(^\s*(?:local|in|out|in/out|ret)\s+[^=]{1,256}=\s*([A-Za-z0-9_]+_C)')");
    const std::regex badReturn(R"(^\s*(?:local|in|out|in/out|ret)\s+CallFunc_([A-Za-z0-9_]+)_ReturnValue(?:_[0-9]+)?\s*=\s*0x[0-9a-fA-F]+\s+<bad>)");
    const auto addFrame = [&](const std::smatch& m, int relevance) {
        const auto owner = m[1].str();
        const auto function = m[2].str();
        add(owner.substr(owner.find_last_of('.') + 1), relevance, owner);
        add(function, relevance, owner + "." + function);
    };
    bool inStack = false, inPending = false;
    std::size_t depth = 0, lines = 0;
    std::istringstream input(report);
    for (std::string line; lines++ < kMaxLines && std::getline(input, line);) {
        if ((lines & 255) == 0 && shared::Expired(deadline)) break;
        if (line.starts_with("--- ")) {
            inStack = line.starts_with("--- blueprint call stack");
            inPending = line.starts_with("--- pending call");
            if (inStack) depth = 0;
            continue;
        }
        if (line.size() > 4096) continue;
        std::smatch m;
        if (!inStack && !inPending && line.starts_with("assert")) {
            if (std::regex_search(line, m, missingFunction)) {
                add(m[1].str(), 3); add(m[2].str(), 2);
            } else if (std::regex_search(line, m, missingSuper)) {
                add(m[1].str(), 3); add(m[2].str(), 2);
            }
            continue;
        }
        if (!inStack && !inPending) continue;
        if (inStack && std::regex_search(line, m, frame)) {
            if (++depth <= 8) {
                addFrame(m, FrameRelevance(depth));
            }
        } else if (inStack && depth > 0 && depth <= 8) {
            if (std::regex_search(line, m, badReturn)) add(m[1].str(), FrameRelevance(depth));
            if (std::regex_search(line, m, objectLocal)) add(m[1].str(), FrameRelevance(depth));
        } else if (inPending && std::regex_search(line, m, pending)) {
            addFrame(m, 3);
        }
    }
    std::stable_sort(result.begin(), result.end(), [](const Symbol& a, const Symbol& b) {
        return a.relevance > b.relevance;
    });
    if (result.size() > kMaxSymbols) result.resize(kMaxSymbols);
    return result;
}

// Keep full frame identities and reported script sizes separately from
// short-name ranking. ExecuteUbergraph names are noisy ranking symbols but
// remain valid exact offset-mapping targets.
struct FrameInstruction {
    std::size_t frame = 0, offset = 0, scriptSize = 0;
    std::string identity, opcode;
};

inline std::vector<FrameInstruction> FrameInstructions(const std::string& report,
                                                       shared::Deadline deadline = shared::NoDeadline) {
    constexpr std::size_t limit = 16;
    std::vector<FrameInstruction> result;
    std::optional<FrameInstruction> current;
    const std::regex frame(R"(^#([0-9]+)\s+(/(?:Game|Engine)/[A-Za-z0-9_./-]+\.[A-Za-z0-9_]+):([A-Za-z0-9_]+)\s*$)");
    const std::regex instruction(R"(^\s*offset\s*:\s*0x([0-9a-fA-F]+)\s*/\s*0x([0-9a-fA-F]+)\s+(EX_[A-Za-z0-9_]+)(?:\s|$))");
    const auto number = [](const std::string& text, int base, std::size_t& out) {
        const auto parsed = std::from_chars(text.data(), text.data() + text.size(), out, base);
        return parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size();
    };
    bool inStack = false;
    std::istringstream input(report);
    for (std::string line; result.size() < limit && !shared::Expired(deadline) &&
                           std::getline(input, line);) {
        if (line.starts_with("--- ")) {
            inStack = line.starts_with("--- blueprint call stack");
            current.reset();
            continue;
        }
        if (!inStack) continue;
        if (line.starts_with("#")) {
            current.reset();
            std::smatch m;
            std::size_t index = 0;
            if (line.size() <= 4096 && std::regex_search(line, m, frame) &&
                number(m[1].str(), 10, index) && index < limit)
                current = FrameInstruction{index, 0, 0, m[2].str() + "." + m[3].str(), {}};
            continue;
        }
        if (!current || line.size() > 4096) continue;
        std::smatch m;
        if (!std::regex_search(line, m, instruction)) continue;
        if (number(m[1].str(), 16, current->offset) &&
            number(m[2].str(), 16, current->scriptSize) && current->offset < current->scriptSize &&
            current->scriptSize <= 64 * 1024 * 1024) {
            current->opcode = m[3].str();
            result.push_back(std::move(*current));
        }
        current.reset();
    }
    return result;
}

enum class Kind { NameMap, Export, Import };
struct Match {
    std::size_t symbol = 0;
    Kind kind = Kind::NameMap;
    std::string identity;
    std::string type;
    bool qualified = false;
};
inline const char* Label(Kind kind) {
    switch (kind) {
    case Kind::Import: return "resolved_import";
    case Kind::Export: return "export_definition";
    default: return "name_map";
    }
}
inline double Strength(const Match& match) {
    if (match.kind == Kind::NameMap || match.type == "ambiguous") return 1.0;
    const auto base = match.kind == Kind::Import ? 2.0 : 1.5;
    return match.qualified ? base + 1.0 : base;
}

class Matcher {
    std::map<std::string, std::size_t> names_;
    const std::vector<Symbol>& symbols_;
public:
    explicit Matcher(const std::vector<Symbol>& symbols) : symbols_(symbols) {
        for (std::size_t i = 0; i < symbols.size(); ++i)
            names_.emplace(Folded(symbols[i].name), i);
    }

    std::vector<Match> MatchTables(const package::Tables& tables,
                                   const std::string& ownPackage,
                                   shared::Deadline deadline = shared::NoDeadline) const {
        std::map<std::size_t, Match> best;
        // Keep distinct qualified identities and kinds. A short-name
        // collision between two known frame identities is not uncertainty.
        std::map<std::tuple<std::size_t, Kind, std::string>, Match> exact;
        std::set<std::size_t> exactSymbols;
        const auto add = [&](const std::string& name, Kind kind, std::string identity, std::string type) {
            const auto wanted = names_.find(Folded(name));
            if (wanted == names_.end()) return;
            const auto& symbol = symbols_[wanted->second];
            const bool qualified = kind != Kind::NameMap &&
                                   symbol.identities.contains(Folded(identity));
            // An explicitly qualified crash symbol must not gain import or
            // export weight from an unrelated class with the same short name.
            if (kind != Kind::NameMap && !qualified && !symbol.hasUnqualifiedEvidence) return;
            Match candidate{wanted->second, kind, std::move(identity), std::move(type), qualified};
            if (qualified) {
                auto key = std::make_tuple(candidate.symbol, candidate.kind, Folded(candidate.identity));
                exact.try_emplace(std::move(key), std::move(candidate));
                exactSymbols.insert(wanted->second);
                return;
            }
            auto [it, inserted] = best.try_emplace(wanted->second, candidate);
            if (inserted) return;
            // Keep the original kind/qualification when ambiguity is recorded
            // so that a third matching identity cannot clear that ambiguity.
            const auto priority = [](const Match& value) {
                return value.kind == Kind::NameMap ? 0 :
                    (value.qualified ? 4 : 0) + (value.kind == Kind::Import ? 2 : 1);
            };
            if (priority(candidate) > priority(it->second))
                it->second = std::move(candidate);
            else if (priority(candidate) == priority(it->second) &&
                     candidate.kind != Kind::NameMap &&
                     Folded(it->second.identity) != Folded(candidate.identity)) {
                it->second.identity = "multiple_matching_identities";
                it->second.type = "ambiguous";
            }
        };
        std::size_t namesRead = 0;
        for (const auto& name : tables.names) {
            if ((namesRead++ & 255) == 0 && shared::Expired(deadline)) return {};
            add(name, Kind::NameMap, {}, {});
        }
        for (std::size_t i = 0; i < tables.imports.size(); ++i) {
            if ((i & 255) == 0 && shared::Expired(deadline)) return {};
            const auto& item = tables.imports[i];
            const auto name = tables.Text(item.objectName);
            if (!names_.contains(Folded(name))) continue;
            const auto identity = tables.Identity(-static_cast<std::int32_t>(i + 1), ownPackage);
            if (!identity.empty())
                add(name, Kind::Import, identity, tables.Text(item.className));
        }
        for (std::size_t i = 0; i < tables.exports.size(); ++i) {
            if ((i & 255) == 0 && shared::Expired(deadline)) return {};
            const auto& item = tables.exports[i];
            const auto name = tables.Text(item.objectName);
            if (!names_.contains(Folded(name))) continue;
            const auto identity = tables.Identity(static_cast<std::int32_t>(i + 1), ownPackage);
            if (!identity.empty())
                add(name, Kind::Export, identity, tables.Identity(item.classIndex, ownPackage));
        }
        std::vector<Match> result;
        for (auto& [index, match] : best)
            if (!exactSymbols.contains(index)) result.push_back(std::move(match));
        for (auto& [key, match] : exact) result.push_back(std::move(match));
        std::stable_sort(result.begin(), result.end(), [](const auto& a, const auto& b) {
            return a.symbol < b.symbol;
        });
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
