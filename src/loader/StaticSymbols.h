#pragma once
// First-stage static evidence only: exact serialized ASCII FString matches
// inside cooked package headers. This deliberately does not claim that a
// matching name is an import, a call site, a write or an executed instruction.
// Replace this matcher with the structured package/bytecode reader when ready.
#include <algorithm>
#include <array>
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

// Index the sought names by their serialized length, then scan each header
// once. A mere substring (including in a longer FString) does not match.
class Matcher {
    std::array<std::vector<std::size_t>, 130> lengths_;
    std::vector<std::string> names_;
public:
    explicit Matcher(const std::vector<Symbol>& symbols) {
        for (const auto& symbol : symbols) {
            auto name = Folded(symbol.name);
            if (!name.empty() && name.size() + 1 < lengths_.size())
                lengths_[name.size() + 1].push_back(names_.size());
            names_.push_back(std::move(name));
        }
    }

    std::vector<std::size_t> Match(const std::vector<char>& bytes) const {
        std::vector<std::size_t> matches;
        // Only ordinary little-endian UE cooked packages, not arbitrary files.
        if (bytes.size() < 4 || static_cast<unsigned char>(bytes[0]) != 0xc1 ||
            static_cast<unsigned char>(bytes[1]) != 0x83 ||
            static_cast<unsigned char>(bytes[2]) != 0x2a ||
            static_cast<unsigned char>(bytes[3]) != 0x9e) return matches;
        std::vector<bool> matched(names_.size());
        for (std::size_t at = 4; at + 4 < bytes.size(); ++at) {
            const auto length = static_cast<unsigned char>(bytes[at]);
            if (length < 2 || length >= lengths_.size() || lengths_[length].empty() ||
                bytes[at + 1] || bytes[at + 2] || bytes[at + 3] ||
                length > bytes.size() - at - 4 || bytes[at + 4 + length - 1]) continue;
            for (const auto i : lengths_[length]) {
                if (matched[i]) continue;
                const auto& name = names_[i];
                if (std::equal(name.begin(), name.end(), bytes.begin() + static_cast<std::ptrdiff_t>(at + 4),
                               [](char a, char b) { return a == Fold(b); })) {
                    matched[i] = true;
                    matches.push_back(i);
                }
            }
        }
        std::sort(matches.begin(), matches.end());
        return matches;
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
