#include "MintfixedContext.h"
#include "FileModifiedUnixMs.h"
#include "AnalysisCommon.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <optional>
#include <cstdint>
#include <fstream>
#include <iterator>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace bpc::mintfixed {
namespace {
using Json = nlohmann::json;
constexpr std::size_t kMaxJsonBytes = 64 * 1024 * 1024;
constexpr std::size_t kMaxMods = 4096;
constexpr std::size_t kMaxPackagesPerPak = 65536;
constexpr std::size_t kMaxPaksPerMod = 64;
constexpr std::size_t kMaxTotalPackages = 300000;
constexpr unsigned kMaxDepth = 24;
constexpr std::size_t kMaxObjectFields = 128;

// Preserve the parser's byte offset and a fixed diagnostic category without
// copying its message: what() can include arbitrary manifest input.
std::string JsonError(const Json::exception& error) {
    std::string detail = "error " + std::to_string(error.id);
    if (const auto* parse = dynamic_cast<const Json::parse_error*>(&error)) {
        detail += ", byte " + std::to_string(parse->byte);
        const std::string_view message(parse->what());
        // Only emit fixed vocabulary, not the surrounding input/token excerpt.
        if (message.find("unexpected end of input") != std::string_view::npos)
            detail += ", unexpected end of input";
        else if (message.find("invalid string") != std::string_view::npos)
            detail += ", invalid string";
        else if (message.find("invalid number") != std::string_view::npos)
            detail += ", invalid number";
        else
            detail += ", malformed JSON";
    }
    return detail;
}

// Keep the constraints of the former parser, but delegate JSON lexing,
// Unicode escapes, string decoding, and number parsing to nlohmann/json.
// A callback is needed because the library normally accepts duplicate keys.
Json ParseManifest(const std::string& body, std::size_t maxObjectFields = kMaxObjectFields) {
    if (body.size() > kMaxJsonBytes || body.find('\0') != std::string::npos)
        throw std::runtime_error("invalid manifest size or raw NUL byte");

    std::vector<std::set<std::string>> objectKeys;
    auto callback = [&objectKeys, maxObjectFields](int depth, Json::parse_event_t event, Json& parsed) {
        if (depth < 0 || depth > static_cast<int>(kMaxDepth))
            throw std::runtime_error("manifest nesting depth exceeds limit");
        switch (event) {
        case Json::parse_event_t::object_start:
            objectKeys.emplace_back();
            break;
        case Json::parse_event_t::key: {
            if (objectKeys.empty()) throw std::runtime_error("unexpected JSON key");
            auto& seen = objectKeys.back();
            if (!seen.insert(parsed.get<std::string>()).second)
                throw std::runtime_error("duplicate JSON object key");
            if (seen.size() > maxObjectFields)
                throw std::runtime_error("too many JSON object fields");
            break;
        }
        case Json::parse_event_t::object_end:
            if (objectKeys.empty()) throw std::runtime_error("unexpected JSON object end");
            objectKeys.pop_back();
            break;
        default:
            break;
        }
        return true; // never discard fields: schema checks must see the complete document
    };
    Json json = Json::parse(body, callback, true, false /* ignore_comments */);
    if (!objectKeys.empty()) throw std::runtime_error("incomplete JSON object");
    return json;
}

// Preserve limits even for fields the schema does not currently interpret.
// This prevents oversized unknown arrays and non-integer JSON numbers from
// bypassing the checks that the original strict parser enforced.
void ValidateTree(const Json& value, unsigned depth = 0,
                  std::size_t maxFields = kMaxObjectFields,
                  std::size_t maxArray = kMaxPackagesPerPak + 1) {
    if (depth > kMaxDepth) throw std::runtime_error("manifest nesting depth exceeds limit");
    if (value.is_object()) {
        if (value.size() > maxFields) throw std::runtime_error("too many JSON object fields");
        for (const auto& it : value.items()) ValidateTree(it.value(), depth + 1, maxFields, maxArray);
    } else if (value.is_array()) {
        if (value.size() > maxArray)
            throw std::runtime_error("oversized JSON array");
        for (const auto& element : value) ValidateTree(element, depth + 1, maxFields, maxArray);
    } else if (value.is_number()) {
        if (!value.is_number_unsigned() &&
            (!value.is_number_integer() || value.get<Json::number_integer_t>() < 0))
            throw std::runtime_error("invalid JSON number");
    }
}

const Json& Field(const Json& object, std::string_view key) {
    if (!object.is_object()) throw std::runtime_error("expected JSON object");
    const auto it = object.find(std::string(key));
    if (it == object.end())
        throw std::runtime_error("missing field: " + std::string(key));
    return *it;
}

std::string StringField(const Json& object, std::string_view key) {
    const auto& value = Field(object, key);
    if (!value.is_string()) throw std::runtime_error("invalid string field: " + std::string(key));
    return value.get<std::string>();
}

std::string OptionalString(const Json& object, std::string_view key) {
    if (!object.is_object()) throw std::runtime_error("expected JSON object");
    const auto it = object.find(std::string(key));
    return it != object.end() && it->is_string() ? it->get<std::string>() : "";
}

bool BoolField(const Json& object, std::string_view key) {
    const auto& value = Field(object, key);
    if (!value.is_boolean()) throw std::runtime_error("invalid boolean field: " + std::string(key));
    return value.get<bool>();
}

std::uint64_t UnsignedValue(const Json& value, std::string_view key) {
    if (value.is_number_unsigned()) return value.get<std::uint64_t>();
    if (value.is_number_integer()) {
        const auto n = value.get<Json::number_integer_t>();
        if (n >= 0) return static_cast<std::uint64_t>(n);
    }
    throw std::runtime_error("invalid unsigned integer field: " + std::string(key));
}

std::uint64_t UnsignedField(const Json& object, std::string_view key) {
    return UnsignedValue(Field(object, key), key);
}

const Json& ContainerField(const Json& object, std::string_view key, bool array) {
    const auto& value = Field(object, key);
    if (array ? !value.is_array() : !value.is_object())
        throw std::runtime_error("invalid container field: " + std::string(key));
    return value;
}

Archive ParseArchive(const Json& value) {
    Archive archive;
    const auto path = StringField(value, "path");
    if (path.empty() || path.find('\0') != std::string::npos)
        throw std::runtime_error("invalid archive path");
    archive.path = fs::u8path(path);
    // Accept the optional portable locator only for a POSIX absolute path
    // naming the fixed merged PAK. Never resolve an arbitrary manifest path.
    const auto relative = value.find("relative_path");
    constexpr std::string_view suffix = "/Content/Paks/mods_P.pak";
    if (relative != value.end() && relative->is_string() &&
        relative->get<std::string>() == "Content/Paks/mods_P.pak" &&
        path.size() >= suffix.size() && path.front() == '/' &&
        (path.size() < 2 || path[1] != '/') &&
        path.compare(path.size() - suffix.size(), suffix.size(), suffix) == 0) {
        archive.portableInstalledPak = true;
    }
    archive.exists = BoolField(value, "exists");
    const auto& byteSize = Field(value, "byte_size");
    if (byteSize.is_null()) {
        if (archive.exists) throw std::runtime_error("existing archive has null byte_size");
    } else {
        archive.byteSize = UnsignedValue(byteSize, "byte_size");
    }
    const auto& modified = Field(value, "modified_unix_ms");
    if (!modified.is_null()) archive.modifiedUnixMs = UnsignedValue(modified, "modified_unix_ms");
    return archive;
}

ArchiveIndex ParseIndex(const Json& value, std::size_t& totalPackages) {
    ArchiveIndex index;
    index.status = StringField(value, "status");
    if (index.status != "complete" && index.status != "partial" && index.status != "unreadable")
        throw std::runtime_error("invalid archive index status");
    const auto& paks = ContainerField(value, "paks", true);
    if (paks.size() > kMaxPaksPerMod) throw std::runtime_error("too many indexed PAK members");
    for (const auto& entry : paks) {
        if (!entry.is_object()) throw std::runtime_error("invalid indexed PAK entry");
        IndexedPak pak;
        const auto& member = Field(entry, "member");
        if (!member.is_null() && !member.is_string())
            throw std::runtime_error("invalid ZIP member name");
        if (member.is_string()) pak.member = member.get<std::string>();
        if (pak.member.size() > 1024 || pak.member.find('\0') != std::string::npos)
            throw std::runtime_error("invalid ZIP member length");
        pak.complete = BoolField(entry, "complete");
        const auto& packages = ContainerField(entry, "packages", true);
        if (packages.size() > kMaxPackagesPerPak || packages.size() > kMaxTotalPackages - totalPackages)
            throw std::runtime_error("indexed package count exceeds limit");
        totalPackages += packages.size();
        for (const auto& package : packages) {
            if (!package.is_string()) throw std::runtime_error("invalid indexed package name");
            const auto name = package.get<std::string>();
            if (name.empty() || name.size() > 1024 || name.find('\0') != std::string::npos)
                throw std::runtime_error("invalid indexed package name");
            pak.packages.push_back(name);
        }
        if (pak.complete && pak.packages.empty())
            throw std::runtime_error("complete PAK must contain indexed packages");
        index.paks.push_back(std::move(pak));
    }
    if (index.status == "complete" && (index.paks.empty() ||
        std::any_of(index.paks.begin(), index.paks.end(),
                    [](const IndexedPak& pak) { return !pak.complete; })))
        throw std::runtime_error("inconsistent complete archive index");
    return index;
}
// Compare to the actual merged PAK, never an arbitrary file named by JSON.
// Check both size and mtime; this does not cryptographically bind a snapshot to
// the crash, but blocks attribution after an install/uninstall/profile change.
bool MatchesInstalledPak(const Archive& recorded, const fs::path& gameExe) {
    const auto project = shared::ProjectDir(gameExe);
    if (project.empty() || !recorded.exists || !recorded.modifiedUnixMs) return false;
    const auto expected = project / "Content" / "Paks" / "mods_P.pak";
    std::error_code ec;
    if (!recorded.portableInstalledPak &&
        (!fs::equivalent(expected, recorded.path, ec) || ec)) return false;
    // Portable snapshots still validate the actual game-relative merged PAK,
    // never a caller-selected path. Size and millisecond mtime remain strict.
    ec.clear();
    const auto size = fs::file_size(expected, ec);
    if (ec || size != recorded.byteSize) return false;
    const auto milliseconds = FileModifiedUnixMs(expected);
    return milliseconds && *milliseconds == *recorded.modifiedUnixMs;
}
} // namespace

LoadedContext Load(const fs::path& gameExe) {
    LoadedContext result;
    // Do not trust an arbitrary bpcrash.cfg to select another user's context.
    if (shared::ProjectDir(gameExe).empty()) return result;
    result.source = gameExe.parent_path() / "mintfixed-bpcrash" / "crash_context.json";
    std::error_code ec;
    if (!fs::is_regular_file(result.source, ec)) return result;
    result.present = true;
    const auto size = fs::file_size(result.source, ec);
    if (ec || size > kMaxJsonBytes) { result.error = "context exceeds 64 MiB or cannot be read"; return result; }
    try {
        std::ifstream in(result.source, std::ios::binary);
        if (!in) throw std::runtime_error("cannot read manifest");
        std::string body(static_cast<std::size_t>(size), '\0');
        in.read(body.data(), static_cast<std::streamsize>(body.size()));
        if (!in || in.peek() != std::char_traits<char>::eof())
            throw std::runtime_error("context changed while reading");
        auto json = ParseManifest(body);
        ValidateTree(json);
        if (!json.is_object() || UnsignedField(json, "schema_version") != 2 ||
            StringField(json, "producer") != "mintfixed" ||
            !BoolField(json, "captured_after_successful_install"))
            throw std::runtime_error("unsupported or incomplete mintfixed context schema");
        result.context.schemaVersion = 2;
        result.context.generatedUnixMs = UnsignedField(json, "generated_unix_ms");
        result.context.installedPak = ParseArchive(ContainerField(json, "installed_pak", false));
        const auto& mods = ContainerField(json, "installed_mods", true);
        if (mods.size() > kMaxMods) throw std::runtime_error("too many installed mods");
        std::set<std::uint64_t> seenOrder;
        std::size_t totalPackages = 0;
        for (const auto& modValue : mods) {
            if (!modValue.is_object()) throw std::runtime_error("invalid mod entry");
            Mod mod;
            mod.name = StringField(modValue, "name");
            if (mod.name.empty()) throw std::runtime_error("empty mod name");
            mod.provider = StringField(modValue, "provider");
            mod.integrationOrder = UnsignedField(modValue, "integration_order");
            if (!seenOrder.insert(mod.integrationOrder).second) throw std::runtime_error("duplicate integration order");
            mod.archive = ParseArchive(ContainerField(modValue, "archive", false));
            mod.archiveType = StringField(modValue, "archive_type");
            mod.modioReference = OptionalString(modValue, "modio_reference");
            mod.modioModId = OptionalString(modValue, "modio_mod_id");
            mod.modioFileId = OptionalString(modValue, "modio_file_id");
            mod.archiveIndex = ParseIndex(ContainerField(modValue, "archive_index", false), totalPackages);
            result.context.installedMods.push_back(std::move(mod));
        }
        std::sort(result.context.installedMods.begin(), result.context.installedMods.end(),
                  [](const Mod& a, const Mod& b) { return a.integrationOrder < b.integrationOrder; });
        if (!MatchesInstalledPak(result.context.installedPak, gameExe)) {
            result.stale = true;
            result.error = "installed mods_P.pak is missing, replaced or differs in size/modified_unix_ms";
            return result;
        }
        result.valid = true;
    } catch (const Json::exception& e) {
        // JSON errors can quote arbitrary manifest input, including private paths.
        result.error = "invalid manifest JSON (" + JsonError(e) + ")";
    } catch (const std::exception& e) { result.error = shared::ReportError(e); }
    return result;
}

namespace {
std::string CheckedText(const Json& object, std::string_view key, std::size_t limit) {
    auto value = StringField(object, key);
    if (value.empty() || value.size() > limit ||
        std::any_of(value.begin(), value.end(), [](unsigned char ch) { return ch < 32 || ch == 127; }))
        throw std::runtime_error("invalid ownership text: " + std::string(key));
    return value;
}

std::string NullableId(const Json& object, std::string_view key) {
    const auto& value = Field(object, key);
    if (value.is_null()) return {};
    auto id = CheckedText(object, key, 64);
    if (!std::all_of(id.begin(), id.end(), [](unsigned char ch) { return ch >= '0' && ch <= '9'; }))
        throw std::runtime_error("invalid mod.io identity");
    return id;
}

std::string CookedStem(const std::string& file) {
    for (const std::string_view suffix : {".m.ubulk", ".o.ubulk", ".uptnl", ".uasset", ".umap", ".uexp", ".ubulk"})
        if (file.ends_with(suffix)) return file.substr(0, file.size() - suffix.size());
    return {};
}

bool CanonicalPath(const std::string& path) {
    if (path.empty() || path.size() > 1024 || path.front() == '/' ||
        path.find("/content/") == std::string::npos || path.find('\\') != std::string::npos ||
        path.find(':') != std::string::npos || shared::Lower(path) != path) return false;
    for (std::size_t at = 0; at < path.size();) {
        auto end = path.find('/', at);
        if (end == std::string::npos) end = path.size();
        const auto part = std::string_view(path).substr(at, end - at);
        if (part.empty() || part == "." || part == "..") return false;
        at = end + 1;
    }
    return path.back() != '/' &&
        std::none_of(path.begin(), path.end(), [](unsigned char ch) { return ch < 32 || ch == 127; });
}

std::uint64_t CandidateOrder(const std::string& key) {
    std::uint64_t result = 0;
    const auto parsed = std::from_chars(key.data(), key.data() + key.size(), result);
    if (parsed.ec != std::errc{} || parsed.ptr != key.data() + key.size() || std::to_string(result) != key)
        throw std::runtime_error("invalid candidate integration_order");
    return result;
}

// Recompute package status from the file records instead of trusting a
// claimed winning mod. Never assign generated, mixed or ambiguous bytes.
PackageOwner ParsePackageOwner(const Json& entry, const LoadedOwnership& loaded,
                               const std::string& package) {
    const auto& files = ContainerField(entry, "files", false);
    if (files.empty() || files.size() > 8) throw std::runtime_error("invalid package file count");
    std::set<std::string> providers;
    std::optional<std::uint64_t> modOrder;
    std::size_t headers = 0;
    bool ambiguous = false;
    PackageOwner owner;
    for (const auto& file : files.items()) {
        if (!CanonicalPath(file.key()) || CookedStem(file.key()) != package)
            throw std::runtime_error("file does not belong to ownership package");
        const auto& provider = Field(file.value(), "effective_provider");
        std::optional<std::uint64_t> winner;
        std::string kind;
        if (!provider.is_null()) {
            kind = StringField(provider, "kind");
            if (kind == "mod") {
                winner = UnsignedField(provider, "integration_order");
                if (!loaded.sourceMods.contains(*winner))
                    throw std::runtime_error("unknown effective mod");
                providers.insert("mod:" + std::to_string(*winner));
                modOrder = winner;
            } else if (kind == "generated" || kind == "ambiguous") {
                providers.insert(kind);
                ambiguous = ambiguous || kind == "ambiguous";
            } else throw std::runtime_error("unknown effective provider");
            if (file.key().ends_with(".uasset") || file.key().ends_with(".umap")) ++headers;
        }
        const auto& candidates = ContainerField(file.value(), "candidates", false);
        if (candidates.size() > kMaxMods) throw std::runtime_error("too many file candidates");
        FileOwner record{kind, winner, {}};
        bool sawWinner = false;
        for (const auto& candidate : candidates.items()) {
            const auto order = CandidateOrder(candidate.key());
            if (!loaded.sourceMods.contains(order) || !candidate.value().is_string())
                throw std::runtime_error("invalid source candidate");
            const auto state = candidate.value().get<std::string>();
            if (state == "won") {
                if (!winner || *winner != order) throw std::runtime_error("inconsistent file winner");
                sawWinner = true;
            } else if (state != "overwritten" && state != "rejected" &&
                       state != "generated_input" && state != "ambiguous")
                throw std::runtime_error("unknown candidate status");
            record.candidates.emplace(order, state);
        }
        if (winner && !sawWinner) throw std::runtime_error("missing winning candidate");
        owner.files.emplace(file.key(), std::move(record));
    }
    if (providers.empty()) owner.status = "not_installed";
    else if (ambiguous) owner.status = "unknown";
    else if (providers.size() > 1) owner.status = "mixed";
    else if (headers != 1) owner.status = "unknown";
    else if (*providers.begin() == "generated") owner.status = "generated";
    else { owner.status = "effective"; owner.effectiveModOrder = modOrder; }
    if (StringField(entry, "status") != owner.status)
        throw std::runtime_error("inconsistent package status");
    const auto& claimed = Field(entry, "effective_mod_order");
    if (owner.effectiveModOrder) {
        if (UnsignedValue(claimed, "effective_mod_order") != *owner.effectiveModOrder)
            throw std::runtime_error("inconsistent package winner");
    } else if (!claimed.is_null()) throw std::runtime_error("non-effective package claims a winner");
    return owner;
}
} // namespace

LoadedOwnership LoadOwnership(const fs::path& gameExe, const Context* context) {
    LoadedOwnership result;
    if (shared::ProjectDir(gameExe).empty()) return result;
    const auto path = gameExe.parent_path() / "mintfixed-bpcrash" / "package_ownership.json";
    std::error_code ec;
    if (!fs::is_regular_file(path, ec)) return result;
    result.present = true;
    try {
        const auto size = fs::file_size(path, ec);
        if (ec || size > kMaxJsonBytes) throw std::runtime_error("ownership exceeds 64 MiB or cannot be read");
        std::ifstream in(path, std::ios::binary);
        if (!in) throw std::runtime_error("cannot read ownership manifest");
        std::string body(static_cast<std::size_t>(size), '\0');
        in.read(body.data(), static_cast<std::streamsize>(body.size()));
        if (!in || in.peek() != std::char_traits<char>::eof())
            throw std::runtime_error("ownership manifest changed while reading");
        // Candidate maps may contain more than the legacy context's 128
        // keys, but remain bounded by the maximum installed mod count.
        const auto json = ParseManifest(body, kMaxMods + 16);
        ValidateTree(json, 0, kMaxMods + 16, kMaxTotalPackages);
        if (UnsignedField(json, "schema_version") != 1 ||
            StringField(json, "producer") != "mintfixed" ||
            !BoolField(json, "captured_after_successful_install"))
            throw std::runtime_error("unsupported ownership schema");
        (void)UnsignedField(json, "generated_unix_ms");
        if (!MatchesInstalledPak(ParseArchive(Field(json, "installed_pak")), gameExe)) {
            result.stale = true;
            result.error = "installed PAK fingerprint mismatch";
            return result;
        }
        const auto& mods = ContainerField(json, "source_mods", true);
        if (mods.size() > kMaxMods) throw std::runtime_error("too many ownership source mods");
        for (const auto& entry : mods) {
            const auto order = UnsignedField(entry, "integration_order");
            SourceMod mod{CheckedText(entry, "name", 4096), CheckedText(entry, "provider", 128),
                          NullableId(entry, "modio_mod_id"), NullableId(entry, "modio_file_id")};
            if (order >= mods.size() || !result.sourceMods.emplace(order, std::move(mod)).second)
                throw std::runtime_error("invalid or duplicate source integration_order");
        }
        if (context) {
            if (context->installedMods.size() != result.sourceMods.size())
                throw std::runtime_error("ownership and crash context mod counts differ");
            for (const auto& mod : context->installedMods) {
                const auto it = result.sourceMods.find(mod.integrationOrder);
                if (it == result.sourceMods.end() || it->second.name != mod.name ||
                    it->second.provider != mod.provider || it->second.modioModId != mod.modioModId ||
                    it->second.modioFileId != mod.modioFileId)
                    throw std::runtime_error("ownership and crash context source tables differ");
            }
        }
        const auto& packages = ContainerField(json, "packages", true);
        if (packages.size() > kMaxTotalPackages) throw std::runtime_error("too many ownership packages");
        for (const auto& entry : packages) {
            auto key = StringField(entry, "package");
            if (!CanonicalPath(key)) throw std::runtime_error("invalid ownership package path");
            auto owner = ParsePackageOwner(entry, result, key);
            if (!result.packages.emplace(std::move(key), std::move(owner)).second)
                throw std::runtime_error("duplicate ownership package");
        }
        result.valid = true;
    } catch (const Json::exception& e) {
        result.error = "invalid ownership JSON (" + JsonError(e) + ")";
        result.sourceMods.clear();
        result.packages.clear();
    } catch (const std::exception& e) {
        result.error = shared::ReportError(e);
        result.sourceMods.clear();
        result.packages.clear();
    }
    return result;
}

} // namespace bpc::mintfixed
