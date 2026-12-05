#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <map>
#include <string>
#include <vector>

namespace bpc::mintfixed {
namespace fs = std::filesystem;

struct Archive {
    fs::path path;
    bool exists = false;
    std::uint64_t byteSize = 0;
    std::optional<std::uint64_t> modifiedUnixMs;
    bool portableInstalledPak = false;
};

struct IndexedPak {
    // Empty member identifies a direct .pak. Otherwise this is the ZIP member
    // name as recorded by mintfixed during installation.
    std::string member;
    std::vector<std::string> packages;
    bool complete = false;
};

struct ArchiveIndex {
    std::string status;
    std::vector<IndexedPak> paks;
};

struct Mod {
    std::string name;
    std::string provider;
    std::string modioReference;
    std::string modioModId;
    std::string modioFileId;
    std::string archiveType;
    std::uint64_t integrationOrder = 0;
    Archive archive;
    ArchiveIndex archiveIndex;
};

struct Context {
    std::uint64_t generatedUnixMs = 0;
    std::uint64_t schemaVersion = 0;
    Archive installedPak;
    std::vector<Mod> installedMods;
};

struct LoadedContext {
    bool present = false;
    bool valid = false;
    bool stale = false; // Installed mods_P.pak no longer matches this snapshot.
    fs::path source;
    std::string error;
    Context context;
};

// Only the game-specific reporter directory is searched. The report itself can be
// copied elsewhere for `--triage` without silently switching to another game's list.
LoadedContext Load(const fs::path& gameExe);

// Optional, independently validated Mintfixed integration provenance. This
// describes the merged PAK, not UE's runtime mounting order.
struct SourceMod {
    std::string name, provider, modioModId, modioFileId;
};

struct FileOwner {
    std::string providerKind;
    std::optional<std::uint64_t> effectiveModOrder;
    std::map<std::uint64_t, std::string> candidates;
};

struct PackageOwner {
    std::string status;
    std::optional<std::uint64_t> effectiveModOrder;
    std::map<std::string, FileOwner> files;

    // Per-file output already describes these sources (or their explicit
    // exclusion). Do not repeat them in a package-level source-index list.
    bool RecordedSource(std::uint64_t order) const {
        for (const auto& [path, file] : files)
            if (file.effectiveModOrder == order || file.candidates.contains(order)) return true;
        return false;
    }

    // Suppress a source only when every recorded contribution from it
    // was explicitly discarded. Absence of a record is not negative evidence.
    bool PossibleSource(std::uint64_t order) const {
        bool recorded = false;
        for (const auto& [path, file] : files) {
            const auto candidate = file.candidates.find(order);
            if (candidate == file.candidates.end()) continue;
            recorded = true;
            if (candidate->second != "overwritten" && candidate->second != "rejected") return true;
        }
        return !recorded;
    }
};

struct LoadedOwnership {
    bool present = false, valid = false, stale = false;
    std::string error;
    std::map<std::uint64_t, SourceMod> sourceMods;
    std::map<std::string, PackageOwner> packages;
    const PackageOwner* Find(const std::string& package) const {
        if (!valid) return nullptr;
        const auto it = packages.find(package);
        return it == packages.end() ? nullptr : &it->second;
    }
};

// If the existing crash context is valid, verify the source table against it.
// Neither manifest is a prerequisite for the reporter's PAK analysis.
LoadedOwnership LoadOwnership(const fs::path& gameExe, const Context* context = nullptr);

} // namespace bpc::mintfixed
