#include "AssetAnalysis.h"
#include "Triage.h"
#include "Bitfix.h"
#include "MintfixedContext.h"
#include "BlueprintRefs.h"
#include "PakContent.h"
#include "AnalysisCommon.h"
#include "StaticSymbols.h"
#include "FunctionScript.h"
#include "../OpcodeNames.h"
#include <optional>
#include <tuple>
#include <iterator>

#include <algorithm>
#include <cctype>
#include <fstream>
#include <map>
#include <cstdint>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace bpc::analysis {
namespace {
using shared::Lower;
using shared::PathUtf8;
using shared::ProjectName;
constexpr std::string_view kMintfixedMarker = "--- mintfixed mod attribution (bpcrash.exe) ---";
constexpr std::string_view kSymbolsMarker = "--- static Blueprint symbol evidence (bpcrash.exe) ---";
constexpr std::string_view kCompatMarker = "--- blueprint compatibility (bpcrash.exe, from the paks) ---";
constexpr size_t kMaxReportBytes = 16 * 1024 * 1024;
constexpr size_t kMaxPaths = 48;

struct Candidate {
    std::string display;
    std::set<std::string> reasons;
    int weight = 0;
};

// Runtime object owners are not cooked packages. In particular, UE reports
// spawned objects as /Game/Maps/<level>.<level>.PersistentLevel:<actor>.
// Treating that outer map as the failing Blueprint hides the real class.
bool RuntimeInstancePath(std::string_view path) {
    const auto lower = Lower(std::string(path));
    if (lower.find(".persistentlevel") != std::string::npos ||
        lower.find(":persistentlevel") != std::string::npos) return true;
    // Some messages omit PersistentLevel and give only a numbered, spawned
    // Blueprint object after the package separator. A function named :Foo
    // isn't a runtime owner, but :HUD_Foo_C_2147463093 is.
    const auto colon = lower.find(':');
    if (colon == std::string::npos) return false;
    const auto suffix = lower.substr(colon + 1);
    const auto generated = suffix.rfind("_c_");
    if (generated == std::string::npos) return false;
    const auto firstDigit = generated + 3;
    return firstDigit < suffix.size() &&
           std::isdigit(static_cast<unsigned char>(suffix[firstDigit])) &&
           std::all_of(suffix.begin() + firstDigit, suffix.end(), [](unsigned char c) {
               return std::isdigit(c);
           });
}

std::map<std::string, Candidate> FindCandidates(const std::string& report, const std::string& project) {
    std::map<std::string, Candidate> found;
    const std::regex gamePath(R"((/(?:Game|Engine)/[A-Za-z0-9_./:\-]+))", std::regex::icase);
    const std::regex contentPath(R"((([A-Za-z0-9_]+[/\\]Content[/\\][A-Za-z0-9_./\\\-]+\.(?:uasset|uexp|umap))))", std::regex::icase);
    static constexpr std::string_view loadMarker =
        "--- load triage (written by bpcrash.exe after the game exited) ---";

    // SuperStruct dependency exports are useful only when the triage matched
    // the fatal to the relevant last dependency dump. A "context only" dump
    // must not become source-attribution evidence.
    bool trustedLoadContext = false;
    if (const auto start = report.find(loadMarker); start != std::string::npos) {
        auto end = report.find("\n--- ", start + loadMarker.size());
        if (end == std::string::npos) end = report.size();
        const std::string_view section(report.data() + start, end - start);
        trustedLoadContext = section.find("\nverdict : ") != std::string_view::npos;
    }

    std::istringstream input(report);
    std::string line;
    std::size_t count = 0;
    bool inLoadTriage = false;
    while (std::getline(input, line) && count++ < 150000) {
        if (line.starts_with(loadMarker)) { inLoadTriage = true; continue; }
        // Do not re-parse our own output (or a prior version of it).
        if (line.starts_with("--- asset overlap") ||
            line.starts_with("--- mintfixed mod attribution") ||
            line.starts_with("--- blueprint function compatibility") ||
            line.starts_with("--- blueprint compatibility")) break;
        const auto first = line.find_first_not_of(" \t");
        if (first == std::string::npos) continue;
        const auto label = std::string_view(line).substr(first);
        const bool isFrame = !inLoadTriage && label.size() > 2 && label[0] == '#' &&
                             std::isdigit(static_cast<unsigned char>(label[1]));
        const bool isFatal = !inLoadTriage && label.starts_with("assert  : ");
        const bool isLoad = inLoadTriage && trustedLoadContext &&
                            (label.starts_with("creating:") || label.starts_with("missing :") ||
                             label.starts_with("in file :"));
        // The function frame #0 was calling when it faulted (Dump.cpp, DumpPendingCall). It has no
        // frame of its own, and its package is the one a stale mod usually ships.
        const bool isPending = !inLoadTriage && label.starts_with("callee  : ");
        if (!isFrame && !isFatal && !isLoad && !isPending) continue;
        const int weight = isFrame ? 2 : 3;
        auto add = [&](const std::string& original) {
            if (RuntimeInstancePath(original)) return;
            const std::string canonical = shared::PackageKey(original, project);
            if (canonical.empty() || canonical == "engine/content/transient") return;
            if (!found.contains(canonical) && found.size() >= kMaxPaths) return;
            auto& record = found[canonical];
            if (record.display.empty()) record.display = original;
            record.weight = std::max(record.weight, weight);
            record.reasons.insert(isLoad ? "validated SuperStruct dependency" :
                                  isFatal ? "fatal/load context" :
                                  isPending ? "pending call target" : "Blueprint stack frame");
        };
        for (auto it = std::sregex_iterator(line.begin(), line.end(), gamePath);
             it != std::sregex_iterator(); ++it) add((*it)[1]);
        for (auto it = std::sregex_iterator(line.begin(), line.end(), contentPath);
             it != std::sregex_iterator(); ++it) add((*it)[1]);
    }
    return found;
}

std::string SafeText(std::string value, std::size_t limit = 256) {
    value = shared::RedactReportText(std::move(value));
    if (value.size() > limit) value.resize(limit);
    for (char& c : value) if (static_cast<unsigned char>(c) < 32 || c == 127) c = ' ';
    return value;
}

// Report retained per-file provenance, without pretending generated inputs
// or ambiguous candidates are the effective source of an entire package.
void FileProviderLines(std::ostringstream& out, const std::string& prefix,
                       const mintfixed::PackageOwner& owner,
                       const mintfixed::LoadedOwnership& ownership) {
    constexpr std::size_t kMaxCandidates = 15;
    for (const auto& [path, file] : owner.files) {
        const auto suffix = path.substr(path.find_last_of('.') + 1);
        const auto label = prefix + "file[" + SafeText(suffix, 16) + "].";
        out << label << "provider : " << (file.providerKind.empty() ? "none" : file.providerKind);
        if (file.effectiveModOrder)
            out << " " << SafeText(ownership.sourceMods.at(*file.effectiveModOrder).name)
                << " (integration_order=" << *file.effectiveModOrder << ")";
        out << "\n";
        std::size_t total = 0;
        for (const auto& [order, state] : file.candidates) {
            if (state == "overwritten" || state == "rejected" || state == "won") continue;
            if (++total <= kMaxCandidates)
                out << label << "possible_source : " << SafeText(ownership.sourceMods.at(order).name)
                    << " (integration_order=" << order << "; " << state << ")\n";
        }
        if (total) {
            out << label << "possible_source.total : " << total << "\n";
            out << label << "possible_source.omitted : " << (total > kMaxCandidates ? total - kMaxCandidates : 0) << "\n";
        }
    }
}

struct ModHit {
    const mintfixed::Mod* mod = nullptr;
    std::string member;
};

// This is an evidence-based source-archive match, NOT a determination of what
// ultimately loaded in memory or what made the engine crash.
std::string AnalyzeMintfixed(const mintfixed::LoadedContext& loaded,
                             const std::string& report, const fs::path& gameExe,
                             const mintfixed::LoadedOwnership& ownership) {
    std::ostringstream out;
    shared::ReportPaths reportPaths(shared::ProjectDir(gameExe));
    out << "\n" << kMintfixedMarker << "\n";
    if (!loaded.valid) {
        out << (loaded.stale ? "status                  : stale_context\n"
                             : "status                  : invalid_context\n");
        out << "context.error           : " << SafeText(loaded.error) << "\n";
        return out.str();
    }
    const auto& context = loaded.context;
    if (ownership.present) {
        out << "ownership.status          : " << (ownership.valid ? "verified_current_installation" :
            ownership.stale ? "stale" : "invalid") << "\n";
        if (!ownership.valid) out << "ownership.error           : " << SafeText(ownership.error) << "\n";
    }
    const auto eligible = [&](const std::string& package, std::uint64_t order) {
        const auto* owner = ownership.Find(package);
        return !owner || owner->PossibleSource(order);
    };
    const auto project = ProjectName(gameExe);
    if (project.empty()) {
        out << "status                  : invalid_game_executable_layout\n";
        return out.str();
    }
    const auto candidates = FindCandidates(report, project);
    const auto failure = blueprint::ParseFailure(report, project);
    const bool missingFunction = !failure.functionName.empty();
    out << "context.path              : " << reportPaths(loaded.source) << "\n";
    out << "context.generated_unix_ms : " << context.generatedUnixMs << "\n";
    out << "context.schema_version   : " << context.schemaVersion << "\n";
    out << "context.installed_mods    : " << context.installedMods.size() << "\n";
    if (candidates.empty() && !missingFunction) {
        out << "scan.assets.detected      : 0\n";
        out << "status                    : no_recognized_assets_or_missing_functions\n";
        return out.str();
    }

    struct BlueprintModEvidence {
        const mintfixed::Mod* mod = nullptr;
        // Map each class package to its originating PAK members. A class
        // candidate alone is not enough to identify the source ZIP member.
        // Empty member denotes a direct PAK, not a ZIP entry.
        std::map<std::string, std::set<std::string>> classPackages;
        bool ownsCallerPackage = false;
    };
    std::map<std::uint64_t, BlueprintModEvidence> blueprintHits;
    std::map<std::string, std::string> vanillaClassCandidates;
    std::map<std::string, std::vector<ModHit>> found;
    std::size_t indexed = 0, incomplete = 0, nestedPaks = 0, packageEntries = 0;
    for (const auto& mod : context.installedMods) {
        // The v2 manifest was generated after the successful mintfixed install.
        // No source archives are opened by the reporter during post-crash triage.
        if (mod.archiveIndex.status == "complete") ++indexed;
        else ++incomplete;
        for (const auto& pak : mod.archiveIndex.paks) {
            if (!pak.member.empty()) ++nestedPaks;
            packageEntries += pak.packages.size();
            std::set<std::string> matches;
            for (const auto& file : pak.packages) {
                const auto key = shared::PackageKey(file, project);
                if (candidates.contains(key) && eligible(key, mod.integrationOrder)) matches.insert(key);
                if (missingFunction && !failure.callerPackage.empty() && key == failure.callerPackage &&
                    eligible(key, mod.integrationOrder)) {
                    auto& evidence = blueprintHits[mod.integrationOrder];
                    evidence.mod = &mod;
                    evidence.ownsCallerPackage = true;
                }
            }
            for (const auto& key : matches) found[key].push_back(ModHit{&mod, pak.member});
            if (missingFunction) {
                const auto classes = blueprint::ClassPathCandidates(pak.packages, failure.targetClass, project);
                if (!classes.empty()) {
                    auto& evidence = blueprintHits[mod.integrationOrder];
                    for (const auto& classPackage : classes)
                        if (eligible(classPackage, mod.integrationOrder)) {
                            evidence.mod = &mod;
                            evidence.classPackages[classPackage].insert(pak.member);
                        }
                }
            }
        }
    }
    if (missingFunction) {
        // FName generated class names usually map to an identically named .uasset.
        // Search the vanilla PAK index by filename, not the runtime /Engine/Transient path.
        const auto vanilla = shared::VanillaPakPath(gameExe);
        std::error_code vanillaError;
        if (fs::is_regular_file(vanilla, vanillaError)) {
            for (const auto& key : blueprint::ClassPathCandidates(
                     triage::PakFiles(vanilla), failure.targetClass, project))
                vanillaClassCandidates.emplace(key, PathUtf8(vanilla));
        }
    }
    out << "scan.source                   : mintfixed_manifest_v2\n";
    out << "scan.archives.indexed         : " << indexed << "\n";
    out << "scan.archives.incomplete      : " << incomplete << "\n";
    out << "scan.nested_zip_paks          : " << nestedPaks << "\n";
    out << "scan.package_entries          : " << packageEntries << "\n";
    std::vector<std::pair<std::string, Candidate>> ordered(candidates.begin(), candidates.end());
    std::stable_sort(ordered.begin(), ordered.end(), [](const auto& a, const auto& b) {
        return a.second.weight > b.second.weight;
    });
    struct RankedMod { const mintfixed::Mod* mod; int score = 0; std::size_t assets = 0; };
    std::map<std::uint64_t, RankedMod> ranking;
    for (const auto& [key, candidate] : ordered) {
        const auto hit = found.find(key);
        if (hit == found.end()) continue;
        std::set<std::uint64_t> counted;
        for (const auto& source : hit->second) {
            if (!counted.insert(source.mod->integrationOrder).second) continue;
            auto& score = ranking[source.mod->integrationOrder];
            score.mod = source.mod;
            score.score += candidate.weight;
            ++score.assets;
        }
    }
    std::vector<RankedMod> ranked;
    for (const auto& [order, score] : ranking) ranked.push_back(score);
    std::stable_sort(ranked.begin(), ranked.end(), [](const RankedMod& a, const RankedMod& b) {
        if (a.score != b.score) return a.score > b.score;
        return a.mod->integrationOrder < b.mod->integrationOrder;
    });
    out << "ranked_mods.total         : " << ranked.size() << "\n";
    if (!ranked.empty()) {
        out << "ranked_mods.score_weights : fatal=3, pending_call=3, blueprint_frame=2\n";
        for (std::size_t i = 0; i < ranked.size() && i < 15; ++i) {
            const auto& r = ranked[i];
            const auto prefix = "rank[" + std::to_string(i + 1) + "].";
            out << prefix << "mod                 : " << SafeText(r.mod->name) << "\n";
            out << prefix << "score               : " << r.score << "\n";
            out << prefix << "matched_assets      : " << r.assets << "\n";
            out << prefix << "integration_order   : " << r.mod->integrationOrder << "\n";
        }
        if (ranked.size() > 15) out << "ranked_mods.omitted       : " << ranked.size() - 15 << "\n";
    }
    std::size_t matchedAssets = 0, matchedPakSources = 0, assetIndex = 0;
    out << "scan.assets.detected      : " << ordered.size() << "\n";
    for (const auto& [key, candidate] : ordered) {
        const auto prefix = "asset[" + std::to_string(++assetIndex) + "].";
        out << prefix << "object           : " << SafeText(candidate.display, 512) << "\n";
        out << prefix << "package          : " << SafeText(key, 512) << "\n";
        if (const auto* owner = ownership.Find(key)) {
            out << prefix << "ownership        : " << owner->status << "\n";
            if (!owner->effectiveModOrder) FileProviderLines(out, prefix, *owner, ownership);
        }
        const auto it = found.find(key);
        const std::size_t count = it == found.end() ? 0 : it->second.size();
        out << prefix << "source_pak_hits  : " << count << "\n";
        if (!count) continue;
        ++matchedAssets;
        matchedPakSources += count;
        std::size_t hitIndex = 0;
        for (const auto& hit : it->second) {
            const auto source = prefix + "source[" + std::to_string(++hitIndex) + "].";
            out << source << "mod              : " << SafeText(hit.mod->name) << "\n";
            out << source << "provider         : " << SafeText(hit.mod->provider, 40) << "\n";
            out << source << "integration_order: " << hit.mod->integrationOrder << "\n";
            out << source << "archive          : " << reportPaths(hit.mod->archive.path) << "\n";
            if (!hit.member.empty()) {
                out << source << "zip_member       : " << SafeText(hit.member, 512) << "\n";
                if (ownership.Find(key))
                    out << source << "zip_member_evidence: source_index_only_not_verified_winner\n";
            }
            if (!hit.mod->modioReference.empty()) out << source << "modio_url        : " << SafeText(hit.mod->modioReference, 512) << "\n";
        }
    }
    out << "result.assets_with_sources : " << matchedAssets << "/" << ordered.size() << "\n";
    out << "result.source_pak_hits     : " << matchedPakSources << "\n";
    out << "result.snapshot_crash_match: installed_pak_size_and_mtime_match\n";

    if (missingFunction) {
        out << "\n--- blueprint function compatibility (mintfixed) ---\n";
        out << "failure.function          : " << SafeText(failure.functionName, 128) << "\n";
        out << "failure.target_class      : " << SafeText(failure.targetClass, 128) << "\n";
        out << "failure.caller_package    : "
            << (failure.callerPackage.empty() ? "not_resolved" : SafeText(failure.callerPackage, 512)) << "\n";
        std::size_t classMatches = vanillaClassCandidates.size();
        std::size_t callerMatches = 0;
        for (const auto& [order, evidence] : blueprintHits) {
            classMatches += evidence.classPackages.size();
            callerMatches += static_cast<std::size_t>(evidence.ownsCallerPackage);
        }
        out << "class.candidates           : " << classMatches << "\n";
        std::size_t candidateIndex = 0;
        for (const auto& [key, path] : vanillaClassCandidates) {
            const auto prefix = "class[" + std::to_string(++candidateIndex) + "].";
            out << prefix << "package           : " << SafeText(key, 512) << "\n";
            out << prefix << "source            : vanilla\n";
            out << prefix << "archive           : " << reportPaths.Text(path) << "\n";
            out << prefix << "evidence          : pak_index_filename\n";
        }
        for (const auto& [order, evidence] : blueprintHits) {
            if (!evidence.mod) continue;
            for (const auto& [classPackage, members] : evidence.classPackages) {
                const auto prefix = "class[" + std::to_string(++candidateIndex) + "].";
                out << prefix << "package           : " << SafeText(classPackage, 512) << "\n";
                out << prefix << "source            : mod\n";
                out << prefix << "mod               : " << SafeText(evidence.mod->name) << "\n";
                out << prefix << "integration_order : " << order << "\n";
                // Preserve ZIP member attribution even when the package is
                // a class candidate rather than a directly matching stack asset.
                const auto nestedCount = std::count_if(members.begin(), members.end(),
                    [](const auto& member) { return !member.empty(); });
                std::size_t memberNumber = 0;
                for (const auto& member : members) {
                    if (member.empty()) continue;
                    const auto field = nestedCount == 1 ? "zip_member" :
                        "zip_member[" + std::to_string(++memberNumber) + "]";
                    out << prefix << field << "       : " << SafeText(member, 512) << "\n";
                }
                out << prefix << "evidence          : pak_index_filename\n";
            }
        }
        out << "packages.caller.mod_hits  : " << callerMatches << "\n";
        std::size_t evidenceIndex = 0;
        for (const auto& [order, evidence] : blueprintHits) {
            if (!evidence.mod || (!evidence.ownsCallerPackage && evidence.classPackages.empty())) continue;
            const auto prefix = "mod_evidence[" + std::to_string(++evidenceIndex) + "].";
            out << prefix << "name                : " << SafeText(evidence.mod->name) << "\n";
            out << prefix << "integration_order   : " << order << "\n";
            out << prefix << "class_package_hits  : " << evidence.classPackages.size() << "\n";
            out << prefix << "caller_package      : " << (evidence.ownsCallerPackage ? "present" : "not_detected") << "\n";
        }
        out << "mod_evidence.total        : " << evidenceIndex << "\n";
        std::set<std::uint64_t> callerOrders, classOrders;
        for (const auto& [order, evidence] : blueprintHits) {
            if (evidence.ownsCallerPackage) callerOrders.insert(order);
            if (!evidence.classPackages.empty()) classOrders.insert(order);
        }
        std::size_t crossModPairs = 0;
        for (auto caller : callerOrders) {
            for (auto target : classOrders) {
                if (caller == target || crossModPairs >= 10) continue;
                const auto prefix = "cross_mod_pair[" + std::to_string(++crossModPairs) + "].";
                out << prefix << "caller_mod       : " << SafeText(blueprintHits.at(caller).mod->name) << "\n";
                out << prefix << "caller_order     : " << caller << "\n";
                out << prefix << "target_mod       : " << SafeText(blueprintHits.at(target).mod->name) << "\n";
                out << prefix << "target_order     : " << target << "\n";
            }
        }
        out << "cross_mod_pairs.detected  : " << crossModPairs << "\n";
        // Package-name matches are evidence of possible overlap, not proof of a cause.
        out << "verification.causation    : not_established\n";
    }
    return out.str();
}

// Every .pak the game can mount besides its own: Content/Paks, Mods, and the cfg's `paks`.
std::vector<fs::path> OtherPaks(const fs::path& gameExe, const std::vector<fs::path>& extraPaks,
                                shared::Deadline deadline = shared::NoDeadline) {
    const fs::path projectDir = shared::ProjectDir(gameExe);
    std::vector<fs::path> roots{ projectDir / "Content" / "Paks", projectDir / "Mods" };
    roots.insert(roots.end(), extraPaks.begin(), extraPaks.end());
    std::error_code ec;
    const fs::path game = fs::weakly_canonical(shared::VanillaPakPath(gameExe), ec);
    std::vector<fs::path> paks;
    std::set<fs::path> seen{ game };
    for (const auto& root : roots) {
        if (shared::Expired(deadline)) break;
        std::vector<fs::path> here;
        if (fs::is_regular_file(root, ec)) here.push_back(root);
        else if (fs::is_directory(root, ec))
            for (auto it = fs::recursive_directory_iterator(root, fs::directory_options::skip_permission_denied, ec);
                 !ec && it != fs::recursive_directory_iterator() && !shared::Expired(deadline); it.increment(ec))
                if (Lower(PathUtf8(it->path().extension())) == ".pak") here.push_back(it->path());
        for (const auto& pak : here) {
            if (shared::Expired(deadline)) break;
            auto canonical = fs::weakly_canonical(pak, ec);
            if (!ec && seen.insert(std::move(canonical)).second) paks.push_back(pak);
        }
    }
    return paks;
}

// Additional source-index names not already represented by the ledger.
std::vector<std::string> ModsShipping(const mintfixed::Context* context, const std::string& package,
                                      const std::string& project,
                                      const mintfixed::PackageOwner* owner = nullptr) {
    std::vector<std::string> names;
    if (!context) return names;
    for (const auto& mod : context->installedMods) {
        if (owner && owner->RecordedSource(mod.integrationOrder)) continue;
        for (const auto& indexed : mod.archiveIndex.paks)
            if (std::any_of(indexed.packages.begin(), indexed.packages.end(),
                            [&](const auto& file) { return shared::PackageKey(file, project) == package; })) {
                names.push_back(SafeText(mod.name) + " (integration_order=" + std::to_string(mod.integrationOrder) + ")");
                break;
            }
    }
    return names;
}

// Lightweight change detection for an uncached read. This is not a content
// identity or proof of the PAK loaded by the crashed process.
struct PakStamp {
    std::uintmax_t size;
    fs::file_time_type modified;
    bool operator==(const PakStamp&) const = default;
};
std::optional<PakStamp> ReadPakStamp(const fs::path& path) {
    std::error_code ec;
    const auto size = fs::file_size(path, ec);
    if (ec) return std::nullopt;
    const auto modified = fs::last_write_time(path, ec);
    if (ec) return std::nullopt;
    return PakStamp{size, modified};
}

// Scan physical mod PAKs, independently of any mod manager.
std::string AnalyzeStaticSymbols(const std::string& report, const fs::path& gameExe,
                                 const std::vector<fs::path>& extraPaks,
                                 const mintfixed::LoadedOwnership& ownership,
                                 const mintfixed::Context* context,
                                 std::chrono::milliseconds budget, const ScanHooks* hooks) {
    const auto started = std::chrono::steady_clock::now();
    const auto deadline = started + (std::max)(std::chrono::milliseconds::zero(),
        (std::min)(budget, std::chrono::milliseconds(5000)));
    bool forcedTimeout = false, deadlineObserved = false;
    const auto timeExpired = [&]() {
        deadlineObserved = deadlineObserved || forcedTimeout || shared::Expired(deadline);
        return deadlineObserved;
    };
    const auto timedOut = [&]() {
        return "\n" + std::string(kSymbolsMarker) + "\nanalysis.coverage         : capped_time\n"
            "frame_map.coverage        : capped_time\nwrite_scan.coverage       : capped_time\n"
            "static_mod_evidence.coverage : capped_time\nanalysis.deadline        : capped_time\n";
    };
    if (timeExpired()) return timedOut();
    const auto project = ProjectName(gameExe);
    if (project.empty()) return {};
    const auto sought = symbols::FromReport(report, deadline);
    const auto frameInstructions = symbols::FrameInstructions(report, deadline);
    if (timeExpired()) return timedOut();
    if (sought.empty() && frameInstructions.empty()) return {};
    constexpr std::size_t kMaxPackages = 20000, kMaxPaks = 256;
    constexpr std::size_t kMaxHeaderBytes = 256 * 1024 * 1024;
    const symbols::Matcher matcher(sought);
    const auto merged = shared::ProjectDir(gameExe) / "Content" / "Paks" / "mods_P.pak";
    auto paks = OtherPaks(gameExe, extraPaks, deadline);
    if (timeExpired()) return timedOut();
    std::sort(paks.begin(), paks.end());
    struct Hit {
        fs::path pak;
        std::string package, header;
        bool merged = false;
        std::vector<symbols::Match> matches;
        double score = 0;
    };
    std::vector<Hit> hits;
    std::vector<std::size_t> frequencies(sought.size()), nameOnlyFrequencies(sought.size());
    std::size_t nameOnlyPackages = 0;
    std::size_t paksRead = 0, attempted = 0, inspected = 0, skipped = 0, bytes = 0;
    bool capped = false;
    // A second, independently bounded phase within the existing header
    // scan. Only candidates with a crash-related name/resource hit or
    // exact stack package are opened for bytecode inspection. Unknown
    // code is never resynchronized.
    constexpr std::size_t kMaxWritePackages = 512, kMaxFunctions = 20000,
                          kMaxWriteBytes = 128 * 1024 * 1024;
    struct RelatedWrite {
        fs::path pak;
        std::string package, function, owner, property, correlation;
        bytecode::Receiver receiver;
        mutable std::size_t diskOffset, memoryOffset;
        bool merged, generated;
        int relevance;
        mutable std::size_t occurrences = 1;
    };
    struct FrameMapping {
        fs::path pak;
        std::string package, function, opcode;
        std::size_t frame, diskOffset, memoryOffset;
        bool merged;
    };
    std::vector<FrameMapping> frameMappings;
    std::size_t mappedCopies = 0;
    std::size_t writePackages = 0, writePackagesSkipped = 0, functionAttempts = 0,
                scriptsDecoded = 0, scriptsUnavailable = 0, writeBytes = 0, writeCount = 0;
    bool writeCapped = false;
    std::size_t changedPaks = 0, discardedHeaders = 0, discardedBytes = 0, notParsed = 0;
    struct Assignment {
        std::string function, owner, property;
        bytecode::Receiver receiver;
        std::size_t diskOffset, memoryOffset;
    };
    const auto ownPackageFor = [&](const std::string& key) {
        const auto root = project + "/content/";
        if (key.starts_with(root)) return std::string("/Game/") + key.substr(root.size());
        if (key.starts_with("engine/content/")) return std::string("/Engine/") + key.substr(15);
        return std::string{};
    };
    const auto packageOwner = [&](const std::string& key, bool isMerged) {
        return isMerged ? ownership.Find(key) : nullptr;
    };
    const auto generated = [&](const std::string& key, bool isMerged) {
        const auto* owner = packageOwner(key, isMerged);
        return owner && owner->status == "generated";
    };
    const auto ownerCorrelation = [&](const std::string& owner) -> std::pair<std::string, int> {
        const auto qualified = symbols::Folded(owner);
        const auto shortName = qualified.substr(qualified.find_last_of('.') + 1);
        // Declaring-class evidence is not proof of the receiver or corrupt value.
        if (!shortName.ends_with("_c")) return {};
        for (const auto& symbol : sought)
            if (symbol.identities.contains(qualified)) return {"qualified_class", symbol.relevance};
        for (const auto& symbol : sought)
            if (symbol.hasUnqualifiedEvidence && symbols::Folded(symbol.name) == shortName)
                return {"short_class_name_only", symbol.relevance};
        return {};
    };
    const auto receiverPriority = [](bytecode::Receiver receiver) {
        // Explicit context may still resolve to self. A default object is
        // distinct from an ordinary instance write; neither proves execution.
        return receiver == bytecode::Receiver::ExplicitContext ? 2 :
               receiver == bytecode::Receiver::DefaultObject ? 1 : 0;
    };
    const auto writeKey = [](const RelatedWrite& w) {
        return std::tie(w.pak, w.package, w.function, w.owner, w.property, w.receiver);
    };
    const auto betterWrite = [&](const RelatedWrite& x, const RelatedWrite& y) {
        const int xr = receiverPriority(x.receiver), yr = receiverPriority(y.receiver);
        if (xr != yr) return xr > yr;
        const bool xQualified = x.correlation == "qualified_class", yQualified = y.correlation == "qualified_class";
        if (xQualified != yQualified) return xQualified;
        if (x.relevance != y.relevance) return x.relevance > y.relevance;
        return writeKey(x) < writeKey(y);
    };
    // Group every discovered destination using an ordered index rather than
    // a linear scan of the previously capped display list. Only non-key
    // fields are mutable; the ordering key never changes.
    const auto byKey = [&](const RelatedWrite& a, const RelatedWrite& b) {
        return writeKey(a) < writeKey(b);
    };
    using WriteGroups = std::set<RelatedWrite, decltype(byKey)>;
    WriteGroups writes(byKey);
    const auto retainWrite = [&](WriteGroups& destination, RelatedWrite value) {
        const auto at = destination.lower_bound(value);
        if (at != destination.end() && !byKey(value, *at)) {
            at->occurrences += value.occurrences;
            if (std::tie(value.memoryOffset, value.diskOffset) <
                std::tie(at->memoryOffset, at->diskOffset)) {
                at->memoryOffset = value.memoryOffset;
                at->diskOffset = value.diskOffset;
            }
        } else {
            destination.emplace_hint(at, std::move(value));
        }
    };
    const auto collect = [&](WriteGroups& destination, const Assignment& assignment,
                             const fs::path& path, const std::string& key, bool isMerged) {
        auto [correlation, relevance] = ownerCorrelation(assignment.owner);
        if (correlation.empty()) return;
        ++writeCount;
        retainWrite(destination, {path, key, assignment.function, assignment.owner, assignment.property,
                    std::move(correlation), assignment.receiver,
                    assignment.diskOffset, assignment.memoryOffset, isMerged, generated(key, isMerged), relevance});
    };
    // Map exact stack frames before any general symbol scan. Broad name
    // matches must not consume this independent work budget.
    constexpr std::size_t kMaxFramePackages = 128, kMaxFrameFunctions = 512,
                          kMaxFrameBytes = 32 * 1024 * 1024;
    std::size_t framePaks = 0, frameUnreadable = 0, framePackages = 0,
                frameFunctions = 0, frameDecoded = 0, frameFailures = 0, frameBytes = 0;
    bool frameCapped = false, frameTimedOut = false;
    std::map<fs::path, PakStamp> frameStamps;
    std::set<fs::path> frameChangedPaks;
    std::set<std::string> frameKeys;
    for (const auto& frame : frameInstructions)
        frameKeys.insert(shared::PackageKey(frame.identity, project));
    for (const auto& path : paks) {
        if (frameKeys.empty()) break;
        if (timeExpired() || framePaks >= kMaxPaks || frameCapped) { frameCapped = true; break; }
        ++framePaks;
        const auto before = ReadPakStamp(path);
        pak::Reader reader(path, deadline);
        if (timeExpired()) { frameCapped = true; break; }
        if (!before) { frameChangedPaks.insert(path); continue; }
        if (!reader.Ok()) {
            if (ReadPakStamp(path) != before) frameChangedPaks.insert(path);
            else ++frameUnreadable;
            continue;
        }
        std::error_code ec;
        const bool isMerged = fs::equivalent(path, merged, ec) && !ec;
        std::vector<std::string> headers;
        for (const auto& [file, entry] : reader.Files()) {
            if (timeExpired()) { frameCapped = true; break; }
            if ((file.ends_with(".uasset") || file.ends_with(".umap")) &&
                frameKeys.contains(shared::PackageKey(file, project))) headers.push_back(file);
        }
        if (timeExpired()) { frameCapped = true; break; }
        std::sort(headers.begin(), headers.end());
        std::vector<FrameMapping> localMappings;
        for (const auto& file : headers) {
            if (timeExpired() || framePackages >= kMaxFramePackages || frameBytes >= kMaxFrameBytes ||
                frameFunctions >= kMaxFrameFunctions) { frameCapped = true; break; }
            ++framePackages;
            const auto key = shared::PackageKey(file, project);
            const auto ownPackage = ownPackageFor(key);
            const auto data = reader.Read(file);
            if (timeExpired()) { frameCapped = true; break; }
            if (data.size() > kMaxFrameBytes - frameBytes) { frameCapped = true; break; }
            frameBytes += data.size();
            const auto tables = package::Parse(data, deadline);
            if (timeExpired()) { frameCapped = true; break; }
            if (!tables) { ++frameFailures; continue; }
            const auto functions = package::FindFunctions(*tables, ownPackage, deadline);
            if (timeExpired()) { frameCapped = true; break; }
            if (functions.empty()) continue;
            std::vector<char> sidecar;
            std::optional<std::span<const char>> split;
            const auto sidecarFile = file.substr(0, file.find_last_of('.')) + ".uexp";
            if (reader.Files().contains(sidecarFile)) {
                if (data.size() != tables->headerSize) { ++frameFailures; continue; }
                sidecar = reader.Read(sidecarFile);
                if (timeExpired()) { frameCapped = true; break; }
                if (sidecar.empty()) { ++frameFailures; continue; }
                if (sidecar.size() > kMaxFrameBytes - frameBytes) { frameCapped = true; break; }
                frameBytes += sidecar.size();
                split = std::span<const char>(sidecar);
            }
            for (const auto& function : functions) {
                const auto identity = symbols::Folded(function.identity);
                if (std::none_of(frameInstructions.begin(), frameInstructions.end(), [&](const auto& frame) {
                    return identity == symbols::Folded(frame.identity);
                })) continue;
                if (timeExpired() || frameFunctions >= kMaxFrameFunctions || frameBytes >= kMaxFrameBytes) {
                    frameCapped = true; break;
                }
                ++frameFunctions;
                const auto payload = package::FunctionPayload(*tables, function, data, split);
                if (!payload) { ++frameFailures; continue; }
                if (payload->size() > kMaxFrameBytes - frameBytes) { frameCapped = true; break; }
                frameBytes += payload->size();
                const auto script = bytecode::FunctionReader(*payload, *tables, deadline).ReadScript();
                if (timeExpired()) { frameCapped = true; break; }
                if (!script) { ++frameFailures; continue; }
                const auto decoded = bytecode::Walker(script->bytes, *tables, script->memorySize, deadline).Run();
                if (timeExpired()) { frameCapped = true; break; }
                if (!decoded.complete) { ++frameFailures; continue; }
                ++frameDecoded;
                for (const auto& frame : frameInstructions) {
                    if (identity != symbols::Folded(frame.identity) || script->memorySize != frame.scriptSize)
                        continue;
                    const auto* expression = bytecode::AtMemoryOffset(decoded, frame.offset);
                    if (!expression || frame.opcode != bytecode::OpName(expression->opcode)) continue;
                    localMappings.push_back({path, key, function.identity, frame.opcode, frame.frame,
                        expression->diskOffset, expression->memoryOffset, isMerged});
                }
            }
        }
        if (ReadPakStamp(path) != before) { frameChangedPaks.insert(path); continue; }
        if (!localMappings.empty()) frameStamps.emplace(path, *before);
        for (auto& mapping : localMappings) frameMappings.push_back(std::move(mapping));
    }
    frameTimedOut = !frameKeys.empty() && deadlineObserved;
    if (frameTimedOut) frameCapped = true;

    for (const auto& path : paks) {
        if (timeExpired() || paksRead >= kMaxPaks || capped) { capped = true; break; }
        ++paksRead;
        const auto before = ReadPakStamp(path);
        std::optional<pak::Reader> readerStorage(std::in_place, path, deadline);
        auto& reader = *readerStorage;
        if (timeExpired()) { capped = true; break; }
        if (!before) { ++changedPaks; continue; }
        if (!reader.Ok()) {
            if (ReadPakStamp(path) != before) ++changedPaks;
            else ++skipped;
            continue;
        }
        std::error_code ec;
        const bool isMerged = fs::equivalent(path, merged, ec) && !ec;
        const auto hitStart = hits.size();
        WriteGroups archiveWrites(byKey);
        const auto inspectedStart = inspected, decodedStart = scriptsDecoded;
        const auto attemptedStart = attempted, bytesStart = bytes, notParsedStart = notParsed;
        const auto frequenciesStart = frequencies, nameOnlyFrequenciesStart = nameOnlyFrequencies;
        const auto nameOnlyPackagesStart = nameOnlyPackages;
        const auto writeCountStart = writeCount;
        std::vector<std::string> headers;
        for (const auto& [file, entry] : reader.Files()) {
            if (timeExpired()) { capped = true; break; }
            if (file.ends_with(".uasset") || file.ends_with(".umap")) headers.push_back(file);
        }
        if (timeExpired()) { capped = true; break; }
        std::sort(headers.begin(), headers.end());
        for (const auto& file : headers) {
            if (hooks && hooks->stopBeforeHeader && hooks->stopBeforeHeader(path)) forcedTimeout = true;
            if (timeExpired() || attempted >= kMaxPackages || bytes >= kMaxHeaderBytes) { capped = true; break; }
            if (reader.Files().at(file) < 0) { ++attempted; ++notParsed; continue; }
            auto data = reader.Read(file);
            if (timeExpired()) { capped = true; break; }
            if (data.size() > kMaxHeaderBytes - bytes) { capped = true; break; }
            ++attempted;
            bytes += data.size();
            auto parsed = package::Parse(data, deadline);
            if (timeExpired()) { capped = true; --attempted; bytes -= data.size(); break; }
            if (!parsed) { ++notParsed; continue; }
            const auto* tables = &*parsed;
            const auto key = shared::PackageKey(file, project);
            if (key.empty()) { ++notParsed; continue; }
            const auto ownPackage = ownPackageFor(key);
            auto matches = matcher.MatchTables(*tables, ownPackage, deadline);
            if (timeExpired()) { capped = true; --attempted; bytes -= data.size(); break; }
            ++inspected;
            const bool framePackage = frameKeys.contains(key);
            if (matches.empty() && !framePackage) continue;
            if (!matches.empty()) {
                // Multiple qualified identities count once per symbol per header.
                std::optional<std::size_t> previous;
                for (const auto& match : matches) {
                    if (previous != match.symbol) ++frequencies[match.symbol];
                    previous = match.symbol;
                    if (match.kind == symbols::Kind::NameMap) ++nameOnlyFrequencies[match.symbol];
                }
                std::erase_if(matches, [](const auto& match) { return match.kind == symbols::Kind::NameMap; });
                if (matches.empty()) ++nameOnlyPackages;
                else hits.push_back({path, key, key + file.substr(file.find_last_of('.')),
                                     isMerged, std::move(matches)});
            }
            const auto functions = package::FindFunctions(*tables, ownPackage, deadline);
            if (timeExpired()) { writeCapped = true; break; }
            if (functions.empty()) continue;
            if (writeCapped || writePackages >= kMaxWritePackages ||
                functionAttempts >= kMaxFunctions) {
                writeCapped = true; ++writePackagesSkipped; continue;
            }
            ++writePackages;
            std::vector<char> sidecar;
            std::optional<std::span<const char>> split;
            const auto sidecarFile = file.substr(0, file.find_last_of('.')) + ".uexp";
            if (reader.Files().contains(sidecarFile)) {
                if (data.size() != tables->headerSize || writeBytes >= kMaxWriteBytes) {
                    ++writePackagesSkipped;
                    if (writeBytes >= kMaxWriteBytes) writeCapped = true;
                    continue;
                }
                sidecar = reader.Read(sidecarFile);
                if (timeExpired()) { writeCapped = true; break; }
                if (sidecar.empty()) { ++writePackagesSkipped; continue; }
                if (sidecar.size() > kMaxWriteBytes - writeBytes) {
                    writeCapped = true; ++writePackagesSkipped; continue;
                }
                writeBytes += sidecar.size();
                split = std::span<const char>(sidecar);
            }
            for (const auto& function : functions) {
                if (timeExpired() || functionAttempts >= kMaxFunctions || writeBytes >= kMaxWriteBytes) {
                    writeCapped = true; break;
                }
                ++functionAttempts;
                const auto payload = package::FunctionPayload(*tables, function, data, split);
                if (!payload) { ++scriptsUnavailable; continue; }
                if (payload->size() > kMaxWriteBytes - writeBytes) {
                    writeCapped = true; ++scriptsUnavailable; break;
                }
                writeBytes += payload->size();
                const auto script = bytecode::FunctionReader(*payload, *tables, deadline).ReadScript();
                if (timeExpired()) { writeCapped = true; break; }
                if (!script) { ++scriptsUnavailable; continue; }
                const auto decoded = bytecode::Walker(script->bytes, *tables, script->memorySize, deadline).Run();
                if (timeExpired()) { writeCapped = true; break; }
                if (!decoded.complete) { ++scriptsUnavailable; continue; }
                ++scriptsDecoded;
                for (const auto& write : decoded.writes) {
                    if (timeExpired()) { writeCapped = true; break; }
                    if (write.destination.receiver == bytecode::Receiver::PersistentFrame ||
                        write.destination.receiver == bytecode::Receiver::Local) continue;
                    const auto owner = tables->Identity(write.destination.field.owner, ownPackage);
                    if (owner.empty()) continue;
                    std::string property;
                    const auto& segments = write.destination.field.segments;
                    for (auto it = segments.rbegin(); it != segments.rend(); ++it) {
                        if (!property.empty()) property += '.';
                        property += *it;
                        if (property.size() > 1024) break;
                    }
                    if (property.empty()) continue;
                    Assignment assignment{function.identity, owner, std::move(property),
                        write.destination.receiver, write.diskOffset, write.memoryOffset};
                    collect(archiveWrites, assignment, path, key, isMerged);
                }
            }
        }
        readerStorage.reset();
        if (hooks && hooks->beforeResourceVerify) hooks->beforeResourceVerify(path);
        if (ReadPakStamp(path) != before) {
            ++changedPaks;
            frequencies = frequenciesStart;
            nameOnlyFrequencies = nameOnlyFrequenciesStart;
            nameOnlyPackages = nameOnlyPackagesStart;
            hits.resize(hitStart);
            writeCount = writeCountStart;
            discardedHeaders += attempted - attemptedStart;
            discardedBytes += bytes - bytesStart;
            notParsed = notParsedStart;
            inspected = inspectedStart;
            scriptsUnavailable += scriptsDecoded - decodedStart;
            scriptsDecoded = decodedStart;
        } else {
            writes.merge(archiveWrites);
            for (const auto& write : archiveWrites) retainWrite(writes, write);
        }
    }
    // Freeze scan coverage once. Formatting and resolving already collected
    // evidence must not consume the scan deadline or change its result.
    const bool scanTimedOut = deadlineObserved;
    const bool partialHeaders = skipped || changedPaks || inspected != attempted;
    const char* headerCoverage = scanTimedOut ? "capped_time" : capped ? "capped" :
        partialHeaders ? "partial" : "discovered_paks";
    // A PAK can change between the independent frame and resource passes.
    // Recheck the small set of archives that produced frame mappings.
    std::set<fs::path> discardedFramePaks;
    for (const auto& [path, stamp] : frameStamps)
        if (ReadPakStamp(path) != std::optional<PakStamp>(stamp)) {
            discardedFramePaks.insert(path);
            frameChangedPaks.insert(path);
        }
    const auto discardedMappings = std::erase_if(frameMappings, [&](const auto& mapping) {
        return discardedFramePaks.contains(mapping.pak);
    });
    mappedCopies = frameMappings.size();

    for (auto& hit : hits) {
        // Preserve the strongest per-symbol contribution for package display
        // priority, even when several qualified identities match the symbol.
        std::map<std::size_t, double> strongest;
        for (const auto& match : hit.matches) {
            auto& strength = strongest[match.symbol];
            strength = (std::max)(strength, symbols::Strength(match));
        }
        for (const auto& [symbol, strength] : strongest)
            hit.score += symbols::Weight(sought[symbol].relevance, inspected, frequencies[symbol]) * strength;
    }
    std::sort(hits.begin(), hits.end(), [](const Hit& a, const Hit& b) {
        if (a.score != b.score) return a.score > b.score;
        if (a.package != b.package) return a.package < b.package;
        return a.pak < b.pak;
    });
    // Import/export maps are serialized in the exact inspected header.
    // Sidecar providers and generated inputs are provenance, not holders of
    // that resource-map evidence, and stay in the per-file output.
    using ModEvidence = std::map<std::uint64_t, std::map<std::string, std::string>>;
    ModEvidence exportsByMod, importsByMod;
    for (const auto& hit : hits) {
        const auto* owner = packageOwner(hit.package, hit.merged);
        if (!owner) continue;
        const auto header = owner->files.find(hit.header);
        if (header == owner->files.end() || !header->second.effectiveModOrder) continue;
        const auto order = *header->second.effectiveModOrder;
        const auto add = [&](ModEvidence& group) {
            group[order].emplace(hit.package, owner->effectiveModOrder ? "effective" : owner->status + "_header_provider");
        };
        bool definition = false, import = false;
        for (const auto& match : hit.matches) {
            if (!match.qualified) continue;
            definition |= match.kind == symbols::Kind::Export;
            import |= match.kind == symbols::Kind::Import;
        }
        if (definition) add(exportsByMod);
        if (import) add(importsByMod);
    }
    std::sort(frameMappings.begin(), frameMappings.end(), [](const auto& a, const auto& b) {
        return std::tie(a.frame, a.pak, a.function, a.diskOffset) <
               std::tie(b.frame, b.pak, b.function, b.diskOffset);
    });
    std::ostringstream out;
    shared::ReportPaths reportPaths(shared::ProjectDir(gameExe));
    out << "\n" << kSymbolsMarker << "\n";
    out << "analysis.mode             : ue4_27_resource_maps\n";
    out << "analysis.coverage         : " << headerCoverage << "\n";
    out << "analysis.paks_attempted   : " << paksRead << " of " << paks.size() << "\n";
    out << "analysis.paks_unreadable  : " << skipped << "\n";
    out << "analysis.headers_read     : " << inspected << " of " << attempted << "\n";
    out << "analysis.header_bytes     : " << bytes << "\n";
    out << "analysis.paks_changed_or_unverified : " << changedPaks << "\n";
    out << "analysis.headers_discarded : " << discardedHeaders << "\n";
    out << "analysis.header_bytes_discarded : " << discardedBytes << "\n";
    out << "analysis.headers_not_parsed : " << notParsed << "\n";
    out << "analysis.ownership        : " << (ownership.valid ? "verified_current_installation" :
        ownership.stale ? "stale" : ownership.present ? "invalid" : "unavailable") << "\n";
    if (ownership.present && !ownership.valid)
        out << "analysis.ownership_error  : " << SafeText(ownership.error) << "\n";
    for (std::size_t i = 0; i < sought.size(); ++i)
        out << "symbol[" << i + 1 << "] : " << SafeText(sought[i].name, 128)
            << " (headers=" << frequencies[i] << "/" << inspected
            << "; name_map_only_headers=" << nameOnlyFrequencies[i] << ")\n";
    out << "name_map_only.packages    : " << nameOnlyPackages << "\n";
    constexpr std::size_t kMaxModsListed = 15, kMaxModPackages = 5, kMaxPackagesListed = 15,
                          kMaxGeneratedListed = 5, kMaxMatchesListed = 5,
                          kMaxWritesListed = 15, kMaxGeneratedWritesListed = 8, kMaxFrameMappingsListed = 32;
    std::set<std::uint64_t> evidenceMods;
    for (const auto& [order, packages] : exportsByMod) evidenceMods.insert(order);
    for (const auto& [order, packages] : importsByMod) evidenceMods.insert(order);
    out << "static_mod_evidence.coverage : " << (scanTimedOut || capped || partialHeaders ?
        headerCoverage : "collected_package_evidence") << "\n";
    out << "static_mod_evidence.total : " << evidenceMods.size() << "\n";
    out << "static_mod_evidence.method : qualified_frame_identities_by_kind_not_ranked\n";
    const auto listEvidence = [&](const std::string& kind, const ModEvidence& group) {
        const auto label = "static_mod_evidence." + kind;
        out << label << ".total : " << group.size() << "\n";
        std::size_t index = 0;
        for (const auto& [order, packages] : group) {
            if (index >= kMaxModsListed) break;
            const auto prefix = label + "[" + std::to_string(++index) + "].";
            out << prefix << "mod : " << SafeText(ownership.sourceMods.at(order).name)
                << " (integration_order=" << order << ")\n";
            out << prefix << "packages.total : " << packages.size() << "\n";
            std::size_t listedPackages = 0;
            for (const auto& [key, role] : packages) {
                if (listedPackages++ >= kMaxModPackages) break;
                out << prefix << "package : " << SafeText(key, 512) << "; " << role << "\n";
            }
            out << prefix << "packages.omitted : " << (packages.size() > kMaxModPackages ? packages.size() - kMaxModPackages : 0) << "\n";
        }
        out << label << ".omitted : " << group.size() - index << "\n";
    };
    listEvidence("export_definition", exportsByMod);
    listEvidence("resolved_import", importsByMod);
    const auto ownershipLines = [&](const std::string& prefix, const std::string& key, bool isMerged) {
        if (const auto* owner = packageOwner(key, isMerged)) {
            out << prefix << "ownership : " << owner->status << "\n";
            if (owner->effectiveModOrder) {
                const auto& mod = ownership.sourceMods.at(*owner->effectiveModOrder);
                out << prefix << "mod       : " << SafeText(mod.name) << "\n";
                out << prefix << "integration_order : " << *owner->effectiveModOrder << "\n";
            } else FileProviderLines(out, prefix, *owner, ownership);
        } else {
            out << prefix << "ownership : " << (isMerged ? "unresolved" : "physical_pak_only") << "\n";
        }
    };
    const auto generatedHits = static_cast<std::size_t>(std::count_if(hits.begin(), hits.end(),
        [&](const Hit& hit) { return generated(hit.package, hit.merged); }));
    out << "ranked_packages.total     : " << hits.size() << "\n";
    out << "ranked_packages.non_generated_or_unresolved : " << hits.size() - generatedHits << "\n";
    out << "generated_packages.total  : " << generatedHits << "\n";
    std::map<std::string, std::vector<std::string>> possibleSources;
    if (context) {
        // Only look up source-index names for packages that will be displayed.
        std::size_t planned = 0, plannedGenerated = 0;
        for (const auto& hit : hits) {
            const bool isGenerated = generated(hit.package, hit.merged);
            auto& count = isGenerated ? plannedGenerated : planned;
            if (count >= (isGenerated ? kMaxGeneratedListed : kMaxPackagesListed)) continue;
            ++count;
            if (hit.merged) possibleSources.try_emplace(hit.package);
        }
        if (!possibleSources.empty()) {
            for (const auto& mod : context->installedMods) {
                std::set<std::string> seen;
                for (const auto& indexed : mod.archiveIndex.paks) {
                    for (const auto& file : indexed.packages) {
                        auto key = shared::PackageKey(file, project);
                        const auto it = possibleSources.find(key);
                        const auto* owner = packageOwner(key, true);
                        if (it != possibleSources.end() && (!owner || !owner->RecordedSource(mod.integrationOrder)) &&
                            seen.insert(std::move(key)).second)
                            it->second.push_back(SafeText(mod.name) + " (integration_order=" +
                                std::to_string(mod.integrationOrder) + ")");
                    }
                }
            }
            out << "possible_source.coverage : " << (scanTimedOut || capped || partialHeaders ? headerCoverage : "source_index_matches") << "\n";
        }
    }
    std::size_t listed = 0, listedGenerated = 0;
    for (const auto& hit : hits) {
        const bool isGenerated = generated(hit.package, hit.merged);
        auto& index = isGenerated ? listedGenerated : listed;
        if (index >= (isGenerated ? kMaxGeneratedListed : kMaxPackagesListed)) continue;
        const auto prefix = std::string(isGenerated ? "generated_match[" : "symbol_match[") +
            std::to_string(++index) + "].";
        out << prefix << "package : " << SafeText(hit.package, 512) << "\n";
        out << prefix << "pak     : " << reportPaths(hit.pak) << "\n";
        ownershipLines(prefix, hit.package, hit.merged);
        if (hit.merged) {
            const auto possible = possibleSources.find(hit.package);
            if (possible != possibleSources.end()) {
                const auto label = prefix + (packageOwner(hit.package, true) ? "additional_source" : "possible_source");
                out << label << ".total : " << possible->second.size() << "\n";
                for (std::size_t i = 0; i < possible->second.size() && i < kMaxModsListed; ++i)
                    out << label << " : " << possible->second[i] << "\n";
                out << label << ".omitted : " << (possible->second.size() > kMaxModsListed ?
                    possible->second.size() - kMaxModsListed : 0) << "\n";
            }
        }
        auto matches = hit.matches;
        const auto weight = [&](const auto& match) {
            return symbols::Weight(sought[match.symbol].relevance, inspected, frequencies[match.symbol]) *
                   symbols::Strength(match);
        };
        std::stable_sort(matches.begin(), matches.end(), [&](const auto& a, const auto& b) {
            return weight(a) > weight(b);
        });
        out << prefix << "matches.total : " << matches.size() << "\n";
        out << prefix << "matches.omitted : " << (matches.size() > kMaxMatchesListed ? matches.size() - kMaxMatchesListed : 0) << "\n";
        for (std::size_t i = 0; i < matches.size() && i < kMaxMatchesListed; ++i) {
            const auto& match = matches[i];
            out << prefix << "name    : " << SafeText(sought[match.symbol].name, 128)
                << " (relevance=" << sought[match.symbol].relevance << ")\n";
            out << prefix << "evidence: " << symbols::Label(match.kind);
            if (!match.identity.empty())
                out << "; " << (match.type == "ambiguous" ? "ambiguous" :
                    match.qualified ? "qualified_identity" : "short_name_only");
            if (!match.type.empty()) out << "; type=" << SafeText(match.type, 256);
            out << "\n";
            if (!match.identity.empty())
                out << prefix << "identity: " << SafeText(match.identity, 512) << "\n";
        }
    }
    out << "symbol_match.total        : " << hits.size() - generatedHits << "\n";
    out << "symbol_match.omitted      : " << hits.size() - generatedHits - listed << "\n";
    out << "generated_match.total     : " << generatedHits << "\n";
    out << "generated_match.omitted   : " << generatedHits - listedGenerated << "\n";
    out << "verdict                   : " << (hits.empty() ? "no_resolved_resource_matches_in_inspected_headers" :
        "potential_static_relationships") << "\n";
    out << "frame_map.scope           : inspected_mod_pak_copies_only\n";
    out << "frame_map.coverage        : " << (frameInstructions.empty() ? "no_frame_offsets" :
        frameTimedOut ? "capped_time" :
        frameCapped ? "capped" : frameUnreadable || !frameChangedPaks.empty() || frameFailures || discardedMappings ? "partial" : "inspected_mod_pak_copies") << "\n";
    out << "frame_map.paks_attempted  : " << framePaks << " of " << paks.size() << "\n";
    out << "frame_map.paks_unreadable : " << frameUnreadable << "\n";
    out << "frame_map.paks_changed_or_unverified : " << frameChangedPaks.size() << "\n";
    out << "frame_map.packages_attempted : " << framePackages << "\n";
    out << "frame_map.functions_attempted : " << frameFunctions << "\n";
    out << "frame_map.functions_decoded : " << frameDecoded << "\n";
    out << "frame_map.decode_failures : " << frameFailures << "\n";
    out << "frame_map.discarded_copies : " << discardedMappings << "\n";
    out << "frame_map.frames_with_offsets : " << frameInstructions.size() << "\n";
    out << "frame_map.candidate_copies : " << mappedCopies << "\n";
    out << "frame_map.total           : " << frameMappings.size() << "\n";
    out << "frame_map.omitted         : " << (frameMappings.size() > kMaxFrameMappingsListed ? frameMappings.size() - kMaxFrameMappingsListed : 0) << "\n";
    for (std::size_t i = 0; i < frameMappings.size() && i < kMaxFrameMappingsListed; ++i) {
        const auto& mapping = frameMappings[i];
        const auto prefix = "frame_map[" + std::to_string(i + 1) + "].";
        out << prefix << "frame         : " << mapping.frame << "\n";
        out << prefix << "function      : " << SafeText(mapping.function, 512) << "\n";
        out << prefix << "pak           : " << reportPaths(mapping.pak) << "\n";
        out << prefix << "opcode        : " << mapping.opcode << "\n";
        out << prefix << "disk_offset   : " << mapping.diskOffset << "\n";
        out << prefix << "memory_offset : " << mapping.memoryOffset << "\n";
        ownershipLines(prefix, mapping.package, mapping.merged);
        out << prefix << "verification  : matching_identity_size_opcode_not_loaded_copy_proof\n";
    }
    out << "write_scan.scope          : functions_in_symbol_or_frame_matching_packages\n";
    out << "write_scan.coverage       : " << (scanTimedOut ? "capped_time" :
        writeCapped || capped ? "capped" :
        writePackagesSkipped || scriptsUnavailable || skipped || changedPaks || inspected != attempted ? "partial" : "inspected_candidates") << "\n";
    out << "write_scan.packages_attempted : " << writePackages << "\n";
    out << "write_scan.packages_skipped   : " << writePackagesSkipped << "\n";
    out << "write_scan.functions_attempted: " << functionAttempts << "\n";
    out << "write_scan.scripts_decoded    : " << scriptsDecoded << "\n";
    out << "write_scan.scripts_unavailable: " << scriptsUnavailable << "\n";
    out << "write_scan.related_writes     : " << writeCount << "\n";
    std::vector<const RelatedWrite*> orderedWrites;
    orderedWrites.reserve(writes.size());
    for (const auto& write : writes) orderedWrites.push_back(&write);
    std::sort(orderedWrites.begin(), orderedWrites.end(),
        [&](const auto* a, const auto* b) { return betterWrite(*a, *b); });
    std::size_t listedWrites = 0, listedGeneratedWrites = 0, represented = 0;
    for (const auto* item : orderedWrites) {
        const auto& write = *item;
        auto& index = write.generated ? listedGeneratedWrites : listedWrites;
        if (index >= (write.generated ? kMaxGeneratedWritesListed : kMaxWritesListed)) continue;
        const auto prefix = std::string(write.generated ? "generated_write[" : "static_write[") +
            std::to_string(++index) + "].";
        represented += write.occurrences;
        out << prefix << "package       : " << SafeText(write.package, 512) << "\n";
        out << prefix << "pak           : " << reportPaths(write.pak) << "\n";
        out << prefix << "function      : " << SafeText(write.function, 512) << "\n";
        out << prefix << "property_owner: " << SafeText(write.owner, 512) << "\n";
        out << prefix << "property      : " << SafeText(write.property, 512) << "\n";
        out << prefix << "correlation   : " << write.correlation << "; relevance=" << write.relevance << "\n";
        out << prefix << "receiver      : " <<
            (write.receiver == bytecode::Receiver::ExplicitContext ? "explicit_context_unknown_instance" :
             write.receiver == bytecode::Receiver::DefaultObject ? "default_object" : "current_object") << "\n";
        out << prefix << "memory_offset : " << write.memoryOffset
            << "; disk_offset=" << write.diskOffset << "; occurrences=" << write.occurrences << "\n";
        ownershipLines(prefix, write.package, write.merged);
    }
    const auto generatedWriteGroups = static_cast<std::size_t>(std::count_if(writes.begin(), writes.end(),
        [](const auto& write) { return write.generated; }));
    out << "static_write.total        : " << writes.size() - generatedWriteGroups << "\n";
    out << "static_write.omitted      : " << writes.size() - generatedWriteGroups - listedWrites << "\n";
    out << "generated_write.total     : " << generatedWriteGroups << "\n";
    out << "generated_write.omitted   : " << generatedWriteGroups - listedGeneratedWrites << "\n";
    out << "write_scan.listed_groups  : " << listedWrites << "\n";
    out << "write_scan.generated_groups : " << listedGeneratedWrites << "\n";
    out << "write_scan.represented_assignments : " << represented << "\n";
    out << "write_scan.verdict        : " << (writeCount ? "potential_class_related_assignments" :
        "none_found_in_direct_assignments") << "\n";
    out << "          Assignments are grouped by destination/function/PAK; offsets show one example.\n"
           "          Explicit context is prioritized but may resolve to self; no runtime write or corrupt value is proven.\n";
    out << "analysis.deadline        : " << (scanTimedOut ? "capped_time" : "within_budget") << "\n";
    out << "verification.causation    : not_established\n";
    out << "          Name-map matches are weak; even resolved imports do not prove calls, property writes, execution or causation.\n"
           "          Unreadable/unsupported PAKs, limits, native or Lua setters, by-ref struct/array operations,\n"
           "          out-parameters, data assets and DataTable rows can hide relationships.\n"
           "          Physical PAK discovery is not proof of runtime mounting; snapshot matches describe the current install.\n";
    return out.str();
}

/*
What the paks themselves say about two fatals a version mismatch between mods and the game produces. It needs
nothing but the game's folder; a mintfixed manifest, when one is there, only adds the mods' names.

"Failed to find function F in C": a mod ships its own, older copy of the Blueprint that defines F (C or a
parent of it), and the game's newer callers find nothing to call. Package names cannot show that, because the
caller and C are often both the game's own, so this compares bytes. For every game package another pak
replaces, that copy is searched for F's name and, only when it is absent, the game's copy. "The game's names
F, the replacement does not" is a stale copy.

"Could not find SuperStruct P to create C": which paks hold a package named C, and whether any holds one
named P. None means the mod that provides P is missing or from before P existed.

ponytail: `relation` asks only whether C's own package names the stale one, which finds C and its direct
parent or components. A grandparent reads "not_named_by_target_class" and the verdict stays "probable". Walk
the export table's SuperIndex if such a report turns up.
*/
std::string AnalyzePaks(const std::string& report, const fs::path& gameExe, const std::vector<fs::path>& extraPaks,
                        const mintfixed::Context* context, const mintfixed::LoadedOwnership& ownership) {
    constexpr std::size_t kMaxOverlaid = 20000, kMaxListed = 15;
    const auto project = ProjectName(gameExe);
    if (project.empty()) return {};
    const auto failure = blueprint::ParseFailure(report, project);
    std::string superName, createdName;
    for (std::size_t at = 0; at < report.size(); ) {
        const auto end = report.find('\n', at);
        const std::string_view line(report.data() + at, (end == std::string::npos ? report.size() : end) - at);
        if (line.starts_with("assert  : ")) { triage::FatalNames(line, superName, createdName); break; }
        if (end == std::string::npos) break;
        at = end + 1;
    }
    const bool missingFunction = !failure.functionName.empty();
    const bool missingSuper = !superName.empty() && superName != createdName;
    if (!missingFunction && !missingSuper) return {};

    std::ostringstream out;
    shared::ReportPaths reportPaths(shared::ProjectDir(gameExe));
    const fs::path gamePak = shared::VanillaPakPath(gameExe);
    const auto paks = OtherPaks(gameExe, extraPaks);
    const auto merged = shared::ProjectDir(gameExe) / "Content" / "Paks" / "mods_P.pak";
    const auto modLines = [&](const std::string& prefix, const std::string& package,
                              const fs::path& physicalPak) {
        std::error_code ec;
        // The optional manifest describes only mods_P.pak. Never attach its
        // source names to vanilla or a different physical mod archive.
        if (!fs::equivalent(physicalPak, merged, ec) || ec) return;
        const auto* owner = ownership.Find(package);
        if (owner) {
            out << prefix << "ownership   : " << owner->status << "\n";
            if (owner->effectiveModOrder)
                out << prefix << "mod[1]       : " << SafeText(ownership.sourceMods.at(*owner->effectiveModOrder).name) << "\n";
            else FileProviderLines(out, prefix, *owner, ownership);
        }
        const auto names = ModsShipping(context, package, project, owner);
        const auto label = prefix + (owner ? "additional_source" : "possible_source");
        out << label << ".total : " << names.size() << "\n";
        for (std::size_t i = 0; i < names.size() && i < kMaxListed; ++i)
            out << label << "[" << i + 1 << "] : " << names[i] << "\n";
        out << label << ".omitted : " << (names.size() > kMaxListed ? names.size() - kMaxListed : 0) << "\n";
    };

    if (missingFunction) {
        out << "failure.function          : " << SafeText(failure.functionName, 128) << "\n";
        out << "failure.target_class      : " << SafeText(failure.targetClass, 128) << "\n";
        pak::Reader game(gamePak);
        if (!game.Ok()) out << "stale_copy.status         : game_pak_unreadable\n";
        else {
            std::vector<std::string> gameFiles;
            for (const auto& [file, entry] : game.Files()) gameFiles.push_back(file);
            auto targets = blueprint::ClassPathCandidates(gameFiles, failure.targetClass, project);
            struct Stale { std::string package, relation; fs::path pak; };
            std::vector<Stale> stale;
            std::size_t overlaid = 0, notCompared = 0, unreadablePaks = 0;
            bool capped = false;
            for (const auto& path : paks) {
                pak::Reader other(path);
                if (!other.Ok()) { ++unreadablePaks; continue; }
                // What the target class's package is as loaded: a replacement's copy, else the game's.
                std::vector<std::vector<char>> targetBytes;
                for (const auto& target : targets) {
                    auto bytes = other.Read(target + ".uasset");
                    if (bytes.empty()) bytes = game.Read(target + ".uasset");
                    if (!bytes.empty()) targetBytes.push_back(std::move(bytes));
                }
                for (const auto& [file, entry] : other.Files()) {
                    if (!file.ends_with(".uasset") || !game.Files().contains(file)) continue;
                    if (++overlaid > kMaxOverlaid) { capped = true; break; }
                    const auto replacement = other.Read(file);
                    if (replacement.empty()) { ++notCompared; continue; }
                    if (pak::HasName(replacement, failure.functionName)) continue;
                    const auto original = game.Read(file);
                    if (original.empty()) { ++notCompared; continue; }
                    if (!pak::HasName(original, failure.functionName)) continue;
                    Stale hit{ shared::PackageKey(file, project), "not_named_by_target_class", path };
                    const std::string content = project + "/content/";
                    if (std::find(targets.begin(), targets.end(), hit.package) != targets.end())
                        hit.relation = "target_class";
                    else if (hit.package.starts_with(content)) {
                        const std::string objectPath = "/Game/" + hit.package.substr(content.size());
                        if (std::any_of(targetBytes.begin(), targetBytes.end(),
                                        [&](const auto& bytes) { return pak::HasName(bytes, objectPath); }))
                            hit.relation = "named_by_target_class";
                    }
                    stale.push_back(std::move(hit));
                }
            }
            std::sort(stale.begin(), stale.end(), [](const Stale& a, const Stale& b) {
                const bool ra = a.relation != "not_named_by_target_class", rb = b.relation != "not_named_by_target_class";
                return ra != rb ? ra : a.package < b.package;
            });
            out << "stale_copy.status         : " << (capped ? "compared_first_20000_only" : "compared") << "\n";
            out << "stale_copy.paks_searched  : " << paks.size() - unreadablePaks << " of " << paks.size() << "\n";
            out << "stale_copy.replaced_game_packages : " << (std::min)(overlaid, kMaxOverlaid) << "\n";
            if (notCompared) out << "stale_copy.not_compared   : " << notCompared << "\n";
            out << "stale_copy.detected       : " << stale.size() << "\n";
            bool related = false;
            for (std::size_t i = 0; i < stale.size(); ++i) {
                if (i == kMaxListed) { out << "stale_copy.omitted        : " << stale.size() - kMaxListed << "\n"; break; }
                const auto& hit = stale[i];
                const auto prefix = "stale_copy[" + std::to_string(i + 1) + "].";
                related = related || hit.relation != "not_named_by_target_class";
                out << prefix << "package      : " << SafeText(hit.package, 512) << "\n";
                out << prefix << "pak          : " << reportPaths(hit.pak) << "\n";
                out << prefix << "evidence     : the game's copy names " << SafeText(failure.functionName, 128)
                    << ", the replacement does not\n";
                out << prefix << "relation     : " << hit.relation << "\n";
                modLines(prefix, hit.package, hit.pak);
            }
            out << "verdict                   : "
                << (stale.empty() ? "no_stale_copy_found" : related ? "stale_copy" : "probable_stale_copy") << "\n";
            if (!stale.empty())
                out << "          A pak replaces a game Blueprint with a copy from before " << SafeText(failure.functionName, 128)
                    << " existed.\n          Update or remove the mod that ships the package above.\n";
        }
    }

    if (missingSuper) {
        struct Hit { std::string package; fs::path pak; };
        std::vector<Hit> children, parents;
        std::vector<fs::path> all{ gamePak };
        all.insert(all.end(), paks.begin(), paks.end());
        for (const auto& path : all) {
            const auto files = triage::PakFiles(path);
            for (const auto& package : blueprint::ClassPathCandidates(files, createdName, project)) children.push_back({ package, path });
            for (const auto& package : blueprint::ClassPathCandidates(files, superName, project)) parents.push_back({ package, path });
        }
        // A function's SuperStruct is a function: no package carries either name, and the load triage covers it.
        if (!children.empty()) {
            out << "failure.child_class       : " << SafeText(createdName, 128) << "\n";
            out << "failure.parent_class      : " << SafeText(superName, 128) << "\n";
            const auto list = [&](const std::string& label, const std::vector<Hit>& hits) {
                out << label << ".packages" << std::string(17 - label.size(), ' ') << ": " << hits.size() << "\n";
                for (std::size_t i = 0; i < hits.size() && i < kMaxListed; ++i) {
                    const auto prefix = label + "[" + std::to_string(i + 1) + "].";
                    out << prefix << "package      : " << SafeText(hits[i].package, 512) << "\n";
                    out << prefix << "pak          : " << reportPaths(hits[i].pak) << "\n";
                    modLines(prefix, hits[i].package, hits[i].pak);
                }
            };
            list("child", children);
            list("parent", parents);
            if (parents.empty())
                out << "verdict                   : parent_package_not_installed\n"
                       "          No pak holds a package named " << SafeText(superName, 128) << ". The mods that ship the child need\n"
                       "          another mod that provides it: it is missing, disabled, or a version from before that\n"
                       "          class existed. Install or update that mod.\n";
            else
                out << "verdict                   : parent_package_present\n"
                       "          A package by the parent's name is installed, so child and parent most likely come from\n"
                       "          different versions. Update the mods that ship them together.\n";
        }
    }
    const std::string body = out.str();
    return body.empty() ? body : "\n" + std::string(kCompatMarker) + "\n" + body;
}
} // namespace

bool AppendTo(const fs::path& report, const fs::path& gameExe,
              const std::vector<fs::path>& extraPaks, bool staticAnalysis,
              std::chrono::milliseconds staticBudget, const ScanHooks* hooks) {
    // Bitfix is independent of the bounded asset-analysis reader and its
    // writes. Attempt it on every asset-analysis failure, just as on the
    // normal path, without claiming that the failed analysis succeeded.
    const auto assetFailure = [&]() {
        (void)bpc::bitfix::AppendTo(report, gameExe);
        return false;
    };
    std::error_code ec;
    if (!fs::is_regular_file(report, ec) || fs::file_size(report, ec) > kMaxReportBytes || ec)
        return assetFailure();
    std::string body;
    {
        std::ifstream in(report, std::ios::binary);
        if (!in) return assetFailure();
        const auto reportSize = fs::file_size(report, ec);
        if (ec || reportSize > kMaxReportBytes) {
            in.close();
            return assetFailure();
        }
        body.resize(static_cast<std::size_t>(reportSize));
        in.read(body.data(), static_cast<std::streamsize>(body.size()));
        const bool complete = in && in.peek() == std::char_traits<char>::eof() && !in.bad();
        in.close();
        if (!complete) return assetFailure();
    }
    const bool needsMintfixed = body.find(kMintfixedMarker) == std::string::npos;
    std::string sections;
    mintfixed::LoadedContext loaded;
    mintfixed::LoadedOwnership ownership;
    try {
        loaded = mintfixed::Load(gameExe);
        ownership = mintfixed::LoadOwnership(gameExe, loaded.valid ? &loaded.context : nullptr);
    } catch (const std::exception&) {}
    const auto* context = loaded.valid ? &loaded.context : nullptr;
    if (needsMintfixed) {
        // Older installations without mintfixed retain their original analysis unchanged.
        if (loaded.present) {
            try {
                sections += AnalyzeMintfixed(loaded, body, gameExe, ownership);
            }
            catch (const std::exception& e) {
                sections += "\n--- mintfixed mod attribution (bpcrash.exe) ---\nstatus       : analysis_failed\nerror.message: ";
                sections += SafeText(shared::ReportError(e));
                sections += "\n";
            }
        }
    }
    // The pak comparison stands on its own: it runs with or without a mintfixed manifest, which only names the mods.
    if (body.find(kCompatMarker) == std::string::npos) {
        try { sections += AnalyzePaks(body, gameExe, extraPaks, context, ownership); }
        catch (const std::exception&) {}
    }
    // Commit the existing diagnostics before doing any experimental work.
    const auto append = [&](const std::string& content) {
        if (content.empty()) return true;
        std::ofstream out(report, std::ios::binary | std::ios::app);
        if (!out) return false;
        out << shared::RedactReportText(content);
        out.flush();
        return static_cast<bool>(out);
    };
    const bool appended = !sections.empty();
    if (!append(sections)) return assetFailure();
    sections.clear();
    // Preserve the historical section order, even when static analysis is off.
    const bool bitfixOk = bpc::bitfix::AppendTo(report, gameExe);
    if (staticAnalysis && body.find(kSymbolsMarker) == std::string::npos) {
        try {
            sections += AnalyzeStaticSymbols(body, gameExe, extraPaks, ownership, context, staticBudget, hooks);
        } catch (const std::exception& e) {
            sections += "\n" + std::string(kSymbolsMarker) + "\nstatus : analysis_failed\nerror : " +
                        SafeText(shared::ReportError(e)) + "\n";
        }
    }
    return append(sections) && bitfixOk && (appended || !sections.empty());
}
} // namespace bpc::analysis
