#include "Triage.h"
#include "AssetAnalysis.h"
#include "AnalysisCommon.h"
#include "ReportSelection.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <fstream>
#include <map>
#include <set>

namespace bpc::triage
{
    namespace
    {
        using shared::Lower;
        using shared::StartsWith;
        using shared::PathUtf8;
        using shared::ProjectDir;
        using shared::ReadLines;
        using shared::ReadAt;
        // The last path component after '.' or ':': "/Game/A/B.B_C:Fn" -> "Fn".
        std::string_view Tail(std::string_view p)
        {
            const auto at = p.find_last_of(".:");
            return at == std::string_view::npos ? p : p.substr(at + 1);
        }

        std::string_view TrimLeft(std::string_view s)
        {
            while (!s.empty() && (s[0] == ' ' || s[0] == '\t')) s.remove_prefix(1);
            return s;
        }

        // A serialized FString: int32 length, then that many bytes (UTF-8/ANSI) or -length UTF-16 units.
        bool ReadFString(const std::vector<char>& b, size_t& at, std::string& out)
        {
            if (at + 4 > b.size()) return false;
            int32_t n;
            std::memcpy(&n, &b[at], 4);
            at += 4;
            out.clear();
            if (n < 0)
            {
                const size_t units = static_cast<size_t>(-static_cast<int64_t>(n));
                if (at + units * 2 > b.size()) return false;
                for (size_t i = 0; i < units; ++i)
                {
                    const auto c = static_cast<uint16_t>(static_cast<uint8_t>(b[at + 2 * i]) | (static_cast<uint8_t>(b[at + 2 * i + 1]) << 8));
                    if (c) out += (c < 0x80) ? static_cast<char>(c) : '?';
                }
                at += units * 2;
                return true;
            }
            if (at + static_cast<size_t>(n) > b.size()) return false;
            out.assign(&b[at], static_cast<size_t>(n));
            while (!out.empty() && out.back() == 0) out.pop_back();
            at += static_cast<size_t>(n);
            return true;
        }

        template <class T> bool Get(const std::vector<char>& b, size_t& at, T& v)
        {
            if (at + sizeof(T) > b.size()) return false;
            std::memcpy(&v, &b[at], sizeof(T));
            at += sizeof(T);
            return true;
        }

    }

    bool FatalNames(std::string_view message, std::string& super, std::string& created)
    {
        static constexpr std::string_view kHead = "Could not find SuperStruct ", kMid = " to create ";
        const auto a = message.find(kHead);
        if (a == std::string_view::npos) return false;
        const auto rest = message.substr(a + kHead.size());
        const auto m = rest.find(kMid);
        if (m == std::string_view::npos) return false;
        super = std::string(rest.substr(0, m));
        const auto c = rest.substr(m + kMid.size());
        created = std::string(c.substr(0, c.find_first_of(" \t\r\n")));
        return !super.empty() && !created.empty();
    }

    bool LastDump(const std::vector<std::string>& lines, Dump& out)
    {
        size_t start = lines.size();
        for (size_t i = lines.size(); i-- > 0; )
            if (lines[i].find("****DumpDependencies") != std::string::npos) { start = i; break; }
        if (start == lines.size()) return false;

        out = Dump{};
        out.line = start;
        size_t j = start + 1;
        for (; j < lines.size() && lines[j].find("LogStreaming") != std::string::npos; ++j)
        {
            const auto e = lines[j].find("Error:");
            const std::string_view body = TrimLeft(std::string_view(lines[j]).substr(e == std::string::npos ? 0 : e + 6));
            if (StartsWith(body, "Export "))
            {
                const auto sp = body.find(' ', 7);   // "Export <index> <path>"
                out.exportPath = std::string(TrimLeft(body.substr(sp == std::string_view::npos ? 7 : sp)));
            }
            else if (StartsWith(body, "Linker is ")) out.linker = std::string(body.substr(10));
            else if (StartsWith(body, "Dep ")) {}
            else if (StartsWith(body, "Missing Dependency, request for "))
            {
                const auto obj = body.substr(32);
                out.missing.emplace_back(obj.substr(0, obj.find(" but it hasn't")));
            }
            else break;
        }
        out.after = lines.size() - j;
        return true;
    }

    bool Matches(const Dump& d, std::string_view super, std::string_view created)
    {
        if (Tail(d.exportPath) != created) return false;
        return std::any_of(d.missing.begin(), d.missing.end(), [&](const std::string& m) { return Tail(m) == super; });
    }

    std::string PackageOf(std::string_view path, std::string_view project)
    {
        if (StartsWith(path, "/Game/")) return std::string(path.substr(0, path.find_first_of(".:")));
        // Accept Windows separators too, and require a complete project
        // directory component rather than a substring of a private path.
        std::string normalized(path);
        std::replace(normalized.begin(), normalized.end(), '\\', '/');
        const std::string content = std::string(project) + "/Content/";
        const auto at = normalized.rfind(content);
        if (at == std::string::npos || (at && normalized[at - 1] != '/'))
            return std::string(path);
        const std::string_view rest(normalized.data() + at + content.size(),
                                    normalized.size() - at - content.size());
        const auto dot = rest.rfind('.');
        if (dot == std::string_view::npos || rest.substr(0, dot).empty() ||
            rest.find("..") != std::string_view::npos ||
            rest.find_first_of("\\:\r\n\t") != std::string_view::npos ||
            rest.substr(0, dot).find('.') != std::string_view::npos ||
            !(rest.ends_with(".uasset") || rest.ends_with(".umap") || rest.ends_with(".uexp")))
            return std::string(path);
        return "/Game/" + std::string(rest.substr(0, dot));
    }

    /*
    The file list of a legacy .pak. 4.25+ (v10, v11) keeps a full directory index -- folders and
    the names in each -- at an offset the primary index names. Older versions hold
    length-prefixed names inline in the primary index, and those are picked out by shape, as
    crash_triage.py does.
    */
    std::vector<std::string> PakFilesFromStream(std::istream& f)
    {
        f.seekg(0, std::ios::end);
        const int64_t size = f.tellg();
        const int64_t tailAt = size > 300 ? size - 300 : 0;
        std::vector<char> tail = ReadAt(f, tailAt, size - tailAt);

        static constexpr char kMagic[] = { '\xE1', '\x12', '\x6F', '\x5A' };
        size_t at = std::string::npos;
        for (size_t i = tail.size() >= 4 ? tail.size() - 4 : 0; i-- > 1; )
            if (std::memcmp(&tail[i], kMagic, 4) == 0) { at = i; break; }
        if (at == std::string::npos || tail[at - 1]) return {};   // no footer, or an encrypted index

        size_t p = at + 4;
        int32_t version = 0; int64_t indexOffset = 0, indexSize = 0;
        if (!Get(tail, p, version) || !Get(tail, p, indexOffset) || !Get(tail, p, indexSize)) return {};
        const std::vector<char> index = ReadAt(f, indexOffset, indexSize);

        std::string mount;
        size_t q = 0;
        if (!ReadFString(index, q, mount)) return {};
        std::replace(mount.begin(), mount.end(), '\\', '/');
        while (StartsWith(mount, "../")) mount.erase(0, 3);

        std::vector<std::string> out;
        if (version < 10)
        {
            for (size_t i = q; i + 4 < index.size(); ++i)
            {
                const auto n = static_cast<uint8_t>(index[i]);
                if (n < 5 || index[i + 1] || index[i + 2] || index[i + 3] || i + 4 + n > index.size()) continue;
                const std::string_view s(&index[i + 4], n);
                if (s.back() != 0 || s.find('.') == std::string_view::npos) continue;
                if (std::all_of(s.begin(), s.end() - 1, [](char c) { return c >= ' ' && c <= '~'; }))
                    out.push_back(Lower(mount + std::string(s.substr(0, n - 1))));
            }
            return out;
        }

        int32_t entries = 0, has = 0; uint64_t seed = 0;
        if (!Get(index, q, entries) || !Get(index, q, seed) || !Get(index, q, has)) return {};
        if (has) q += 8 + 8 + 20;                               // path hash index: offset, size, hash
        int64_t fdiOffset = 0, fdiSize = 0;
        if (!Get(index, q, has) || !has || !Get(index, q, fdiOffset) || !Get(index, q, fdiSize)) return {};
        const std::vector<char> fdi = ReadAt(f, fdiOffset, fdiSize);

        size_t r = 0;
        int32_t folders = 0;
        if (!Get(fdi, r, folders)) return {};
        std::string folder, name;
        for (int32_t d = 0; d < folders; ++d)
        {
            int32_t files = 0;
            if (!ReadFString(fdi, r, folder) || !Get(fdi, r, files)) break;
            while (!folder.empty() && folder[0] == '/') folder.erase(0, 1);
            for (int32_t i = 0; i < files; ++i)
            {
                int32_t entry = 0;
                if (!ReadFString(fdi, r, name) || !Get(fdi, r, entry)) return out;
                out.push_back(Lower(mount + folder + name));
            }
        }
        return out;
    }

    std::vector<std::string> PakFiles(const fs::path& pak)
    {
        std::ifstream f(pak, std::ios::binary);
        return f ? PakFilesFromStream(f) : std::vector<std::string>{};
    }

    std::string Run(const std::string& assertMessage, const fs::path& gameExe, const std::vector<fs::path>& extraPaks)
    {
        shared::ReportPaths reportPaths("load");
        std::string out = "--- load triage (written by bpcrash.exe after the game exited) ---\n";
        const auto done = [&](const char* why) { return out + "no verdict: " + why + "\n\n"; };

        if (assertMessage.empty()) return done("the crash is not a UE fatal error");
        std::string super, created;
        if (!FatalNames(assertMessage, super, created)) return done("the fatal is not a \"Could not find SuperStruct\" load failure");

        const fs::path projectDir = ProjectDir(gameExe);
        if (projectDir.empty()) return done("the game exe is not in <Project>/Binaries/<Platform>/, so its log is not known");
        // PathUtf8, never path::string(): MSVC's throws on a character the ANSI code page lacks.
        const std::string project = PathUtf8(projectDir.filename());
        fs::path log = projectDir / "Saved" / "Logs" / projectDir.filename();
        log += ".log";
        const auto lines = ReadLines(log);
        if (lines.empty()) return done(("no log at " + reportPaths(log) + " (a -nullrhi / -unattended launch may write none)").c_str());

        Dump d;
        if (!LastDump(lines, d)) return done(("the log has no ****DumpDependencies block: " + reportPaths(log)).c_str());
        out += "log     : " + reportPaths(log) + "  (last dependency dump at line " + std::to_string(d.line + 1) + ", "
             + std::to_string(d.after) + " line(s) before the end)\n";
        const auto displayObject = [&](const std::string& object) {
            if (StartsWith(object, "/Game/") || StartsWith(object, "/Engine/") ||
                StartsWith(object, "/Script/")) return object;
            return reportPaths.Text(object);
        };
        out += "creating: " + displayObject(d.exportPath) + "\n";
        // Preserve the virtual package identity, not an absolute linker filename.
        const auto linkedPackage = PackageOf(d.linker, project);
        out += "in file : " + (StartsWith(linkedPackage, "/Game/") ? linkedPackage : reportPaths.Text(d.linker)) + "\n";
        for (const auto& m : d.missing) out += "missing : " + displayObject(m) + "\n";
        if (!Matches(d, super, created))
            return done(("the log's last dependency dump is not for " + created + " / " + super + ", so it is context only").c_str());

        // An unrecognized linker path may be an arbitrary host filename, not a package.
        if (!StartsWith(linkedPackage, "/Game/"))
            return done("the linker did not resolve to a game package");

        // The packages to look for, child first.
        std::vector<std::string> packages{ linkedPackage };
        for (const auto& m : d.missing)
            if (std::find(packages.begin(), packages.end(), PackageOf(m, project)) == packages.end())
                packages.push_back(PackageOf(m, project));

        std::map<std::string, std::string> want;   // lowercased pak path -> package
        for (const auto& pkg : packages)
        {
            if (!StartsWith(pkg, "/Game/")) continue;
            const std::string rel = Lower(project + "/Content/" + pkg.substr(6));
            want[rel + ".uasset"] = want[rel + ".umap"] = pkg;
        }
        std::map<std::string, std::vector<std::string>> found;
        std::set<fs::path> seen;
        std::vector<fs::path> roots{ projectDir / "Content" / "Paks", projectDir / "Mods" };
        roots.insert(roots.end(), extraPaks.begin(), extraPaks.end());
        std::error_code ec;
        for (const auto& root : roots)
        {
            std::vector<fs::path> paks;
            if (fs::is_regular_file(root, ec)) paks.push_back(root);
            else if (fs::is_directory(root, ec))
                for (auto it = fs::recursive_directory_iterator(root, fs::directory_options::skip_permission_denied, ec);
                     !ec && it != fs::recursive_directory_iterator(); it.increment(ec))
                    if (_wcsicmp(it->path().extension().c_str(), L".pak") == 0) paks.push_back(it->path());
            for (const auto& pak : paks)
            {
                if (!seen.insert(fs::weakly_canonical(pak, ec)).second) continue;
                for (const auto& file : PakFiles(pak))
                    if (const auto hit = want.find(file); hit != want.end())
                    {
                        auto& where = found[hit->second];
                        if (std::find(where.begin(), where.end(), PathUtf8(pak)) == where.end()) where.push_back(PathUtf8(pak));
                    }
            }
        }

        out += "paks    : (searched " + reportPaths(projectDir / "Content" / "Paks") + ", " + reportPaths(projectDir / "Mods")
             + (extraPaks.empty() ? "" : " and the cfg's `paks`") + ")\n";
        const auto displayPackage = [&](const std::string& pkg) {
            if (StartsWith(pkg, "/Game/") || StartsWith(pkg, "/Engine/") ||
                StartsWith(pkg, "/Script/") || pkg == "?") return pkg;
            return reportPaths.Text(pkg);
        };
        for (const auto& pkg : packages)
        {
            out += "  " + displayPackage(pkg) + "\n";
            if (found[pkg].empty()) out += "      (in no pak found here)\n";
            for (const auto& pak : found[pkg]) out += "      " + reportPaths.Text(pak) + "\n";
        }

        const std::string& missing = d.missing.empty() ? std::string("?") : d.missing.front();
        const bool function = missing.find(':') != std::string::npos;   // Class_C:Function, not the class itself
        const std::string parent = PackageOf(missing, project);
        out += "verdict : " + created + " in " + packages[0] + " could not find its parent "
             + (function ? "function " : "class ") + super;

        // A /Game parent that no searched pak holds was never installed: the child's mod depends on
        // another mod that is missing, and no version mismatch is involved:
        if (StartsWith(parent, "/Game/") && parent != packages[0] && found[parent].empty())
            return out + ", because its parent package " + parent + "\n"
                   "          is in none of the paks searched. Most likely the mod that ships " + packages[0] + "\n"
                   "          needs another mod that is not installed (or is disabled): install that one, or remove the first.\n\n";

        out += std::string(function ? ", which the parent class as loaded does not have"
                                    : ", which was not created (its package failed to load, or no longer holds it)")
             + ".\n          Parent package: " + displayPackage(parent)
             + ". The two usually come from different builds: a Blueprint cooked against another version of its\n"
               "          parent, or a pak that replaced the parent. Update or remove the mod that ships the first package,\n"
               "          or the one that replaced the second (the paks above).\n\n";
        return out;
    }

    bool AppendTo(const fs::path& report, const fs::path& gameExe, const std::vector<fs::path>& extraPaks,
                  bool staticAnalysis, std::chrono::milliseconds staticBudget)
    {
        static constexpr std::string_view kLoadMarker =
            "--- load triage (written by bpcrash.exe after the game exited) ---";
        std::string message;
        bool alreadyTriaged = false;
        for (const auto& line : ReadLines(report)) {
            if (StartsWith(line, "assert  : ")) message = line.substr(10);
            if (StartsWith(line, kLoadMarker)) alreadyTriaged = true;
        }
        // The same report can be revisited by an explicit --triage invocation
        // or a re-entering watcher. The original load triage is idempotent too,
        // not merely the optional mod-analysis sections.
        if (!alreadyTriaged) {
            std::ofstream out(report, std::ios::binary | std::ios::app);
            if (!out) return false;
            // Nothing up to wmain catches, and a throw here would end the watch loop.
            std::string text;
            try { text = Run(message, gameExe, extraPaks); }
            catch (const std::exception& e) { text = std::string(kLoadMarker) + "\nno verdict: triage failed: " + shared::ReportError(e) + "\n\n"; }
            out << shared::RedactReportText(std::move(text));
            out.flush();
            if (!out) return false;
        }
        // Asset analysis flushes the legacy sections, then bitfix, then static evidence.
        (void)bpc::analysis::AppendTo(report, gameExe, extraPaks, staticAnalysis, staticBudget);
        return true;
    }

    /*
    Pick the report the crash belongs to among the ones `pid` wrote: bpcrash_<date>_<time>_<pid>_<seq>_t<tid>.txt.
    Load-time self-tests are skipped. Of the first-chance reports, the last one carrying a UE fatal message wins,
    since the engine's own crash path can fault again after it; failing that, the last one. A report that waited for
    another thread's and was cut short ranks below the rest (see reports::Select).
    */
    fs::path AppendToReport(unsigned long pid, const fs::path& dir, const fs::path& gameExe,
                            const std::vector<fs::path>& extraPaks, bool staticAnalysis)
    {
        std::error_code ec;
        const auto pick = reports::Select(dir, std::to_string(pid), std::nullopt, ec);
        if (!pick.empty()) AppendTo(pick, gameExe, extraPaks, staticAnalysis);
        return pick;
    }
}
