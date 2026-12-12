#pragma once
// Read-only post-exit triage helpers, used by the original loader and optional mintfixed analysis.
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include "../ReportPrivacy.h"

namespace bpc::shared {
namespace fs = std::filesystem;
inline std::string Lower(std::string value) {
    for (char& c : value) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return value;
}
inline bool StartsWith(std::string_view value, std::string_view prefix) { return value.starts_with(prefix); }
inline std::string PathUtf8(const fs::path& path) {
    const auto text = path.u8string();
    return std::string(text.begin(), text.end());
}
inline std::string RedactReportText(std::string text) {
    text.resize(privacy::RedactInPlace(text.data(), text.size()));
    return text;
}

// Filesystem exceptions may include unrecognized relative paths. Retain only
// recognized operation names, never arbitrary what() text from these errors.
inline std::string ReportError(const std::exception& error) {
    if (const auto* fsError = dynamic_cast<const fs::filesystem_error*>(&error)) {
        const std::string_view what(fsError->what());
        std::string result = "filesystem error";
        auto detail = what;
        if (detail.starts_with("filesystem error: ")) detail.remove_prefix(18);
        constexpr std::string_view operations[] = {
            "cannot open", "cannot get file size", "cannot get file time",
            "cannot make canonical path", "cannot make weakly canonical path",
            "cannot increment recursive directory iterator",
            "directory iterator cannot open directory",
            "file_size", "last_write_time", "canonical", "weakly_canonical",
            "directory_iterator", "recursive_directory_iterator", "status",
            "symlink_status", "absolute", "exists", "is_regular_file"
        };
        for (auto op : operations) {
            if (detail.starts_with(op) && (detail.size() == op.size() ||
                detail[op.size()] == ':' || detail[op.size()] == ' ')) {
                result += " (" + std::string(op) + ")";
                break;
            }
        }
        return result + ": " + fsError->code().message();
    }
    return RedactReportText(error.what());
}

// Render known filesystem paths without the machine-specific prefix. Paths
// inside the project keep their relative names; other paths keep the basename
// (including content-addressed cache names). No filesystem access is needed.
class ReportPaths {
    std::string project_;
    static std::string Slashes(std::string path) {
        std::replace(path.begin(), path.end(), '\\', '/');
        return path;
    }
    static bool WindowsPath(std::string_view p) {
        return (p.size() >= 2 && privacy::Alpha(p[0]) && p[1] == ':') ||
               p.starts_with("//");
    }
    static bool SafeRelative(std::string_view p) {
        if (p.empty()) return false;
        while (!p.empty()) {
            const auto slash = p.find('/');
            const auto part = p.substr(0, slash);
            if (part.empty() || part == "." || part == ".." ||
                part.find(':') != std::string_view::npos) return false;
            if (slash == std::string_view::npos) return true;
            p.remove_prefix(slash + 1);
        }
        return false;
    }
    static std::string Clean(std::string text) {
        for (char& c : text)
            if (static_cast<unsigned char>(c) < 32 || c == 127) c = ' ';
        return text;
    }
public:
    explicit ReportPaths(const fs::path& project) : project_(Slashes(PathUtf8(project))) {
        while (!project_.empty() && project_.back() == '/') project_.pop_back();
        if (!project_.empty()) project_ += '/';
    }
    std::string Text(std::string path) const {
        path = Slashes(std::move(path));
        if (path.empty()) return {};
        while (path.size() > 1 && path.back() == '/') path.pop_back();
        const bool sameRoot = !project_.empty() &&
            (WindowsPath(project_) ? Lower(path).starts_with(Lower(project_))
                                   : path.starts_with(project_));
        if (sameRoot) {
            const auto relative = std::string_view(path).substr(project_.size());
            if (SafeRelative(relative)) return Clean(std::string(relative));
        }
        const auto slash = path.find_last_of('/');
        auto base = path.substr(slash == std::string::npos ? 0 : slash + 1);
        if (slash == std::string::npos && WindowsPath(base)) base.erase(0, 2);
        if (!SafeRelative(base)) return "<local path>";
        return Clean(std::move(base));
    }
    std::string operator()(const fs::path& path) const { return Text(PathUtf8(path)); }
};

inline fs::path ProjectDir(const fs::path& exe) {
    const auto bin = exe.parent_path().parent_path();
    return Lower(PathUtf8(bin.filename())) == "binaries" ? bin.parent_path() : fs::path{};
}
inline std::string ProjectName(const fs::path& exe) {
    const auto dir = ProjectDir(exe);
    return dir.empty() ? std::string{} : Lower(PathUtf8(dir.filename()));
}
inline fs::path VanillaPakPath(const fs::path& exe) {
    const auto projectDir = ProjectDir(exe);
    if (projectDir.empty()) return {};
    fs::path name = projectDir.filename();
    name += "-WindowsNoEditor.pak";
    return projectDir / "Content" / "Paks" / name;
}
inline std::vector<std::string> ReadLines(const fs::path& file) {
    std::ifstream in(file, std::ios::binary);
    std::vector<std::string> lines;
    for (std::string line; std::getline(in, line); ) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(std::move(line));
    }
    return lines;
}
inline std::vector<char> ReadAt(std::istream& in, std::int64_t offset, std::int64_t size) {
    if (offset < 0 || size <= 0 || size > (std::int64_t{1} << 30)) return {};
    in.clear();
    in.seekg(0, std::ios::end);
    const auto end = static_cast<std::streamoff>(in.tellg());
    if (end < 0 || offset > end || size > end - offset) return {};
    std::vector<char> data(static_cast<std::size_t>(size));
    in.seekg(offset);
    in.read(data.data(), static_cast<std::streamsize>(size));
    return in ? data : std::vector<char>{};
}
// Consistent comparison key for indexed PAK names and UE object/package paths.
// Runtime instance suffixes (e.g. .Foo_C:Function) are not package names.
inline std::string PackageKey(std::string value, std::string_view project) {
    std::replace(value.begin(), value.end(), '\\', '/');
    value = Lower(std::move(value));
    const auto delimiter = value.find_first_of(" \r\n\t\"'<>|,;(){}[]");
    if (delimiter != std::string::npos) value.resize(delimiter);
    const auto proj = Lower(std::string(project));
    // UE object paths begin with /Game/ or /Engine/. Do NOT search for those
    // substrings inside mounted PAK filenames: Maps/Game/ and Maps/Engine/
    // are legitimate directories, not virtual roots.
    if (value.starts_with("/game/")) value = proj + "/content/" + value.substr(6);
    else if (value.starts_with("/engine/")) value = "engine/content/" + value.substr(8);
    else {
        // A PAK index may include ../../../ and other mount-prefix components.
        // Recognize the project content root only on a full path boundary.
        const auto findRoot = [&](const std::string& prefix) {
            auto pos = value.find(prefix);
            while (pos != std::string::npos && pos > 0 && value[pos - 1] != '/')
                pos = value.find(prefix, pos + 1);
            return pos;
        };
        const auto gameRoot = findRoot(proj + "/content/");
        const auto engineRoot = findRoot("engine/content/");
        std::size_t pos = std::string::npos;
        if (gameRoot != std::string::npos && engineRoot != std::string::npos)
            pos = (std::min)(gameRoot, engineRoot);
        else if (gameRoot != std::string::npos) pos = gameRoot;
        else pos = engineRoot;
        if (pos == std::string::npos) return {};
        value.erase(0, pos);
    }
    const auto slash = value.find_last_of('/');
    const auto dot = value.find('.', slash == std::string::npos ? 0 : slash);
    if (dot != std::string::npos) value.resize(dot);
    while (!value.empty() && (value.back() == '/' || value.back() == ':')) value.pop_back();
    return value;
}
} // namespace bpc::shared
