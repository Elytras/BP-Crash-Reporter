#pragma once
#include <cstddef>
#include <string_view>

namespace bpc::privacy {
// Crash-safe: no heap, locks, OS calls or expansion. Redact before writing even
// the first partial report. Explicit filesystem fields use aliases separately.
inline bool Separator(char c) noexcept { return c == '/' || c == '\\'; }
inline bool Alpha(char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}
inline char LowerAscii(char c) noexcept {
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c;
}
inline bool Starts(std::string_view text, std::size_t at, std::string_view prefix) noexcept {
    if (at > text.size() || prefix.size() > text.size() - at) return false;
    for (std::size_t i = 0; i < prefix.size(); ++i)
        if (LowerAscii(text[at + i]) != LowerAscii(prefix[i])) return false;
    return true;
}
inline bool Boundary(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
           c == '"' || c == '\'' || c == '(' || c == '[' || c == '=' ||
           c == ':' || c == '<' || c == '>' || c == ',' || c == ';' ||
           c == '{' || c == '}' || c == '|' || c == ']';
}
inline bool PathStart(std::string_view text, std::size_t i) noexcept {
    if (i >= text.size() || (i && !Boundary(text[i - 1]))) return false;
    const auto left = text.size() - i;
    if (left >= 3 && Alpha(text[i]) && text[i + 1] == ':' && Separator(text[i + 2]))
        return true;
    // Root-relative Windows paths, including UNC and extended device paths.
    if (text[i] == '\\' && left >= 2 && !Boundary(text[i + 1])) return true;
    // Drive-relative Windows paths with an explicit directory separator.
    if (left >= 3 && Alpha(text[i]) && text[i + 1] == ':') {
        for (auto j = i + 2; j < text.size() && !Boundary(text[j]); ++j)
            if (Separator(text[j])) return true;
    }
    if (left >= 2 && text[i] == '/' && text[i + 1] == '/' &&
        (!i || text[i - 1] != ':')) return true;
    if (Starts(text, i, "file://")) return true;
    if (Starts(text, i, "..\\") || Starts(text, i, ".\\") ||
        Starts(text, i, "~\\") || Starts(text, i, "~/") ||
        Starts(text, i, "%userprofile%\\") || Starts(text, i, "%userprofile%/") ||
        Starts(text, i, "%appdata%\\") || Starts(text, i, "%localappdata%\\") ||
        Starts(text, i, "$home/") || Starts(text, i, "${home}/")) return true;
    // Do not mistake Unreal virtual package roots (/Game, /Engine, /Script,
    // arbitrary plugin mounts) or web URLs for Unix filesystem paths.
    constexpr std::string_view roots[] = {
        "/home/", "/users/", "/root/", "/mnt/", "/media/", "/run/",
        "/var/", "/tmp/", "/private/", "/opt/", "/usr/", "/etc/",
        "/volumes/", "/srv/", "/nix/", "/snap/", "/app/", "/data/"
    };
    for (auto root : roots) if (Starts(text, i, root)) return true;
    return false;
}
inline std::size_t LineEnd(std::string_view text, std::size_t at) noexcept {
    while (at < text.size() && text[at] != '\n' && text[at] != '\r') ++at;
    return at;
}
inline std::size_t RedactInPlace(char* data, std::size_t size) noexcept {
    // All reads are from the unconsumed suffix; writes never advance past it.
    const std::string_view text(data, size);
    std::size_t read = 0, write = 0;
    while (read < size) {
        // Unreal's source-file field has a known end delimiter. Keep the line
        // number and fatal message intact for compatibility/load triage.
        if (Starts(text, read, "[file:")) {
            for (std::size_t n = 0; n < 6; ++n) data[write++] = data[read++];
            // Unknown is an engine sentinel, including when there is no Line field.
            if (Starts(text, read, "unknown]")) {
                for (std::size_t n = 0; n < 8; ++n) data[write++] = data[read++];
                continue;
            }
            const auto begin = read;
            const auto end = LineEnd(text, read);
            while (read < end && !Starts(text, read, "] [line:") &&
                   !Starts(text, read, "][line:")) ++read;
            for (std::size_t n = 0; n < 3 && n < read - begin; ++n) data[write++] = '*';
            continue;
        }
        if (!PathStart(text, read)) {
            data[write++] = data[read++];
            continue;
        }
        const auto begin = read;
        const auto end = LineEnd(text, read);
        // Double quotes cannot occur in Windows filenames; for free text
        // without such a boundary, fail closed for the rest of the line.
        const bool quotedWindows = read && text[read - 1] == '"' &&
            ((size - read >= 3 && Alpha(text[read]) && text[read + 1] == ':') ||
             text[read] == '\\');
        while (read < end && !(quotedWindows && text[read] == '"')) ++read;
        for (std::size_t n = 0; n < 3 && n < read - begin; ++n) data[write++] = '*';
    }
    return write;
}
} // namespace bpc::privacy
