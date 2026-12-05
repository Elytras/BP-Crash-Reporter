#pragma once
/*
PakContent.h

One file's bytes out of a legacy .pak, for the post-exit analysis that has to compare two copies of a
package: the game's and the one the installed mods replaced it with. Triage.h's PakFiles only lists
names; this also decodes the entry each name points at.

Read: v10 and v11 paks (encoded entries, a full directory index, an unencrypted index), entries
stored or zlib-compressed. That is the game's own pak for UE 4.25-4.27 and what mintfixed writes.
Anything else (an encrypted entry, Oodle) reads as empty, and the caller reports it as not compared.
*/

#include "AnalysisDeadline.h"
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace bpc::pak
{
    namespace fs = std::filesystem;

    // A zlib stream (RFC 1950 header, RFC 1951 deflate) appended to `out`, which may not grow past `limit`
    // bytes. False for a malformed stream or one that would pass the limit.
    bool Inflate(const char* in, std::size_t size, std::vector<char>& out, std::size_t limit,
                 shared::Deadline deadline = shared::NoDeadline);

    // Whether a cooked package's name table holds `name`, any case: a serialized FString, so the int32
    // length (the name's plus its NUL), the characters, then the NUL.
    bool HasName(const std::vector<char>& uasset, std::string_view name);

    class Reader
    {
    public:
        explicit Reader(const fs::path& pak, shared::Deadline deadline = shared::NoDeadline);

        bool Ok() const { return ok_; }

        // Every file, named as Triage's PakFiles names it ("<project>/content/a/b.uasset", lowercased),
        // with the offset of its encoded entry (negative for an entry this reader cannot decode).
        const std::unordered_map<std::string, std::int32_t>& Files() const { return files_; }

        // The file's bytes. Empty when it is absent, encrypted, larger than 64 MiB, or compressed with
        // anything but zlib.
        std::vector<char> Read(const std::string& file);

    private:
        std::ifstream in_;
        shared::Deadline deadline_;
        bool ok_ = false;
        std::uint64_t dataEnd_ = 0; // earliest index region; payloads must precede it
        std::unordered_map<std::string, std::int32_t> files_;
        std::vector<char> encoded_;
        std::string methods_[5];
    };
}
