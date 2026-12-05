#pragma once
// Best-effort, post-exit cache. Only parsed resource tables and complete
// direct-assignment scans are persisted, never crash-dependent ranks,
// ownership, or a claim that a package was mounted at runtime.
#include "PackageReader.h"
#include "BlueprintBytecode.h"
#include "AnalysisCommon.h"
#include <chrono>
#include <filesystem>
#include <fstream>
#include <map>
#include <random>
#include <system_error>
#include <type_traits>

namespace bpc::cache {
namespace fs = std::filesystem;
constexpr std::uint32_t kVersion = 2; // bump whenever parser/evidence semantics change
constexpr std::size_t kMaxFile = 24 * 1024 * 1024, kMaxTotal = 128 * 1024 * 1024;
constexpr std::size_t kMaxEntries = 20000, kMaxWrites = 4096;
constexpr std::size_t kMaxHeader = 64 * 1024 * 1024, kMaxWork = 128 * 1024 * 1024;
constexpr std::uint64_t kMaxFingerprintPak = 1024ull * 1024 * 1024;
constexpr std::uint64_t kMaxFingerprintIO = 4ull * 1024 * 1024 * 1024;

inline std::uint64_t Hash(std::span<const char> bytes, std::uint64_t h = 14695981039346656037ull) {
    for (unsigned char ch : bytes) { h ^= ch; h *= 1099511628211ull; }
    return h;
}
inline std::string Hex(std::uint64_t value) {
    std::string out(16, '0');
    for (int i = 15; i >= 0; --i) { out[i] = "0123456789abcdef"[value & 15]; value >>= 4; }
    return out;
}
struct Stamp {
    std::string path;
    std::uint64_t size = 0, contentHash = 0;
    std::int64_t modified = 0;
    bool operator==(const Stamp&) const = default;
};

// Cheap metadata for uncached archives. Full cache identity additionally
// hashes the complete PAK, not just its prefix and footer. The hash is for
// accidental change detection, not authentication of malicious content.
inline std::optional<Stamp> Metadata(const fs::path& input) {
    std::error_code ec;
    auto path = fs::canonical(input, ec);
    if (ec || !fs::is_regular_file(path, ec) || ec) return std::nullopt;
    const auto size = fs::file_size(path, ec);
    if (ec || size > static_cast<std::uint64_t>(INT64_MAX)) return std::nullopt;
    const auto time = fs::last_write_time(path, ec);
    if (ec) return std::nullopt;
    auto name = shared::PathUtf8(path);
    if (name.empty() || name.size() > 4096) return std::nullopt;
    return Stamp{std::move(name), static_cast<std::uint64_t>(size), 0,
                 static_cast<std::int64_t>(time.time_since_epoch().count())};
}

inline std::optional<Stamp> Fingerprint(const fs::path& input) {
    auto before = Metadata(input);
    if (!before || before->size > kMaxFingerprintPak) return std::nullopt;
    std::ifstream in(input, std::ios::binary);
    if (!in) return std::nullopt;
    std::vector<char> buffer(256 * 1024);
    auto h = Hash({});
    auto remaining = before->size;
    while (remaining) {
        const auto n = static_cast<std::size_t>((std::min)(remaining,
            static_cast<std::uint64_t>(buffer.size())));
        in.read(buffer.data(), static_cast<std::streamsize>(n));
        if (!in) return std::nullopt;
        h = Hash(std::span<const char>(buffer).first(n), h);
        remaining -= n;
    }
    if (in.peek() != std::char_traits<char>::eof() || Metadata(input) != before)
        return std::nullopt;
    before->contentHash = h;
    return before;
}

struct Assignment {
    std::string function, owner, property;
    bytecode::Receiver receiver = bytecode::Receiver::CurrentObject;
    std::size_t diskOffset = 0, memoryOffset = 0;
};
struct WriteScan {
    std::size_t functions = 0, workBytes = 0;
    std::vector<Assignment> writes;
};
struct Entry {
    std::size_t headerBytes = 0;
    package::Tables tables;
    std::optional<WriteScan> scan;
};

// Explicit little-endian scalar fields; never serialize C++ object padding
// or pointers. The cache is disposable and limited to the reporter's x64 ABI.
struct Encoder {
    std::vector<char> bytes;
    bool ok = true;
    void Raw(std::span<const char> data) {
        if (!ok || data.size() > kMaxFile - bytes.size()) { ok = false; return; }
        bytes.insert(bytes.end(), data.begin(), data.end());
    }
    template<class T> void Int(T value) {
        static_assert(std::is_integral_v<T>);
        Raw({reinterpret_cast<const char*>(&value), sizeof(T)});
    }
    void Text(const std::string& value) {
        if (value.size() > 16384) { ok = false; return; }
        Int(static_cast<std::uint32_t>(value.size()));
        Raw({value.data(), value.size()});
    }
    void Name(package::Name n) { Int(n.index); Int(n.number); }
};
struct Decoder {
    std::span<const char> bytes;
    std::size_t at = 0;
    bool ok = true;
    std::span<const char> Raw(std::size_t n) {
        if (!ok || n > bytes.size() - at) { ok = false; return {}; }
        const auto result = bytes.subspan(at, n); at += n; return result;
    }
    template<class T> T Int() {
        static_assert(std::is_integral_v<T>);
        T value{};
        auto part = Raw(sizeof(T));
        if (ok) std::memcpy(&value, part.data(), sizeof(T));
        return value;
    }
    std::size_t Count(std::size_t limit, std::size_t minBytes = 1) {
        const auto n = Int<std::uint32_t>();
        if (n > limit || n > (bytes.size() - at) / minBytes) ok = false;
        return ok ? n : 0;
    }
    std::string Text(std::size_t limit = 16384) {
        auto part = Raw(Count(limit));
        if (!ok) return {};
        if (part.empty()) return {};
        if (std::find(part.begin(), part.end(), '\0') != part.end()) { ok = false; return {}; }
        return {part.data(), part.size()};
    }
    package::Name Name() { return {Int<std::int32_t>(), Int<std::int32_t>()}; }
    bool Done() const { return ok && at == bytes.size(); }
};
inline std::vector<char> Encode(const Entry& entry) {
    Encoder e;
    const auto& t = entry.tables;
    if (entry.headerBytes > kMaxHeader || t.headerSize > entry.headerBytes ||
        t.names.size() > package::kMaxRecords || t.imports.size() > package::kMaxRecords ||
        t.exports.size() > package::kMaxRecords) return {};
    e.Int(static_cast<std::uint32_t>(entry.headerBytes));
    e.Int(static_cast<std::uint32_t>(t.headerSize));
    e.Int<std::uint8_t>((t.unversioned ? 1 : 0) | (t.editorFiltered ? 2 : 0) |
                        (t.unversionedProperties ? 4 : 0));
    e.Int(static_cast<std::uint32_t>(t.names.size()));
    for (const auto& n : t.names) e.Text(n);
    e.Int(static_cast<std::uint32_t>(t.imports.size()));
    for (const auto& i : t.imports) {
        e.Name(i.classPackage); e.Name(i.className); e.Name(i.objectName);
        e.Name(i.packageName); e.Int(i.outer);
    }
    e.Int(static_cast<std::uint32_t>(t.exports.size()));
    for (const auto& x : t.exports) {
        e.Int(x.classIndex); e.Int(x.superIndex); e.Int(x.templateIndex); e.Int(x.outer);
        e.Name(x.objectName); e.Int(x.serialSize); e.Int(x.serialOffset);
    }
    e.Int<std::uint8_t>(entry.scan ? 1 : 0);
    if (entry.scan) {
        const auto& s = *entry.scan;
        if (s.functions > 20000 || s.workBytes > kMaxWork || s.writes.size() > kMaxWrites) return {};
        e.Int(static_cast<std::uint32_t>(s.functions));
        e.Int(static_cast<std::uint32_t>(s.workBytes));
        e.Int(static_cast<std::uint32_t>(s.writes.size()));
        for (const auto& w : s.writes) {
            if (w.diskOffset >= 8 * 1024 * 1024 || w.memoryOffset >= 64 * 1024 * 1024 ||
                w.function.size() > 4096 || w.owner.size() > 4096 || w.property.size() > 4096) return {};
            e.Text(w.function); e.Text(w.owner); e.Text(w.property);
            e.Int(static_cast<std::uint8_t>(w.receiver));
            e.Int(static_cast<std::uint32_t>(w.diskOffset));
            e.Int(static_cast<std::uint32_t>(w.memoryOffset));
        }
    }
    return e.ok ? std::move(e.bytes) : std::vector<char>{};
}
inline std::optional<Entry> Decode(std::span<const char> bytes) {
    Decoder d{bytes};
    Entry entry;
    auto& t = entry.tables;
    entry.headerBytes = d.Int<std::uint32_t>();
    t.headerSize = d.Int<std::uint32_t>();
    const auto flags = d.Int<std::uint8_t>();
    if (!t.headerSize || t.headerSize > entry.headerBytes || entry.headerBytes > kMaxHeader || flags > 7)
        return std::nullopt;
    t.unversioned = (flags & 1) != 0; t.editorFiltered = (flags & 2) != 0;
    t.unversionedProperties = (flags & 4) != 0;
    auto n = d.Count(package::kMaxRecords, 5);
    for (std::size_t i = 0; d.ok && i < n; ++i) {
        auto name = d.Text();
        if (name.empty()) return std::nullopt;
        t.names.push_back(std::move(name));
    }
    n = d.Count(package::kMaxRecords, 36);
    for (std::size_t i = 0; d.ok && i < n; ++i) {
        package::Import x;
        x.classPackage = d.Name(); x.className = d.Name(); x.objectName = d.Name();
        x.packageName = d.Name(); x.outer = d.Int<std::int32_t>();
        if (!t.Valid(x.classPackage) || !t.Valid(x.className) || !t.Valid(x.objectName) ||
            (!t.editorFiltered && !t.Valid(x.packageName))) return std::nullopt;
        t.imports.push_back(x);
    }
    n = d.Count(package::kMaxRecords, 40);
    for (std::size_t i = 0; d.ok && i < n; ++i) {
        package::Export x;
        x.classIndex = d.Int<std::int32_t>(); x.superIndex = d.Int<std::int32_t>();
        x.templateIndex = d.Int<std::int32_t>(); x.outer = d.Int<std::int32_t>();
        x.objectName = d.Name(); x.serialSize = d.Int<std::int64_t>(); x.serialOffset = d.Int<std::int64_t>();
        if (!t.Valid(x.objectName) || x.serialSize < 0 || x.serialOffset < 0 ||
            (x.serialSize && static_cast<std::uint64_t>(x.serialOffset) < t.headerSize))
            return std::nullopt;
        t.exports.push_back(x);
    }
    for (const auto& x : t.imports) if (!t.ValidIndex(x.outer)) return std::nullopt;
    for (const auto& x : t.exports)
        if (!t.ValidIndex(x.classIndex) || !t.ValidIndex(x.superIndex) ||
            !t.ValidIndex(x.templateIndex) || !t.ValidIndex(x.outer)) return std::nullopt;
    const auto hasScan = d.Int<std::uint8_t>();
    if (hasScan > 1) return std::nullopt;
    if (hasScan) {
        WriteScan s;
        s.functions = d.Int<std::uint32_t>(); s.workBytes = d.Int<std::uint32_t>();
        if (!s.functions || s.functions > 20000 || s.functions > t.exports.size() ||
            s.workBytes > kMaxWork) return std::nullopt;
        n = d.Count(kMaxWrites, 21);
        for (std::size_t i = 0; d.ok && i < n; ++i) {
            Assignment w;
            w.function = d.Text(4096); w.owner = d.Text(4096); w.property = d.Text(4096);
            const auto receiver = d.Int<std::uint8_t>();
            w.diskOffset = d.Int<std::uint32_t>(); w.memoryOffset = d.Int<std::uint32_t>();
            if (w.function.empty() || w.owner.empty() || w.property.empty() ||
                receiver < static_cast<unsigned>(bytecode::Receiver::CurrentObject) ||
                receiver > static_cast<unsigned>(bytecode::Receiver::DefaultObject) ||
                w.diskOffset >= 8 * 1024 * 1024 || w.memoryOffset >= 64 * 1024 * 1024)
                return std::nullopt;
            w.receiver = static_cast<bytecode::Receiver>(receiver);
            s.writes.push_back(std::move(w));
        }
        entry.scan = std::move(s);
    }
    return d.Done() ? std::optional<Entry>(std::move(entry)) : std::nullopt;
}

inline bool CacheName(const fs::path& p) {
    const auto name = shared::PathUtf8(p.filename());
    if (name.size() != 24 || !name.starts_with("bpc-") || !name.ends_with(".bin")) return false;
    return std::all_of(name.begin() + 4, name.begin() + 20, [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}
// Prune only our own regular cache files, never other reporter files.
inline void Prune(const fs::path& directory, const fs::path& keep) {
    std::error_code dirError;
    if (!fs::is_directory(fs::symlink_status(directory, dirError)) || dirError) return;
    struct File { fs::path path; std::uintmax_t size; fs::file_time_type time; };
    std::vector<File> files;
    std::uintmax_t total = 0;
    std::error_code ec;
    for (fs::directory_iterator it(directory, ec), end; !ec && it != end; it.increment(ec)) {
        const auto p = it->path();
        if (!fs::is_regular_file(it->symlink_status(ec)) || ec) { ec.clear(); continue; }
        if (!CacheName(p)) {
            const auto name = shared::PathUtf8(p.filename());
            const auto marker = name.find(".tmp-");
            if (marker == 24 && CacheName(fs::u8path(name.substr(0, marker)))) {
                const auto time = fs::last_write_time(p, ec);
                if (!ec && time < fs::file_time_type::clock::now() - std::chrono::hours(24))
                    fs::remove(p, ec);
                ec.clear();
            }
            continue;
        }
        const auto size = fs::file_size(p, ec);
        if (ec) { ec.clear(); continue; }
        const auto time = fs::last_write_time(p, ec);
        if (ec) { ec.clear(); continue; }
        if (size > UINT64_MAX - total) total = UINT64_MAX; else total += size;
        files.push_back({p, size, time});
    }
    std::sort(files.begin(), files.end(), [](const File& a, const File& b) { return a.time < b.time; });
    for (const auto& f : files) {
        if (total <= kMaxTotal && f.size <= kMaxFile) continue;
        if (f.path == keep) continue;
        if (fs::remove(f.path, ec) && !ec) total -= f.size;
        ec.clear();
    }
}

class Archive {
    fs::path source_, directory_, target_;
    std::optional<Stamp> metadata_, stamp_;
    std::map<std::string, std::vector<char>> records_;
    std::size_t used_ = 0;
    bool dirty_ = false;
    bool verified_ = false, stable_ = false;
public:
    // Reserve both fingerprint passes up front. Oversized PAKs and archives
    // beyond the report's aggregate IO budget are analysed without caching.
    Archive(const fs::path& directory, const fs::path& source,
            std::uint64_t* remainingFingerprintIO = nullptr)
        : source_(source), directory_(directory) {
        try {
            metadata_ = Metadata(source);
            if (!metadata_ || metadata_->size > kMaxFingerprintPak) return;
            if (remainingFingerprintIO) {
                if (metadata_->size > *remainingFingerprintIO / 2) return;
                *remainingFingerprintIO -= metadata_->size * 2;
            }
            stamp_ = Fingerprint(source);
            if (!stamp_) return;
            auto current = *stamp_;
            current.contentHash = 0;
            if (current != *metadata_) { stamp_.reset(); return; }
            target_ = directory / ("bpc-" + Hex(Hash({stamp_->path.data(), stamp_->path.size()})) + ".bin");
            std::error_code ec;
            if (!fs::is_directory(fs::symlink_status(directory_, ec)) || ec) return;
            if (!fs::is_regular_file(fs::symlink_status(target_, ec)) || ec) return;
            const auto size = fs::file_size(target_, ec);
            if (ec || size < 8 || size > kMaxFile) return;
            std::ifstream in(target_, std::ios::binary);
            if (!in) return;
            std::vector<char> bytes(static_cast<std::size_t>(size));
            in.read(bytes.data(), static_cast<std::streamsize>(bytes.size()));
            if (!in || in.peek() != std::char_traits<char>::eof()) return;
            const auto body = std::span<const char>(bytes).first(bytes.size() - 8);
            Decoder sum{std::span<const char>(bytes).last(8)};
            if (Hash(body) != sum.Int<std::uint64_t>()) return;
            Decoder d{body};
            if (d.Int<std::uint32_t>() != 0x43415042u || d.Int<std::uint32_t>() != kVersion) return;
            Stamp stored{d.Text(4096), d.Int<std::uint64_t>(), d.Int<std::uint64_t>(), d.Int<std::int64_t>()};
            if (!d.ok || stored != *stamp_) return;
            const auto count = d.Count(kMaxEntries, 9);
            std::map<std::string, std::vector<char>> records;
            std::size_t used = 0;
            for (std::size_t i = 0; d.ok && i < count; ++i) {
                auto key = d.Text(4096);
                auto payload = d.Raw(d.Count(kMaxFile));
                if (!d.ok || key.empty() || payload.empty() ||
                    !records.emplace(key, std::vector<char>(payload.begin(), payload.end())).second) return;
                used += key.size() + payload.size() + 8;
            }
            if (!d.Done()) return;
            records_ = std::move(records); used_ = used;
        } catch (const std::exception&) { records_.clear(); used_ = 0; stamp_.reset(); }
    }
    bool Enabled() const { return stamp_.has_value(); }

    // Called after the last PAK read even on a fully warm cache. If the
    // archive changed, the caller must discard all evidence from this PAK.
    // No persistent data from the unstable snapshot may be published.
    bool Verify() {
        try {
            stable_ = metadata_ && Metadata(source_) == metadata_;
            if (stable_ && stamp_) stable_ = Fingerprint(source_) == stamp_;
        } catch (const std::exception&) { stable_ = false; }
        verified_ = true;
        return stable_;
    }
    std::optional<Entry> Find(const std::string& file) const {
        try {
            const auto it = records_.find(file);
            return it == records_.end() ? std::nullopt : Decode(it->second);
        } catch (const std::exception&) { return std::nullopt; }
    }
    void Put(const std::string& file, const Entry& entry) {
        try {
            if (!stamp_ || file.empty() || file.size() > 4096) return;
            auto data = Encode(entry);
            if (data.empty()) return;
            const auto found = records_.find(file);
            const auto old = found == records_.end() ? 0 : file.size() + found->second.size() + 8;
            const auto next = file.size() + data.size() + 8;
            constexpr auto capacity = kMaxFile - 8192;
            if (old > used_ || used_ - old > capacity ||
                (found == records_.end() && records_.size() >= kMaxEntries) ||
                next > capacity - (used_ - old)) return;
            if (found != records_.end() && found->second == data) return;
            records_.insert_or_assign(file, std::move(data)); used_ = used_ - old + next; dirty_ = true;
        } catch (const std::exception&) {}
    }
    bool Save() {
        try {
            if (!stamp_ || !dirty_ || (!verified_ && !Verify()) || !stable_) return false;
            std::error_code ec;
            fs::create_directories(directory_, ec);
            if (ec || !fs::is_directory(fs::symlink_status(directory_, ec)) || ec) return false;
            Encoder e;
            e.Int<std::uint32_t>(0x43415042u); e.Int(kVersion);
            e.Text(stamp_->path); e.Int(stamp_->size); e.Int(stamp_->contentHash); e.Int(stamp_->modified);
            e.Int(static_cast<std::uint32_t>(records_.size()));
            for (const auto& [key, record] : records_) {
                e.Text(key); e.Int(static_cast<std::uint32_t>(record.size())); e.Raw(record);
            }
            e.Int(Hash(e.bytes));
            if (!e.ok) return false;
            // Unique temporary file in the same directory; replacement is
            // atomic where filesystem::rename supports replacing a file.
            // If replacement fails, keep the old cache and discard the temp.
            const auto nonce = std::chrono::steady_clock::now().time_since_epoch().count();
            auto temp = target_;
            temp += ".tmp-" + std::to_string(nonce) + "-" + std::to_string(std::random_device{}());
            struct Cleanup { fs::path path; ~Cleanup() { std::error_code ec; fs::remove(path, ec); } } cleanup{temp};
            {
                std::ofstream out(temp, std::ios::binary | std::ios::trunc);
                if (!out) return false;
                out.write(e.bytes.data(), static_cast<std::streamsize>(e.bytes.size()));
                out.close();
                if (!out) return false;
            }
            // The cache describes the already verified snapshot. If the
            // PAK changed while the temp file was written, skip publication.
            // A same-metadata change will also fail the next full hash.
            if (Metadata(source_) != metadata_) return false;
            fs::rename(temp, target_, ec);
            if (ec) return false;
            dirty_ = false;
            Prune(directory_, target_);
            return true;
        } catch (const std::exception&) { return false; }
    }
};
} // namespace bpc::cache
