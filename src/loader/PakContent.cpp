#include "PakContent.h"
#include "AnalysisCommon.h"

#include <algorithm>
#include <cctype>
#include <cstring>

namespace bpc::pak
{
    namespace
    {
        using shared::Lower;
        using shared::ReadAt;
        constexpr std::size_t kMaxFileBytes = 64u * 1024 * 1024;
        constexpr std::int64_t kMaxIndexBytes = 128ll * 1024 * 1024;
        constexpr std::int32_t kMaxIndexEntries = 1000000;

        template <class T> bool Get(const std::vector<char>& b, std::size_t& at, T& v)
        {
            if (at > b.size() || sizeof(T) > b.size() - at) return false;
            std::memcpy(&v, b.data() + at, sizeof(T));
            at += sizeof(T);
            return true;
        }

        // A pak-index FString is ANSI or UTF-16. Do not silently drop high
        // bytes or embedded NULs: that can alias two different assets.
        void AppendUtf8(std::string& out, std::uint32_t cp)
        {
            if (cp <= 0x7f) out.push_back(static_cast<char>(cp));
            else if (cp <= 0x7ff) {
                out.push_back(static_cast<char>(0xc0 | (cp >> 6)));
                out.push_back(static_cast<char>(0x80 | (cp & 63)));
            } else if (cp <= 0xffff) {
                out.push_back(static_cast<char>(0xe0 | (cp >> 12)));
                out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 63)));
                out.push_back(static_cast<char>(0x80 | (cp & 63)));
            } else {
                out.push_back(static_cast<char>(0xf0 | (cp >> 18)));
                out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 63)));
                out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 63)));
                out.push_back(static_cast<char>(0x80 | (cp & 63)));
            }
        }

        bool ReadFString(const std::vector<char>& b, std::size_t& at, std::string& out)
        {
            std::int32_t length = 0;
            if (!Get(b, at, length)) return false;
            out.clear();
            if (!length) return true;
            const auto units = static_cast<std::size_t>(length < 0 ?
                -static_cast<std::int64_t>(length) : length);
            if (units > 4096) return false;
            if (length > 0) {
                if (units > b.size() - at || b[at + units - 1] != '\0') return false;
                for (std::size_t i = 0; i + 1 < units; ++i) {
                    const auto ch = static_cast<unsigned char>(b[at + i]);
                    if (!ch) return false;
                    AppendUtf8(out, ch);
                }
                at += units;
                return true;
            }
            if (units > (b.size() - at) / 2) return false;
            for (std::size_t i = 0; i < units; ++i) {
                std::uint16_t unit = 0;
                if (!Get(b, at, unit)) return false;
                if (i + 1 == units) return unit == 0;
                if (!unit) return false;
                std::uint32_t cp = unit;
                if (unit >= 0xd800 && unit <= 0xdbff) {
                    std::uint16_t low = 0;
                    if (++i + 1 >= units || !Get(b, at, low) || low < 0xdc00 || low > 0xdfff)
                        return false;
                    cp = 0x10000 + ((unit - 0xd800u) << 10) + (low - 0xdc00u);
                } else if (unit >= 0xdc00 && unit <= 0xdfff) return false;
                AppendUtf8(out, cp);
            }
            return false;
        }

        // ---- inflate, after zlib's contrib/puff: small, one byte of input at a time, no tables beyond the code's own.

        struct BitReader
        {
            const std::uint8_t* p;
            std::size_t n;
            std::size_t at = 0;
            std::uint32_t buf = 0;
            int cnt = 0;
            bool bad = false;
            shared::Deadline deadline = shared::NoDeadline;

            int Bits(int need)
            {
                while (cnt < need)
                {
                    if (at >= n) { bad = true; return 0; }
                    buf |= static_cast<std::uint32_t>(p[at++]) << cnt;
                    cnt += 8;
                }
                const int v = static_cast<int>(buf & ((1u << need) - 1));
                buf >>= need;
                cnt -= need;
                return v;
            }
        };

        struct Huffman
        {
            std::uint16_t count[16];
            std::uint16_t symbol[288];
        };

        // The canonical code for `n` symbols of the given bit lengths. False when the lengths over-subscribe the code.
        bool Build(Huffman& h, const std::uint8_t* lengths, int n)
        {
            for (auto& c : h.count) c = 0;
            for (int i = 0; i < n; ++i) ++h.count[lengths[i]];
            int left = 1;
            for (int len = 1; len < 16; ++len)
            {
                left <<= 1;
                left -= h.count[len];
                if (left < 0) return false;
            }
            std::uint16_t offs[16];
            offs[1] = 0;
            for (int len = 1; len < 15; ++len) offs[len + 1] = static_cast<std::uint16_t>(offs[len] + h.count[len]);
            for (int i = 0; i < n; ++i)
                if (lengths[i]) h.symbol[offs[lengths[i]]++] = static_cast<std::uint16_t>(i);
            return true;
        }

        int Decode(BitReader& s, const Huffman& h)
        {
            int code = 0, first = 0, index = 0;
            for (int len = 1; len < 16; ++len)
            {
                code |= s.Bits(1);
                if (s.bad) return -1;
                const int count = h.count[len];
                if (code - count < first) return h.symbol[index + (code - first)];
                index += count;
                first += count;
                first <<= 1;
                code <<= 1;
            }
            return -1;
        }

        bool Codes(BitReader& s, const Huffman& lit, const Huffman& dist, std::vector<char>& out, std::size_t limit)
        {
            static const std::uint16_t lbase[29] = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
                                                     35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 };
            static const std::uint8_t lext[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
                                                   3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
            static const std::uint16_t dbase[30] = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
                                                     257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
                                                     8193, 12289, 16385, 24577 };
            static const std::uint8_t dext[30] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
                                                   7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };
            std::size_t work = 0;
            for (;;)
            {
                if ((work++ & 1023) == 0 && shared::Expired(s.deadline)) return false;
                int sym = Decode(s, lit);
                if (sym < 0) return false;
                if (sym < 256)
                {
                    if (out.size() >= limit) return false;
                    out.push_back(static_cast<char>(sym));
                    continue;
                }
                if (sym == 256) return true;
                sym -= 257;
                if (sym >= 29) return false;
                const std::size_t len = lbase[sym] + static_cast<std::size_t>(s.Bits(lext[sym]));
                const int ds = Decode(s, dist);
                if (ds < 0 || ds >= 30) return false;
                const std::size_t back = dbase[ds] + static_cast<std::size_t>(s.Bits(dext[ds]));
                if (s.bad || back > out.size() || out.size() + len > limit) return false;
                for (std::size_t i = 0; i < len; ++i) out.push_back(out[out.size() - back]);
            }
        }

        bool Dynamic(BitReader& s, std::vector<char>& out, std::size_t limit)
        {
            static const std::uint8_t order[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };
            const int nlen = s.Bits(5) + 257, ndist = s.Bits(5) + 1, ncode = s.Bits(4) + 4;
            if (s.bad || nlen > 286 || ndist > 30) return false;
            std::uint8_t lengths[320] = {};
            for (int i = 0; i < ncode; ++i) lengths[order[i]] = static_cast<std::uint8_t>(s.Bits(3));
            Huffman lencode;
            if (s.bad || !Build(lencode, lengths, 19)) return false;
            for (int index = 0; index < nlen + ndist; )
            {
                const int sym = Decode(s, lencode);
                if (sym < 0) return false;
                if (sym < 16) { lengths[index++] = static_cast<std::uint8_t>(sym); continue; }
                std::uint8_t prev = 0;
                int repeat = 0;
                if (sym == 16)
                {
                    if (!index) return false;
                    prev = lengths[index - 1];
                    repeat = 3 + s.Bits(2);
                }
                else repeat = sym == 17 ? 3 + s.Bits(3) : 11 + s.Bits(7);
                if (s.bad || index + repeat > nlen + ndist) return false;
                while (repeat--) lengths[index++] = prev;
            }
            if (!lengths[256]) return false;   // no end-of-block code
            Huffman lit, dist;
            return Build(lit, lengths, nlen) && Build(dist, lengths + nlen, ndist) && Codes(s, lit, dist, out, limit);
        }

        bool Fixed(BitReader& s, std::vector<char>& out, std::size_t limit)
        {
            std::uint8_t lengths[288 + 30];
            int i = 0;
            for (; i < 144; ++i) lengths[i] = 8;
            for (; i < 256; ++i) lengths[i] = 9;
            for (; i < 280; ++i) lengths[i] = 7;
            for (; i < 288; ++i) lengths[i] = 8;
            for (; i < 288 + 30; ++i) lengths[i] = 5;
            Huffman lit, dist;
            return Build(lit, lengths, 288) && Build(dist, lengths + 288, 30) && Codes(s, lit, dist, out, limit);
        }
    }

    bool Inflate(const char* in, std::size_t size, std::vector<char>& out, std::size_t limit,
                 shared::Deadline deadline)
    {
        if (shared::Expired(deadline)) return false;
        // CM must be deflate, and a preset dictionary is not something a pak block has.
        if (!in || size < 6 || out.size() > limit) return false;
        const auto cmf = static_cast<std::uint8_t>(in[0]), flg = static_cast<std::uint8_t>(in[1]);
        if ((cmf & 0x0f) != 8 || (cmf >> 4) > 7 || (flg & 0x20) ||
            (static_cast<unsigned>(cmf) * 256 + flg) % 31 != 0) return false;
        // A zlib stream has its own LZ history. Decoding directly into the
        // caller's accumulated blocks would accept invalid cross-stream
        // backreferences and leave partial output on error.
        std::vector<char> decoded;
        const auto remaining = limit - out.size();
        BitReader s{ reinterpret_cast<const std::uint8_t*>(in) + 2, size - 6 };
        s.deadline = deadline;
        for (;;)
        {
            if (shared::Expired(deadline)) return false;
            const int last = s.Bits(1), type = s.Bits(2);
            if (s.bad) return false;
            if (type == 0)
            {
                // A stored block starts on the next byte boundary: LEN, its complement, the bytes.
                s.buf = 0;
                s.cnt = 0;
                if (s.at + 4 > s.n) return false;
                const unsigned len = s.p[s.at] | (s.p[s.at + 1] << 8), inverse = s.p[s.at + 2] | (s.p[s.at + 3] << 8);
                s.at += 4;
                if ((len ^ 0xffffu) != inverse || s.at + len > s.n || len > remaining - decoded.size()) return false;
                const char* from = reinterpret_cast<const char*>(s.p + s.at);
                decoded.insert(decoded.end(), from, from + len);
                s.at += len;
            }
            else if (type == 1) { if (!Fixed(s, decoded, remaining)) return false; }
            else if (type == 2) { if (!Dynamic(s, decoded, remaining)) return false; }
            else return false;
            if (last) break;
        }
        if (s.at != s.n) return false;
        std::uint32_t a = 1, b = 0;
        std::size_t work = 0;
        for (unsigned char ch : decoded) {
            if ((work++ & 4095) == 0 && shared::Expired(deadline)) return false;
            a = (a + ch) % 65521u;
            b = (b + a) % 65521u;
        }
        std::uint32_t expected = 0;
        for (std::size_t i = size - 4; i < size; ++i)
            expected = (expected << 8) | static_cast<std::uint8_t>(in[i]);
        if ((b << 16 | a) != expected) return false;
        out.insert(out.end(), decoded.begin(), decoded.end());
        return true;
    }

    bool HasName(const std::vector<char>& uasset, std::string_view name)
    {
        if (name.empty() || uasset.size() < name.size() + 5) return false;
        const std::string want = Lower(std::string(name));
        const auto length = static_cast<std::int32_t>(name.size() + 1);
        const auto lower = [](char c) { return static_cast<char>(std::tolower(static_cast<unsigned char>(c))); };
        for (std::size_t i = 4; i + want.size() < uasset.size(); ++i)
        {
            if (lower(uasset[i]) != want[0] || uasset[i + want.size()] != 0) continue;
            std::int32_t stored = 0;
            std::memcpy(&stored, &uasset[i - 4], 4);
            if (stored != length) continue;
            if (std::equal(want.begin(), want.end(), uasset.begin() + static_cast<std::ptrdiff_t>(i),
                           [&](char a, char b) { return a == lower(b); }))
                return true;
        }
        return false;
    }

    Reader::Reader(const fs::path& pak, shared::Deadline deadline)
        : in_(pak, std::ios::binary), deadline_(deadline)
    {
        if (!in_ || shared::Expired(deadline_)) return;
        in_.seekg(0, std::ios::end);
        const std::int64_t size = in_.tellg();
        const std::int64_t tailAt = size > 300 ? size - 300 : 0;
        const std::vector<char> tail = ReadAt(in_, tailAt, size - tailAt);

        // The footer is found by its magic, as its size differs between pak versions.
        static constexpr char kMagic[] = { '\xE1', '\x12', '\x6F', '\x5A' };
        std::size_t at = std::string::npos;
        for (std::size_t i = tail.size() >= 4 ? tail.size() - 4 : 0; i-- > 1; )
            if (std::memcmp(&tail[i], kMagic, 4) == 0) { at = i; break; }
        if (at == std::string::npos || tail[at - 1]) return;   // no footer, or an encrypted index

        std::size_t p = at + 4;
        std::int32_t version = 0;
        std::int64_t indexOffset = 0, indexSize = 0;
        if (!Get(tail, p, version) || !Get(tail, p, indexOffset) || !Get(tail, p, indexSize) ||
            (version != 10 && version != 11)) return;
        const auto footerStart = tailAt + static_cast<std::int64_t>(at) - 1;
        const auto validIndex = [&](std::int64_t offset, std::int64_t length) {
            return offset >= 0 && length > 0 && length <= kMaxIndexBytes &&
                   offset <= footerStart && length <= footerStart - offset;
        };
        if (!validIndex(indexOffset, indexSize)) return;
        dataEnd_ = static_cast<std::uint64_t>(indexOffset);
        // The index hash (20 bytes), then five 32-byte compression method names.
        for (std::size_t i = 0; i < 5; ++i)
        {
            const std::size_t from = at + 44 + 32 * i;
            if (from + 32 > tail.size()) break;
            methods_[i] = Lower(std::string(&tail[from], strnlen(&tail[from], 32)));
        }

        const std::vector<char> index = ReadAt(in_, indexOffset, indexSize);
        std::string mount;
        std::size_t q = 0;
        if (!ReadFString(index, q, mount)) return;
        std::replace(mount.begin(), mount.end(), '\\', '/');
        while (mount.starts_with("../")) mount.erase(0, 3);

        std::int32_t entries = 0, has = 0, encodedSize = 0;
        std::uint64_t seed = 0;
        std::int64_t fdiOffset = 0, fdiSize = 0;
        if (!Get(index, q, entries) || entries < 0 || entries > kMaxIndexEntries ||
            !Get(index, q, seed) || !Get(index, q, has) || (has != 0 && has != 1)) return;
        if (has) {
            std::int64_t hashOffset = 0, hashSize = 0;
            if (!Get(index, q, hashOffset) || !Get(index, q, hashSize) ||
                !validIndex(hashOffset, hashSize) || q > index.size() || index.size() - q < 20) return;
            dataEnd_ = (std::min)(dataEnd_, static_cast<std::uint64_t>(hashOffset));
            q += 20;
        }
        if (!Get(index, q, has) || has != 1 || !Get(index, q, fdiOffset) ||
            !Get(index, q, fdiSize) || !validIndex(fdiOffset, fdiSize) ||
            q > index.size() || index.size() - q < 20) return;
        dataEnd_ = (std::min)(dataEnd_, static_cast<std::uint64_t>(fdiOffset));
        q += 20;
        if (!Get(index, q, encodedSize) || encodedSize < 0 || q + static_cast<std::size_t>(encodedSize) > index.size()) return;
        encoded_.assign(index.begin() + static_cast<std::ptrdiff_t>(q), index.begin() + static_cast<std::ptrdiff_t>(q + encodedSize));

        const std::vector<char> fdi = ReadAt(in_, fdiOffset, fdiSize);
        std::size_t r = 0;
        std::int32_t folders = 0;
        if (!Get(fdi, r, folders) || folders < 0 || folders > kMaxIndexEntries) return;
        constexpr std::size_t kMaxKeyLength = 1024, kMaxKeyBytes = 128u * 1024 * 1024;
        std::size_t keyBytes = 0;
        if (mount.size() > kMaxKeyLength) return;
        std::int32_t totalFiles = 0;
        std::string folder, name;
        for (std::int32_t d = 0; d < folders; ++d)
        {
            if ((d & 255) == 0 && shared::Expired(deadline_)) return;
            std::int32_t files = 0;
            if (!ReadFString(fdi, r, folder) || !Get(fdi, r, files) ||
                files < 0 || files > kMaxIndexEntries - totalFiles) return;
            totalFiles += files;
            while (!folder.empty() && folder[0] == '/') folder.erase(0, 1);
            if (folder.size() > kMaxKeyLength - mount.size()) return;
            for (std::int32_t i = 0; i < files; ++i)
            {
                if ((i & 255) == 0 && shared::Expired(deadline_)) return;
                std::int32_t entry = 0;
                if (!ReadFString(fdi, r, name) || name.empty() || !Get(fdi, r, entry)) return;
                if (name.size() > kMaxKeyLength - mount.size() - folder.size()) return;
                const auto length = mount.size() + folder.size() + name.size();
                // Charge every attempted key, even collisions, to bound work.
                if (length > kMaxKeyBytes - keyBytes) return;
                keyBytes += length;
                auto key = Lower(mount + folder + name);
                std::replace(key.begin(), key.end(), '\\', '/');
                auto [it, inserted] = files_.emplace(std::move(key), entry);
                // Case-normalized collisions are not reliable physical file
                // identities. Keep the entry visible but unreadable.
                if (!inserted) it->second = -1;
            }
        }
        ok_ = !shared::Expired(deadline_);
    }

    std::vector<char> Reader::Read(const std::string& file)
    {
        const auto it = files_.find(file);
        if (shared::Expired(deadline_) || !ok_ || it == files_.end() || it->second < 0) return {};

        // FPakFile::DecodePakEntry: a flags word, then only the fields that do not fit the flags.
        std::size_t p = static_cast<std::size_t>(it->second);
        std::uint32_t flags = 0;
        if (!Get(encoded_, p, flags)) return {};
        const std::uint32_t method = (flags >> 23) & 0x3f, blocks = (flags >> 6) & 0xffff;
        const bool encrypted = (flags >> 22) & 1;
        std::uint32_t blockSize = (flags & 0x3f) << 11;
        if ((flags & 0x3f) == 0x3f && !Get(encoded_, p, blockSize)) return {};
        const auto number = [&](bool narrow, std::uint64_t& v) {
            if (!narrow) return Get(encoded_, p, v);
            std::uint32_t small = 0;
            if (!Get(encoded_, p, small)) return false;
            v = small;
            return true;
        };
        std::uint64_t offset = 0, size = 0, stored = 0;
        if (!number(flags & (1u << 31), offset) || !number(flags & (1u << 30), size)) return {};
        stored = size;
        if (method && !number(flags & (1u << 29), stored)) return {};
        if (encrypted || size > kMaxFileBytes || stored > kMaxFileBytes) return {};

        // The data follows the FPakEntry record the file starts with: three int64, the method, a SHA-1,
        // the block table of a compressed entry, a flags byte and the block size.
        const std::uint64_t header = 8 + 8 + 8 + 4 + 20 + (method ? 4 + 16ull * blocks : 0) + 1 + 4;
        if (offset > dataEnd_ || header > dataEnd_ - offset ||
            stored > dataEnd_ - offset - header) return {};
        if (!method) return ReadAt(in_, static_cast<std::int64_t>(offset + header), static_cast<std::int64_t>(size));
        if (method > 5 || methods_[method - 1] != "zlib" || !blocks) return {};

        // A single block's size is the entry's; several are listed, and lie one after another.
        std::vector<std::uint32_t> sizes(blocks, static_cast<std::uint32_t>(stored));
        if (blocks > 1)
            for (auto& s : sizes)
                if (!Get(encoded_, p, s)) return {};
        std::uint64_t sum = 0;
        for (const auto blockBytes : sizes) {
            if (!blockBytes || blockBytes > stored - sum) return {};
            sum += blockBytes;
        }
        if (sum != stored) return {};
        std::vector<char> out;
        out.reserve(static_cast<std::size_t>(size));
        std::uint64_t from = offset + header;
        for (const auto blockBytes : sizes)
        {
            if (shared::Expired(deadline_)) return {};
            const std::vector<char> block = ReadAt(in_, static_cast<std::int64_t>(from), blockBytes);
            if (block.empty() || !Inflate(block.data(), block.size(), out, static_cast<std::size_t>(size), deadline_)) return {};
            from += blockBytes;
        }
        return out.size() == size ? out : std::vector<char>{};
    }
}
