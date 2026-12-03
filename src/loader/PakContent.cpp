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

        template <class T> bool Get(const std::vector<char>& b, std::size_t& at, T& v)
        {
            if (at + sizeof(T) > b.size()) return false;
            std::memcpy(&v, &b[at], sizeof(T));
            at += sizeof(T);
            return true;
        }

        // A pak-index FString: int32 length, then that many bytes, or -length UTF-16 units (kept as ASCII).
        bool ReadFString(const std::vector<char>& b, std::size_t& at, std::string& out)
        {
            std::int32_t n = 0;
            if (!Get(b, at, n)) return false;
            out.clear();
            if (n < 0)
            {
                const std::size_t units = static_cast<std::size_t>(-static_cast<std::int64_t>(n));
                if (at + units * 2 > b.size()) return false;
                for (std::size_t i = 0; i < units; ++i)
                    if (const char c = b[at + 2 * i]; c && !b[at + 2 * i + 1]) out += c;
                at += units * 2;
                return true;
            }
            if (at + static_cast<std::size_t>(n) > b.size()) return false;
            out.assign(&b[at], static_cast<std::size_t>(n));
            while (!out.empty() && out.back() == 0) out.pop_back();
            at += static_cast<std::size_t>(n);
            return true;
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
            for (;;)
            {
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

    bool Inflate(const char* in, std::size_t size, std::vector<char>& out, std::size_t limit)
    {
        // CM must be deflate, and a preset dictionary is not something a pak block has.
        if (size < 2 || (static_cast<std::uint8_t>(in[0]) & 0x0f) != 8 || (static_cast<std::uint8_t>(in[1]) & 0x20)) return false;
        BitReader s{ reinterpret_cast<const std::uint8_t*>(in) + 2, size - 2 };
        for (;;)
        {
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
                if ((len ^ 0xffffu) != inverse || s.at + len > s.n || out.size() + len > limit) return false;
                const char* from = reinterpret_cast<const char*>(s.p + s.at);
                out.insert(out.end(), from, from + len);
                s.at += len;
            }
            else if (type == 1) { if (!Fixed(s, out, limit)) return false; }
            else if (type == 2) { if (!Dynamic(s, out, limit)) return false; }
            else return false;
            if (last) return true;
        }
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

    Reader::Reader(const fs::path& pak) : in_(pak, std::ios::binary)
    {
        if (!in_) return;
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
        if (!Get(tail, p, version) || !Get(tail, p, indexOffset) || !Get(tail, p, indexSize) || version < 10) return;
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
        if (!Get(index, q, entries) || !Get(index, q, seed) || !Get(index, q, has)) return;
        if (has) q += 8 + 8 + 20;                               // path hash index: offset, size, hash
        if (!Get(index, q, has) || !has || !Get(index, q, fdiOffset) || !Get(index, q, fdiSize)) return;
        q += 20;                                                // the directory index's hash
        if (!Get(index, q, encodedSize) || encodedSize < 0 || q + static_cast<std::size_t>(encodedSize) > index.size()) return;
        encoded_.assign(index.begin() + static_cast<std::ptrdiff_t>(q), index.begin() + static_cast<std::ptrdiff_t>(q + encodedSize));

        const std::vector<char> fdi = ReadAt(in_, fdiOffset, fdiSize);
        std::size_t r = 0;
        std::int32_t folders = 0;
        if (!Get(fdi, r, folders)) return;
        std::string folder, name;
        for (std::int32_t d = 0; d < folders; ++d)
        {
            std::int32_t files = 0;
            if (!ReadFString(fdi, r, folder) || !Get(fdi, r, files)) return;
            while (!folder.empty() && folder[0] == '/') folder.erase(0, 1);
            for (std::int32_t i = 0; i < files; ++i)
            {
                std::int32_t entry = 0;
                if (!ReadFString(fdi, r, name) || !Get(fdi, r, entry)) return;
                files_.emplace(Lower(mount + folder + name), entry);
            }
        }
        ok_ = true;
    }

    std::vector<char> Reader::Read(const std::string& file)
    {
        const auto it = files_.find(file);
        if (!ok_ || it == files_.end() || it->second < 0) return {};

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
        if (!method) return ReadAt(in_, static_cast<std::int64_t>(offset + header), static_cast<std::int64_t>(size));
        if (method > 5 || methods_[method - 1] != "zlib" || !blocks) return {};

        // A single block's size is the entry's; several are listed, and lie one after another.
        std::vector<std::uint32_t> sizes(blocks, static_cast<std::uint32_t>(stored));
        if (blocks > 1)
            for (auto& s : sizes)
                if (!Get(encoded_, p, s)) return {};
        std::vector<char> out;
        out.reserve(static_cast<std::size_t>(size));
        std::uint64_t from = offset + header;
        for (const auto blockBytes : sizes)
        {
            const std::vector<char> block = ReadAt(in_, static_cast<std::int64_t>(from), blockBytes);
            if (block.empty() || !Inflate(block.data(), block.size(), out, static_cast<std::size_t>(size))) return {};
            from += blockBytes;
        }
        return out.size() == size ? out : std::vector<char>{};
    }
}
