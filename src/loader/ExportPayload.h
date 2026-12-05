#pragma once
// The export map's SerialOffset addresses the logical package stream, not
// a standalone .uexp file. Read only the declared export range.
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace bpc::package {
inline std::optional<std::span<const char>> ExportPayload(
    std::span<const char> asset, std::optional<std::span<const char>> sidecar,
    std::size_t headerSize, std::int64_t serialOffset, std::int64_t serialSize) {
    constexpr std::uint64_t kMaxExportBytes = 64ull * 1024 * 1024;
    if (!headerSize || headerSize > asset.size() || serialOffset < 0 ||
        serialSize < 0 || static_cast<std::uint64_t>(serialSize) > kMaxExportBytes ||
        static_cast<std::uint64_t>(serialOffset) < headerSize)
        return std::nullopt;
    auto offset = static_cast<std::uint64_t>(serialOffset);
    const auto size = static_cast<std::uint64_t>(serialSize);
    auto source = asset;
    if (sidecar) {
        // For the supported loose cooked split layout, the asset contains
        // precisely the package header, followed logically by the .uexp.
        // Do not infer the base of an inconsistent split package.
        if (asset.size() != headerSize) return std::nullopt;
        offset -= headerSize;
        source = *sidecar;
    }
    if (offset > source.size() || size > source.size() - offset) return std::nullopt;
    return source.subspan(static_cast<std::size_t>(offset), static_cast<std::size_t>(size));
}
} // namespace bpc::package
