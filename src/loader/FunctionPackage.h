#pragma once
#include "PackageReader.h"
#include "PakContent.h"

namespace bpc::package {
enum class FunctionPackageStatus {
    UnreadableHeader,
    InvalidHeader,
    NoFunctions,
    UnreadableSidecar,
    UnsupportedSplitLayout,
    Ready
};

// Owns the data backing all returned views. Callers must keep this object
// alive and unchanged while a decoder uses a payload.
struct FunctionPackage {
    FunctionPackageStatus status = FunctionPackageStatus::UnreadableHeader;
    Tables tables;
    std::vector<FunctionExport> functions;
    std::vector<char> asset;
    std::optional<std::vector<char>> sidecar;

    std::optional<std::span<const char>> Payload(std::size_t function) const & {
        if (status != FunctionPackageStatus::Ready || function >= functions.size())
            return std::nullopt;
        std::optional<std::span<const char>> split;
        if (sidecar) split = std::span<const char>(*sidecar);
        return FunctionPayload(tables, functions[function], asset, split);
    }
    std::optional<std::span<const char>> Payload(std::size_t) const && = delete;
};

// 'file' is an exact normalized path from this reader's index. Never borrow
// an export sidecar from another PAK or reconstruct UE mount priorities.
// An absent sidecar permits inline exports; a present but unreadable sidecar
// does not. Individual out-of-range exports remain unavailable.
inline FunctionPackage LoadFunctions(pak::Reader& reader, const std::string& file,
                                     const std::string& ownPackage) {
    FunctionPackage result;
    if (!reader.Ok() || (!file.ends_with(".uasset") && !file.ends_with(".umap")) ||
        !reader.Files().contains(file)) return result;
    result.asset = reader.Read(file);
    if (result.asset.empty()) return result;
    auto parsed = Parse(result.asset);
    if (!parsed) {
        result.status = FunctionPackageStatus::InvalidHeader;
        return result;
    }
    result.tables = std::move(*parsed);
    result.functions = FindFunctions(result.tables, ownPackage);
    if (result.functions.empty()) {
        result.status = FunctionPackageStatus::NoFunctions;
        return result;
    }
    const auto exportFile = file.substr(0, file.find_last_of('.')) + ".uexp";
    if (reader.Files().contains(exportFile)) {
        if (result.asset.size() != result.tables.headerSize) {
            result.status = FunctionPackageStatus::UnsupportedSplitLayout;
            return result;
        }
        result.sidecar = reader.Read(exportFile);
        if (result.sidecar->empty()) {
            result.status = FunctionPackageStatus::UnreadableSidecar;
            return result;
        }
    }
    result.status = FunctionPackageStatus::Ready;
    return result;
}
} // namespace bpc::package
