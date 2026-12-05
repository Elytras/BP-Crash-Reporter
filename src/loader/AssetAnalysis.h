#pragma once

#include <chrono>
#include <filesystem>
#include <functional>
#include <vector>

namespace bpc::analysis {
namespace fs = std::filesystem;
// Optional deterministic scan checkpoints for regression tests. The loader
// uses the real wall-clock budget and filesystem stamps, with no hooks.
struct ScanHooks {
    std::function<bool(const fs::path&)> stopBeforeHeader;
    std::function<void(const fs::path&)> beforeResourceVerify;
};
// Runs in bpcrash.exe only after DRG has terminated, never inside the crash handler DLL.
// Flushes existing asset diagnostics, then bitfix, then optional static evidence.
// Returns true if an asset-analysis section was appended and writes succeeded.
bool AppendTo(const fs::path& report, const fs::path& gameExe,
              const std::vector<fs::path>& extraPaks, bool staticAnalysis = false,
              std::chrono::milliseconds staticBudget = std::chrono::seconds(5),
              const ScanHooks* hooks = nullptr);
} // namespace bpc::analysis
