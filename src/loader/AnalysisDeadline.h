#pragma once
#include <chrono>

namespace bpc::shared {
// Cooperative deadline: checked inside long decode loops and between I/O
// units. It cannot interrupt an OS filesystem call already in progress.
using Deadline = std::chrono::steady_clock::time_point;
inline constexpr auto NoDeadline = Deadline::max();
inline bool Expired(Deadline deadline) {
    return deadline != NoDeadline && std::chrono::steady_clock::now() >= deadline;
}
} // namespace bpc::shared
