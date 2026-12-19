#include "sinha/kdf/romix.hpp"

#include <chrono>
#include <cmath>
#include <limits>
#include <vector>

#include "sinha/core/constants.hpp"
#include "sinha/core/permutation.hpp"
#include "sinha/core/sponge.hpp"
#include "sinha/core/util.hpp"

namespace sinha::kdf {

Bytes derive_key(const Bytes& password, const Bytes& salt, int logn, int passes) {
    if (logn < 0 || logn > MAX_LOGN) throw ValidationError("logn is out of range");
    if (passes < 0 || passes > MAX_PASSES) throw ValidationError("passes is out of range");
#if SIZE_MAX > 0xFFFFFFFFull
    if (password.size() > 0xFFFFFFFFull)
        throw ValidationError("password too large");
#endif
    if (password.size() > std::numeric_limits<size_t>::max() - salt.size() - 8 ||
        salt.size() > std::numeric_limits<size_t>::max() - 64)
        throw ValidationError("KDF input too large");
    size_t n = size_t(1) << logn;
    Bytes seed_in = core::u32be(static_cast<uint32_t>(password.size()));
    seed_in.insert(seed_in.end(), password.begin(), password.end());
    seed_in.insert(seed_in.end(), salt.begin(), salt.end());
    seed_in.push_back(static_cast<uint8_t>(logn));
    seed_in.push_back(static_cast<uint8_t>(passes));
    Bytes seed = core::xof(seed_in, 64, core::DOM_KDF_SEED);
    core::Cols columns{};
    for (int i = 0; i < 8; ++i) columns[static_cast<size_t>(i)] = core::load_u64le(seed.data() + i * 8);
    for (int pass = 0; pass < passes; ++pass) {
        std::vector<core::Cols> memory(n);
        for (size_t i = 0; i < n; ++i) {
            memory[i] = columns;
            columns = core::perm(columns);
        }
        for (size_t i = 0; i < n; ++i) {
            const core::Cols& block = memory[columns[0] & (n - 1)];
            core::Cols mixed{};
            for (int j = 0; j < 8; ++j) mixed[static_cast<size_t>(j)] = columns[static_cast<size_t>(j)] ^ block[static_cast<size_t>(j)];
            columns = core::perm(mixed);
        }
    }
    Bytes out_in;
    out_in.reserve(64 + salt.size());
    for (int i = 0; i < 8; ++i) core::append_u64le(out_in, columns[static_cast<size_t>(i)]);
    out_in.insert(out_in.end(), salt.begin(), salt.end());
    return core::xof(out_in, 32, core::DOM_KDF_OUT);
}

std::pair<int, int> calibrate(double seconds) {
    if (!std::isfinite(seconds) || seconds <= 0.0)
        throw ValidationError("seconds must be a positive finite number");
    core::Cols state{1, 2, 3, 4, 5, 6, 7, 8};
    auto started = std::chrono::steady_clock::now();
    for (int i = 0; i < 1000; ++i) state = core::perm(state);
    double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count();
    if (elapsed <= 0) elapsed = 1e-9;
    double rate = 1000.0 / elapsed;
    double budget_d = std::max(2.0, seconds * rate);
    if (!std::isfinite(budget_d) || budget_d > 1e9) budget_d = 1e9;
    int logn = static_cast<int>(std::floor(std::log2(std::max(1.0, budget_d / 2.0))));
    if (logn < MIN_LOGN) logn = MIN_LOGN;
    if (logn > MAX_LOGN) logn = MAX_LOGN;
    double pass_d = std::nearbyint(budget_d / (2.0 * static_cast<double>(size_t(1) << logn)));
    int passes = pass_d >= MAX_PASSES ? MAX_PASSES : (pass_d <= 1.0 ? 1 : static_cast<int>(pass_d));
    if (passes < 1) passes = 1;
    if (passes > MAX_PASSES) passes = MAX_PASSES;
    return {logn, passes};
}

} // namespace sinha::kdf
