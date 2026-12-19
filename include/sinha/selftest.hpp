/// @file selftest.hpp
/// @brief Built-in known-answer self-tests (exposed by the CLI and C API).
#pragma once

#include <string>
#include <vector>

namespace sinha {

/// Result of running the built-in self-test suite.
struct SelfTestResult {
    std::vector<std::string> passed;
    std::vector<std::string> failed;

    bool ok() const noexcept { return failed.empty(); }
    size_t total() const noexcept { return passed.size() + failed.size(); }
};

/// Run all built-in self-tests. RSA/JWT tests use a freshly generated
/// 1024-bit key (test-only) and take well under a second.
SelfTestResult self_test(bool include_rsa = true);

/// Format an already-computed result as a human-readable multi-line report.
std::string format_self_test_report(const SelfTestResult& result);

/// Convenience wrapper that runs self_test() and formats the report.
std::string self_test_report(bool include_rsa = true);

} // namespace sinha
