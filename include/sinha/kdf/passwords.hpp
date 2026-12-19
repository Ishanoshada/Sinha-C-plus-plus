#pragma once

#include <string>
#include <string_view>

namespace sinha::kdf {

// Conservative password entropy estimate in bits (matches Python heuristic).
double estimate_entropy(std::string_view password);

// Format expected brute-force crack time for `bits` at `guesses_per_sec`.
std::string crack_time(double bits, double guesses_per_sec);

// Generate a pronounceable passphrase with at least `bits` of entropy.
std::string generate_passphrase(int bits = 128, int per_word = 3);

} // namespace sinha::kdf
