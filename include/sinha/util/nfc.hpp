#pragma once

#include <string>
#include <string_view>

namespace sinha::util {

// Unicode Normalization Form C (canonical decomposition, reordering, composition).
std::string nfc_normalize(std::string_view s);

} // namespace sinha::util
