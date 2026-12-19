/// @file sinha.hpp
/// @brief Umbrella header for the Sinha C++17 library.
///
/// ```cpp
/// #include <sinha/sinha.hpp>
/// std::string h = sinha::hashing::sinha_hash("abc");
/// ```
///
/// EXPERIMENTAL: Sinha has not received independent cryptanalysis. Do not use
/// it to protect real secrets.
#pragma once

#include "sinha/cipher.hpp"
#include "sinha/common.hpp"
#include "sinha/core.hpp"
#include "sinha/encoding.hpp"
#include "sinha/hashing.hpp"
#include "sinha/jwt.hpp"
#include "sinha/kdf.hpp"
#include "sinha/rsa.hpp"
#include "sinha/selftest.hpp"
