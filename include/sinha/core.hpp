/// @file core.hpp
/// @brief Core mathematical primitives, permutation, and sponge XOF.
///
/// Mirrors the Python package module `sinha.core`: GF(2^8) arithmetic,
/// the 12-round 512-bit permutation, OS CSPRNG helpers, and the sponge XOF.
#pragma once

#include "sinha/core/constants.hpp"
#include "sinha/core/gf.hpp"
#include "sinha/core/permutation.hpp"
#include "sinha/core/sponge.hpp"
#include "sinha/core/util.hpp"
