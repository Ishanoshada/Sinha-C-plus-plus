/// @file rsa.hpp
/// @brief SinhaRSA: RSA-OAEP hybrid encryption and RSA-PSS signatures over the Sinha sponge.
///
/// Mirrors the Python package module `sinha.rsa`. This is a research
/// prototype with a custom composition and no independent review.
#pragma once

#include "sinha/rsa/constants.hpp"
#include "sinha/rsa/hybrid.hpp"
#include "sinha/rsa/keys.hpp"
#include "sinha/rsa/oaep.hpp"
#include "sinha/rsa/pss.hpp"
#include "sinha/rsa/scrypt.hpp"
