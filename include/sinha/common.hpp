#pragma once

#include <cstdint>
#include <cstddef>
#include <stdexcept>
#include <string>
#include <vector>

namespace sinha {

inline constexpr const char* VERSION = "1.2.0";

using Bytes = std::vector<uint8_t>;
using ByteView = const uint8_t*;

enum class ErrorKind {
    Ok = 0,
    InvalidArgument = 1,
    Format = 2,
    Crypto = 3,
    WeakPassword = 4,
    Rsa = 5,
    Jwt = 6,
    Io = 7,
};

class Error : public std::runtime_error {
public:
    Error(ErrorKind kind, const std::string& message, const char* type = "SinhaError")
        : std::runtime_error(message), kind_(kind), type_(type) {}
    ErrorKind kind() const noexcept { return kind_; }
    const char* type() const noexcept { return type_; }
private:
    ErrorKind kind_;
    const char* type_;
};

class ValidationError : public Error {
public:
    explicit ValidationError(const std::string& m) : Error(ErrorKind::InvalidArgument, m, "ValidationError") {}
};

class FormatError : public Error {
public:
    explicit FormatError(const std::string& m) : Error(ErrorKind::Format, m, "FormatError") {}
};

class CryptoError : public Error {
public:
    explicit CryptoError(const std::string& m) : Error(ErrorKind::Crypto, m, "CryptoError") {}
};

class WeakPasswordError : public Error {
public:
    explicit WeakPasswordError(const std::string& m) : Error(ErrorKind::WeakPassword, m, "WeakPasswordError") {}
};

class RSAError : public Error {
public:
    explicit RSAError(const std::string& m) : Error(ErrorKind::Rsa, m, "SinhaRSAError") {}
};

class JWTError : public Error {
public:
    explicit JWTError(const std::string& m, const char* type = "JWTError")
        : Error(ErrorKind::Jwt, m, type) {}
};

// JWT error hierarchy (mirrors sinha.jwt.errors).
class InvalidKeyError : public JWTError {
public:
    explicit InvalidKeyError(const std::string& m) : JWTError(m, "InvalidKeyError") {}
};
class InvalidTokenError : public JWTError {
public:
    explicit InvalidTokenError(const std::string& m, const char* type = "InvalidTokenError")
        : JWTError(m, type) {}
};
class DecodeError : public InvalidTokenError {
public:
    explicit DecodeError(const std::string& m) : InvalidTokenError(m, "DecodeError") {}
};
class UnknownKeyIdError : public InvalidTokenError {
public:
    explicit UnknownKeyIdError(const std::string& m) : InvalidTokenError(m, "UnknownKeyIdError") {}
};
class UnsupportedAlgorithmError : public InvalidTokenError {
public:
    explicit UnsupportedAlgorithmError(const std::string& m) : InvalidTokenError(m, "UnsupportedAlgorithmError") {}
};
class InvalidSignatureError : public InvalidTokenError {
public:
    explicit InvalidSignatureError(const std::string& m) : InvalidTokenError(m, "InvalidSignatureError") {}
};
class DecryptionError : public InvalidTokenError {
public:
    explicit DecryptionError(const std::string& m) : InvalidTokenError(m, "DecryptionError") {}
};
class InvalidClaimError : public InvalidTokenError {
public:
    explicit InvalidClaimError(const std::string& m, const char* type = "InvalidClaimError")
        : InvalidTokenError(m, type) {}
};
class MissingClaimError : public InvalidClaimError {
public:
    explicit MissingClaimError(const std::string& m) : InvalidClaimError(m, "MissingClaimError") {}
};
class ExpiredTokenError : public InvalidClaimError {
public:
    explicit ExpiredTokenError(const std::string& m) : InvalidClaimError(m, "ExpiredTokenError") {}
};
class ImmatureTokenError : public InvalidClaimError {
public:
    explicit ImmatureTokenError(const std::string& m) : InvalidClaimError(m, "ImmatureTokenError") {}
};
class InvalidIssuerError : public InvalidClaimError {
public:
    explicit InvalidIssuerError(const std::string& m) : InvalidClaimError(m, "InvalidIssuerError") {}
};
class InvalidAudienceError : public InvalidClaimError {
public:
    explicit InvalidAudienceError(const std::string& m) : InvalidClaimError(m, "InvalidAudienceError") {}
};
class InvalidSubjectError : public InvalidClaimError {
public:
    explicit InvalidSubjectError(const std::string& m) : InvalidClaimError(m, "InvalidSubjectError") {}
};
class RevokedTokenError : public InvalidTokenError {
public:
    explicit RevokedTokenError(const std::string& m, const char* type = "RevokedTokenError")
        : InvalidTokenError(m, type) {}
};
class ReplayError : public RevokedTokenError {
public:
    explicit ReplayError(const std::string& m) : RevokedTokenError(m, "ReplayError") {}
};

} // namespace sinha
