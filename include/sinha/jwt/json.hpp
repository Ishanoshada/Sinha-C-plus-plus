#pragma once

#include <cstdint>
#include <initializer_list>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#include "sinha/common.hpp"

namespace sinha::jwt {

struct JsonParserAccess;

// A JSON value with insertion-ordered objects, mirroring Python dict ordering
// and the strict JSON behaviour used by Sinhala-JWT.
class Json {
public:
    enum class Type { Null, Bool, Int, BigInt, Double, String, Array, Object };

    Json();
    Json(std::nullptr_t);
    explicit Json(bool v);
    template <typename T, typename std::enable_if_t<std::is_integral_v<T> && !std::is_same_v<T, bool> &&
                                                       !std::is_same_v<T, char>, int> = 0>
    explicit Json(T v) {
        if constexpr (std::is_signed_v<T>) {
            type_ = Type::Int;
            int_ = static_cast<int64_t>(v);
        } else {
            if (static_cast<unsigned long long>(v) <= static_cast<unsigned long long>(INT64_MAX)) {
                type_ = Type::Int;
                int_ = static_cast<int64_t>(v);
            } else {
                type_ = Type::BigInt;
                str_ = std::to_string(static_cast<unsigned long long>(v));
            }
        }
    }
    explicit Json(double v);
    explicit Json(const char* v);
    explicit Json(std::string v);
    explicit Json(std::string_view v);

    static Json null() { return Json(); }
    static Json boolean(bool v) { return Json(v); }
    static Json integer(int64_t v) { return Json(v); }
    static Json real(double v) { return Json(v); }
    static Json string(std::string v) { return Json(std::move(v)); }
    static Json bigint(std::string decimal);
    static Json array();
    static Json array(std::initializer_list<Json> items);
    static Json object();

    Type type() const noexcept { return type_; }
    bool is_null() const noexcept { return type_ == Type::Null; }
    bool is_bool() const noexcept { return type_ == Type::Bool; }
    bool is_int() const noexcept { return type_ == Type::Int || type_ == Type::BigInt; }
    bool is_number() const noexcept { return is_int() || type_ == Type::Double; }
    bool is_string() const noexcept { return type_ == Type::String; }
    bool is_array() const noexcept { return type_ == Type::Array; }
    bool is_object() const noexcept { return type_ == Type::Object; }

    bool as_bool() const;
    const std::string& as_string() const;
    int64_t as_int64() const;
    bool try_as_int64(int64_t& out) const noexcept;
    double as_double() const; // numbers only
    const std::string& bigint_digits() const noexcept { return str_; }

    // Object operations. `set` replaces in place / appends; returns *this.
    Json& set(std::string_view key, Json value);
    bool set_default(std::string_view key, Json value);
    bool has(std::string_view key) const noexcept;
    Json* find(std::string_view key) noexcept;
    const Json* find(std::string_view key) const noexcept;
    bool erase(std::string_view key);
    const std::vector<std::string>& keys() const noexcept { return keys_; }
    const std::vector<Json>& values() const noexcept { return vals_; }

    // Array operations.
    Json& push_back(Json value);
    const std::vector<Json>& items() const noexcept { return vals_; }
    const Json& at(size_t index) const;
    size_t size() const noexcept { return vals_.size(); }
    bool empty() const noexcept { return vals_.empty(); }

    Json clone() const { return *this; }

private:
    friend struct JsonParserAccess;
    Type type_ = Type::Null;
    bool bool_ = false;
    int64_t int_ = 0;
    double double_ = 0.0;
    std::string str_; // String contents or BigInt decimal digits
    std::vector<std::string> keys_; // Object keys in insertion order
    std::vector<Json> vals_;        // Object values or Array elements
};

// Compact, UTF-8, NaN-free serialization matching Python json.dumps with
// ensure_ascii=False and separators=(",", ":").
std::string json_dumps_text(const Json& value);
Bytes json_dumps(const Json& value);

// Strict parser rejecting duplicate keys, NaN/Infinity, invalid UTF-8 and
// trailing data.
Json json_parse(std::string_view raw, bool* ok = nullptr);
Json json_loads_object(std::string_view raw, const std::string& what);

} // namespace sinha::jwt
