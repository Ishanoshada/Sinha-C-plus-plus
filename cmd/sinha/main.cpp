// Sinha command-line interface (Windows: sinha.exe).
// Mirrors the Python `sinha` CLI commands and the `sinha jwt ...` group.
#ifdef _WIN32
#  ifndef _WIN32_WINNT
#    define _WIN32_WINNT 0x0602
#  endif
#endif
#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include <sinha/sinha.hpp>
#include <sinha/util/utf8.hpp>

#ifdef _WIN32
#include <aclapi.h>
#include <fcntl.h>
#include <io.h>
#include <windows.h>
#include <shellapi.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <termios.h>
#include <unistd.h>
#endif

namespace {

using namespace sinha;

constexpr size_t MAX_INPUT_BYTES = 256ull * 1024 * 1024;
constexpr size_t MAX_JSON_INPUT_BYTES = 16ull * 1024 * 1024;
constexpr size_t MAX_KEY_TEXT_BYTES = 64ull * 1024;
constexpr size_t MAX_TOKEN_INPUT_BYTES = 1024ull * 1024;
constexpr size_t MAX_PASSWORD_BYTES = 1024ull * 1024;

/* ------------------------------------------------------------------ */
/* Console / argument parsing                                          */
/* ------------------------------------------------------------------ */

#ifdef _WIN32
std::string wide_to_utf8(const wchar_t* data, size_t len) {
    if (len == 0) return {};
    if (!data || len > static_cast<size_t>(std::numeric_limits<int>::max())) return {};
    int need = WideCharToMultiByte(CP_UTF8, 0, data, static_cast<int>(len), nullptr, 0, nullptr, nullptr);
    if (need <= 0) return {};
    std::string out(static_cast<size_t>(need), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, data, static_cast<int>(len), out.data(), need, nullptr,
                            nullptr) != need)
        return {};
    return out;
}

std::wstring utf8_to_wide(std::string_view text) {
    if (text.empty()) return {};
    if (text.size() > static_cast<size_t>(std::numeric_limits<int>::max())) return {};
    int need = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (need <= 0) return {};
    std::wstring out(static_cast<size_t>(need), L'\0');
    if (MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), need) !=
        need)
        return {};
    return out;
}

// Writes UTF-16 directly to a Windows console so Sinhala text renders
// correctly regardless of the console's active code page (same approach as
// CPython's _WindowsConsoleIO). Pipes/files receive raw UTF-8 bytes.
class ConsoleOutBuf : public std::streambuf {
public:
    ConsoleOutBuf(HANDLE handle, FILE* file) : handle_(handle), file_(file) {
        DWORD mode = 0;
        is_console_ = GetConsoleMode(handle_, &mode) != 0;
    }

protected:
    std::streamsize xsputn(const char* s, std::streamsize n) override {
        if (n <= 0) return 0;
        if (!is_console_) {
            std::fwrite(s, 1, static_cast<size_t>(n), file_);
            return n;
        }
        write_console(std::string_view(s, static_cast<size_t>(n)));
        return n;
    }

    int overflow(int c) override {
        if (c == EOF) return 0;
        char ch = static_cast<char>(c);
        xsputn(&ch, 1);
        return c;
    }

    int sync() override {
        if (!is_console_) std::fflush(file_);
        return 0;
    }

private:
    void write_console(std::string_view text) {
        std::wstring w = utf8_to_wide(text);
        if (w.empty()) return;
        // Windows console needs CRLF for line breaks on stdout/stderr.
        std::wstring out;
        out.reserve(w.size() + 16);
        for (size_t i = 0; i < w.size(); ++i) {
            if (w[i] == L'\n' && (i == 0 || w[i - 1] != L'\r')) out.push_back(L'\r');
            out.push_back(w[i]);
        }
        size_t offset = 0;
        while (offset < out.size()) {
            DWORD chunk = static_cast<DWORD>(std::min<size_t>(out.size() - offset, 8192));
            DWORD written = 0;
            if (!WriteConsoleW(handle_, out.data() + offset, chunk, &written, nullptr) || written == 0)
                break;
            offset += written;
        }
    }

    HANDLE handle_;
    FILE* file_;
    bool is_console_ = false;
};

// Reads console input as UTF-16 and exposes it as UTF-8 to std::cin, so
// Sinhala pasted or typed into the console is never decoded as CP437/CP1252.
class ConsoleInBuf : public std::streambuf {
public:
    ConsoleInBuf(HANDLE handle) : handle_(handle) {
        DWORD mode = 0;
        is_console_ = GetConsoleMode(handle_, &mode) != 0;
    }

    bool is_console() const { return is_console_; }

protected:
    int_type underflow() override {
        if (gptr() < egptr()) return traits_type::to_int_type(*gptr());
        if (!is_console_) return traits_type::eof();
        wchar_t wbuf[1024];
        DWORD read = 0;
        if (!ReadConsoleW(handle_, wbuf, 1024, &read, nullptr) || read == 0)
            return traits_type::eof();
        buffer_ = wide_to_utf8(wbuf, read);
        // Normalize console CRLF to LF for line-oriented consumers.
        std::string normalized;
        normalized.reserve(buffer_.size());
        for (size_t i = 0; i < buffer_.size(); ++i) {
            if (buffer_[i] == '\r' && i + 1 < buffer_.size() && buffer_[i + 1] == '\n') continue;
            normalized.push_back(buffer_[i]);
        }
        buffer_.swap(normalized);
        if (buffer_.empty()) return underflow();
        setg(buffer_.data(), buffer_.data(), buffer_.data() + buffer_.size());
        return traits_type::to_int_type(*gptr());
    }

private:
    HANDLE handle_;
    bool is_console_ = false;
    std::string buffer_;
};

// Intentionally leaked: std::cout/std::cerr are flushed during static
// destruction after main returns, so their buffers must outlive globals.
ConsoleOutBuf* g_cout_buf = nullptr;
ConsoleOutBuf* g_cerr_buf = nullptr;
ConsoleInBuf* g_cin_buf = nullptr;

std::vector<std::string> utf8_command_line_args() {
    std::vector<std::string> out;
    int argc = 0;
    LPWSTR* wargv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!wargv) return out;
    out.reserve(static_cast<size_t>(argc > 1 ? argc - 1 : 0));
    for (int i = 1; i < argc; ++i) {
        int len = static_cast<int>(wcslen(wargv[i]));
        out.push_back(wide_to_utf8(wargv[i], static_cast<size_t>(len)));
    }
    LocalFree(wargv);
    return out;
}
#endif

void init_console() {
#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
    _setmode(_fileno(stderr), _O_BINARY);
    g_cout_buf = new ConsoleOutBuf(GetStdHandle(STD_OUTPUT_HANDLE), stdout);
    g_cerr_buf = new ConsoleOutBuf(GetStdHandle(STD_ERROR_HANDLE), stderr);
    std::cout.rdbuf(g_cout_buf);
    std::cerr.rdbuf(g_cerr_buf);
    g_cin_buf = new ConsoleInBuf(GetStdHandle(STD_INPUT_HANDLE));
    if (g_cin_buf->is_console()) std::cin.rdbuf(g_cin_buf);
#endif
}

struct Parsed {
    std::map<std::string, std::vector<std::string>> opts;
    std::vector<std::string> positional;

    bool has(const std::string& name) const { return opts.find(name) != opts.end(); }
    std::optional<std::string> get(const std::string& name) const {
        auto it = opts.find(name);
        if (it == opts.end() || it->second.empty()) return std::nullopt;
        return it->second.back();
    }
    std::string get_or(const std::string& name, const std::string& fallback) const {
        auto v = get(name);
        return v ? *v : fallback;
    }
    std::vector<std::string> all(const std::string& name) const {
        auto it = opts.find(name);
        if (it == opts.end()) return {};
        return it->second;
    }
    const std::string& require(const std::string& name) const {
        auto it = opts.find(name);
        if (it == opts.end() || it->second.empty())
            throw ValidationError("--" + name + " is required");
        return it->second.back();
    }
};

int parse_int(const std::string& text, const std::string& name) {
    if (text.empty()) throw ValidationError("invalid " + name + ": " + text);
    size_t pos = 0;
    long long v = 0;
    try {
        v = std::stoll(text, &pos, 10);
    } catch (...) {
        throw ValidationError("invalid " + name + ": " + text);
    }
    if (pos != text.size() || v < -2147483647LL || v > 2147483647LL)
        throw ValidationError("invalid " + name + ": " + text);
    return static_cast<int>(v);
}

double parse_double(const std::string& text, const std::string& name) {
    try {
        size_t pos = 0;
        double v = std::stod(text, &pos);
        if (pos != text.size() || !std::isfinite(v))
            throw ValidationError("invalid " + name + ": " + text);
        return v;
    } catch (const ValidationError&) {
        throw;
    } catch (...) {
        throw ValidationError("invalid " + name + ": " + text);
    }
}

Parsed parse_cli(const std::vector<std::string>& args,
                 const std::map<std::string, bool>& spec) {
    static const std::map<std::string, std::string> aliases = {
        {"p", "password"}, {"k", "key"}, {"f", "file"}, {"o", "out"}, {"q", "quiet"},
    };
    Parsed out;
    bool end_opts = false;
    for (size_t i = 0; i < args.size(); ++i) {
        const std::string& arg = args[i];
        if (end_opts || arg == "-" || arg.empty() || arg[0] != '-') {
            out.positional.push_back(arg);
            continue;
        }
        if (arg == "--") {
            end_opts = true;
            continue;
        }
        std::string raw = arg;
        std::optional<std::string> inline_value;
        auto eq = raw.find('=');
        if (raw.rfind("--", 0) == 0 && eq != std::string::npos) {
            inline_value = raw.substr(eq + 1);
            raw = raw.substr(0, eq);
        }
        std::string name = raw;
        if (name.rfind("--", 0) == 0) name = name.substr(2);
        else if (name.rfind("-", 0) == 0) name = name.substr(1);
        auto alias = aliases.find(name);
        if (alias != aliases.end()) name = alias->second;
        auto it = spec.find(name);
        if (it == spec.end()) throw ValidationError("unrecognized argument: " + arg);
        if (it->second) {
            std::string value;
            if (inline_value) value = *inline_value;
            else {
                if (i + 1 >= args.size()) throw ValidationError("argument " + raw + ": expected one argument");
                value = args[++i];
            }
            out.opts[name].push_back(value);
        } else {
            if (inline_value) throw ValidationError("argument " + raw + ": ignored explicit argument");
            out.opts[name].push_back("1");
        }
    }
    return out;
}

Parsed parse_cli_with_positionals(const std::vector<std::string>& args,
                                  const std::map<std::string, bool>& spec,
                                  std::vector<std::string>& positional) {
    Parsed out = parse_cli(args, spec);
    positional = out.positional;
    return out;
}

/* ------------------------------------------------------------------ */
/* File / input helpers                                                */
/* ------------------------------------------------------------------ */

void check_path(const std::string& path, const char* label) {
    if (path.empty()) throw ValidationError(std::string("Invalid ") + label + ": empty path");
    if (path.find('\0') != std::string::npos)
        throw ValidationError(std::string("Invalid ") + label + ": contains null byte");
}

std::filesystem::path fs_path(const std::string& path) {
    return std::filesystem::u8path(path);
}

void check_text_limit(size_t size, size_t limit, const std::string& what) {
    if (size > limit) throw ValidationError(what + " exceeds maximum size");
}

std::string read_stream_bounded(std::istream& in, size_t limit, const char* what) {
    std::string out;
    char buf[65536];
    while (in) {
        in.read(buf, static_cast<std::streamsize>(sizeof(buf)));
        std::streamsize got = in.gcount();
        if (got <= 0) break;
        const size_t n = static_cast<size_t>(got);
        if (n > limit - std::min(out.size(), limit))
            throw ValidationError(std::string(what) + " exceeds maximum size");
        out.append(buf, n);
    }
    if (in.bad()) throw ValidationError(std::string("failed to read ") + what);
    return out;
}

std::string read_file_bytes_as_string(const std::string& path, size_t limit = MAX_INPUT_BYTES) {
    check_path(path, "file path");
    std::ifstream in(fs_path(path), std::ios::binary);
    if (!in) throw ValidationError("cannot open file: " + path);
    return read_stream_bounded(in, limit, "file");
}

Bytes read_file_bytes(const std::string& path, size_t limit = MAX_INPUT_BYTES) {
    check_path(path, "file path");
    std::ifstream in(fs_path(path), std::ios::binary);
    if (!in) throw ValidationError("cannot open file: " + path);
    Bytes data;
    char buf[65536];
    while (in) {
        in.read(buf, static_cast<std::streamsize>(sizeof(buf)));
        std::streamsize got = in.gcount();
        if (got <= 0) break;
        const size_t n = static_cast<size_t>(got);
        if (n > limit - std::min(data.size(), limit))
            throw ValidationError("file exceeds maximum size: " + path);
        data.insert(data.end(), reinterpret_cast<const uint8_t*>(buf),
                    reinterpret_cast<const uint8_t*>(buf) + n);
    }
    if (in.bad()) throw ValidationError("failed to read file: " + path);
    return data;
}

std::string read_stdin_all(size_t limit = MAX_INPUT_BYTES) {
    return read_stream_bounded(std::cin, limit, "standard input");
}

std::string read_line_bounded(std::istream& in, size_t limit, const char* what) {
    std::string line;
    int ch = 0;
    while ((ch = in.get()) != std::char_traits<char>::eof()) {
        if (ch == '\n') break;
        if (line.size() >= limit)
            throw ValidationError(std::string(what) + " is too long");
        line.push_back(static_cast<char>(ch));
    }
    if (!line.empty() && line.back() == '\r') line.pop_back();
    return line;
}

bool is_regular_file(const std::string& path) {
    if (path.find('\0') != std::string::npos || path.empty()) return false;
    std::error_code ec;
    return std::filesystem::is_regular_file(fs_path(path), ec);
}

std::string random_suffix() {
    static const char* HEX = "0123456789abcdef";
    Bytes raw = core::random_bytes(8);
    std::string s;
    s.reserve(raw.size() * 2);
    for (uint8_t b : raw) {
        s.push_back(HEX[b >> 4]);
        s.push_back(HEX[b & 15]);
    }
    return s;
}

#ifdef _WIN32
struct PrivateSid {
    HANDLE token = nullptr;
    std::vector<uint8_t> buffer;
    PSID sid = nullptr;
    ~PrivateSid() {
        if (token) CloseHandle(token);
    }
    bool load() {
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
        DWORD needed = 0;
        GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
        if (needed == 0) return false;
        buffer.resize(needed);
        if (!GetTokenInformation(token, TokenUser, buffer.data(), needed, &needed)) return false;
        sid = reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid;
        return sid != nullptr;
    }
};

struct SecretSecurity {
    PACL dacl = nullptr;
    SECURITY_DESCRIPTOR sd{};
    SECURITY_ATTRIBUTES sa{};
    bool prepared = false;

    explicit SecretSecurity(bool secret) {
        if (!secret) return;
        PrivateSid sid;
        if (!sid.load()) return;
        EXPLICIT_ACCESS_W ea{};
        ea.grfAccessPermissions = GENERIC_ALL;
        ea.grfAccessMode = SET_ACCESS;
        ea.grfInheritance = NO_INHERITANCE;
        ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea.Trustee.TrusteeType = TRUSTEE_IS_USER;
        ea.Trustee.ptstrName = reinterpret_cast<LPWSTR>(sid.sid);
        if (SetEntriesInAclW(1, &ea, nullptr, &dacl) != ERROR_SUCCESS) {
            dacl = nullptr;
            return;
        }
        if (!InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) ||
            !SetSecurityDescriptorDacl(&sd, TRUE, dacl, FALSE)) {
            LocalFree(dacl);
            dacl = nullptr;
            return;
        }
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = &sd;
        sa.bInheritHandle = FALSE;
        prepared = true;
    }
    ~SecretSecurity() {
        if (dacl) LocalFree(dacl);
    }
    LPSECURITY_ATTRIBUTES get() { return prepared ? &sa : nullptr; }
};

std::wstring widen_ascii(const std::string& s) {
    return std::wstring(s.begin(), s.end());
}

void write_windows_handle(HANDLE h, const void* data, size_t len, const std::string& path) {
    const uint8_t* p = static_cast<const uint8_t*>(data);
    try {
        while (len > 0) {
            DWORD chunk = static_cast<DWORD>(std::min<size_t>(len, 1u << 20));
            DWORD written = 0;
            if (!WriteFile(h, p, chunk, &written, nullptr) || written == 0) {
                DWORD err = GetLastError();
                throw ValidationError("cannot write file: " + path + " (error " +
                                      std::to_string(err) + ")");
            }
            p += written;
            len -= written;
        }
        if (!FlushFileBuffers(h)) {
            DWORD err = GetLastError();
            throw ValidationError("cannot flush file: " + path + " (error " +
                                  std::to_string(err) + ")");
        }
    } catch (...) {
        CloseHandle(h);
        throw;
    }
    if (!CloseHandle(h)) {
        DWORD err = GetLastError();
        throw ValidationError("cannot close file: " + path + " (error " +
                              std::to_string(err) + ")");
    }
}
#endif

void write_file_bytes(const std::string& path, const void* data, size_t len,
                      bool secret = false, bool overwrite = true) {
    check_path(path, "output path");
    if (len && !data) throw ValidationError("Invalid output data");
#ifdef _WIN32
    const std::wstring dest = fs_path(path).wstring();
    if (dest.empty()) throw ValidationError("Invalid output path");
    SecretSecurity sec(secret);
    if (secret && !sec.prepared)
        throw ValidationError("cannot create private file security descriptor");
    auto create_new = [&](const std::wstring& target) -> HANDLE {
        return CreateFileW(target.c_str(), GENERIC_WRITE, 0, sec.get(), CREATE_NEW,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    };
    if (!overwrite) {
        HANDLE h = create_new(dest);
        if (h == INVALID_HANDLE_VALUE) {
            DWORD err = GetLastError();
            throw ValidationError("cannot create file: " + path + " (error " +
                                  std::to_string(err) + ")");
        }
        try {
            write_windows_handle(h, data, len, path);
        } catch (...) {
            DeleteFileW(dest.c_str());
            throw;
        }
        return;
    }
    std::wstring temp;
    HANDLE h = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 32; ++attempt) {
        temp = dest + L".tmp." + widen_ascii(random_suffix());
        h = create_new(temp);
        if (h != INVALID_HANDLE_VALUE) break;
        DWORD err = GetLastError();
        if (err != ERROR_FILE_EXISTS && err != ERROR_ALREADY_EXISTS)
            throw ValidationError("cannot create temporary file for " + path + " (error " +
                                  std::to_string(err) + ")");
    }
    if (h == INVALID_HANDLE_VALUE)
        throw ValidationError("cannot create temporary file for " + path);
    try {
        write_windows_handle(h, data, len, path);
    } catch (...) {
        DeleteFileW(temp.c_str());
        throw;
    }
    if (!MoveFileExW(temp.c_str(), dest.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DWORD err = GetLastError();
        DeleteFileW(temp.c_str());
        throw ValidationError("cannot replace file: " + path + " (error " +
                              std::to_string(err) + ")");
    }
#else
    const std::string dest = fs_path(path).string();
    auto open_new = [&](const std::string& target) -> int {
        return ::open(target.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
                      static_cast<mode_t>(secret ? 0600 : 0666));
    };
    auto write_fd = [&](int fd, const std::string& shown) {
        const uint8_t* p = static_cast<const uint8_t*>(data);
        size_t left = len;
        try {
            while (left > 0) {
                size_t chunk = std::min<size_t>(left, 1u << 20);
                ssize_t n = ::write(fd, p, chunk);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    throw ValidationError("cannot write file: " + shown + " (" +
                                          std::strerror(errno) + ")");
                }
                if (n == 0) throw ValidationError("cannot write file: " + shown);
                p += n;
                left -= static_cast<size_t>(n);
            }
            if (::fsync(fd) != 0 && errno != EINVAL)
                throw ValidationError("cannot flush file: " + shown + " (" +
                                      std::strerror(errno) + ")");
        } catch (...) {
            ::close(fd);
            throw;
        }
        if (::close(fd) != 0)
            throw ValidationError("cannot close file: " + shown + " (" +
                                  std::strerror(errno) + ")");
    };
    if (!overwrite) {
        int fd = open_new(dest);
        if (fd < 0)
            throw ValidationError("cannot create file: " + path + " (" +
                                  std::strerror(errno) + ")");
        try {
            write_fd(fd, path);
        } catch (...) {
            ::unlink(dest.c_str());
            throw;
        }
        return;
    }
    std::string temp;
    int fd = -1;
    for (int attempt = 0; attempt < 32; ++attempt) {
        temp = dest + ".tmp." + random_suffix();
        fd = open_new(temp);
        if (fd >= 0) break;
        if (errno != EEXIST)
            throw ValidationError("cannot create temporary file for " + path + " (" +
                                  std::strerror(errno) + ")");
    }
    if (fd < 0) throw ValidationError("cannot create temporary file for " + path);
    try {
        write_fd(fd, path);
    } catch (...) {
        ::unlink(temp.c_str());
        throw;
    }
    if (::rename(temp.c_str(), dest.c_str()) != 0) {
        int err = errno;
        ::unlink(temp.c_str());
        throw ValidationError("cannot replace file: " + path + " (" + std::strerror(err) + ")");
    }
    std::filesystem::path parent = fs_path(path).parent_path();
    std::string dir = parent.empty() ? "." : parent.string();
    int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        ::fsync(dfd);
        ::close(dfd);
    }
#endif
}

void write_output_text(const std::string& text, const std::optional<std::string>& out_path) {
    if (out_path) write_file_bytes(*out_path, text.data(), text.size());
    else std::cout << text << "\n";
}

void write_output_bytes(const Bytes& data, const std::optional<std::string>& out_path) {
    if (out_path) {
        write_file_bytes(*out_path, data.data(), data.size());
    } else {
        if (!data.empty())
            std::cout.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
        std::cout.flush();
    }
}

std::string trim_copy(std::string_view s) {
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\n' || s[a] == '\r' || s[a] == '\f' || s[a] == '\v')) ++a;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\n' || s[b - 1] == '\r' || s[b - 1] == '\f' || s[b - 1] == '\v')) --b;
    return std::string(s.substr(a, b - a));
}

std::string get_env(const std::string& name, bool required = true,
                    size_t limit = MAX_KEY_TEXT_BYTES) {
    if (name.empty() || name.find('=') != std::string::npos ||
        name.find('\0') != std::string::npos)
        throw ValidationError("Invalid environment variable name");
    const char* v = std::getenv(name.c_str());
    if (!v) {
        if (required) throw ValidationError("Environment variable '" + name + "' is not set");
        return {};
    }
    size_t n = std::strlen(v);
    check_text_limit(n, limit, "environment variable '" + name + "'");
    return std::string(v, n);
}

// Input source preserving whether it came from a literal string or bytes.
struct Source {
    bool is_bytes = false;
    Bytes bytes;
    std::string text;
};

Source read_source(const std::optional<std::string>& text, const std::optional<std::string>& file,
                   bool force_text) {
    if (text && file) throw ValidationError("Provide either positional text or --file, not both");
    if (file) {
        Source s;
        s.is_bytes = true;
        s.bytes = read_file_bytes(*file);
        return s;
    }
    if (text) {
        if (!force_text && text->find('\0') == std::string::npos && is_regular_file(*text)) {
            Source s;
            s.is_bytes = true;
            s.bytes = read_file_bytes(*text);
            return s;
        }
        check_text_limit(text->size(), MAX_INPUT_BYTES, "input");
        Source s;
        s.text = *text;
        return s;
    }
    Source s;
    s.text = read_stdin_all();
    return s;
}

// Python argparse accepts an optional positional `text` plus the --text flag
// (--text merely forces the positional to be treated literally).
std::optional<std::string> optional_positional_text(const std::vector<std::string>& positional) {
    if (positional.empty()) return std::nullopt;
    if (positional.size() > 1)
        throw ValidationError("unrecognized arguments: " + positional[1]);
    return positional[0];
}

std::string read_token_source(const std::optional<std::string>& text, const std::optional<std::string>& file,
                              bool force_text) {
    if (text && file) throw ValidationError("Provide either positional text or --file, not both");
    if (file) {
        std::string token = read_file_bytes_as_string(*file, MAX_TOKEN_INPUT_BYTES);
        check_text_limit(token.size(), MAX_TOKEN_INPUT_BYTES, "token");
        return token;
    }
    if (text) {
        if (!force_text && text->find('\0') == std::string::npos && is_regular_file(*text)) {
            std::string token = read_file_bytes_as_string(*text, MAX_TOKEN_INPUT_BYTES);
            check_text_limit(token.size(), MAX_TOKEN_INPUT_BYTES, "token");
            return token;
        }
        check_text_limit(text->size(), MAX_TOKEN_INPUT_BYTES, "token");
        return *text;
    }
    return read_stdin_all(MAX_TOKEN_INPUT_BYTES);
}

std::string load_text_arg(const std::optional<std::string>& value, const std::string& label) {
    if (!value) throw ValidationError("--" + label + " is required");
    if (value->find('\0') == std::string::npos && is_regular_file(*value))
        return trim_copy(read_file_bytes_as_string(*value, MAX_KEY_TEXT_BYTES));
    check_text_limit(value->size(), MAX_KEY_TEXT_BYTES, label);
    return trim_copy(*value);
}

std::string prompt_password(const std::string& prompt) {
    std::cerr << prompt << std::flush;
    std::string line;
#ifdef _WIN32
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    bool is_console = h != INVALID_HANDLE_VALUE && h != nullptr &&
                      GetConsoleMode(h, &mode) != 0;
    bool changed = false;
    if (is_console)
        changed = SetConsoleMode(h, mode & ~static_cast<DWORD>(ENABLE_ECHO_INPUT)) != 0;
    try {
        line = read_line_bounded(std::cin, MAX_PASSWORD_BYTES, "password");
    } catch (...) {
        if (changed) SetConsoleMode(h, mode);
        if (is_console) std::cerr << "\n";
        throw;
    }
    if (changed) SetConsoleMode(h, mode);
    if (is_console) std::cerr << "\n";
#else
    struct termios oldt{};
    bool is_tty = isatty(STDIN_FILENO) == 1 && tcgetattr(STDIN_FILENO, &oldt) == 0;
    bool changed = false;
    if (is_tty) {
        struct termios newt = oldt;
        newt.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        changed = tcsetattr(STDIN_FILENO, TCSANOW, &newt) == 0;
    }
    try {
        line = read_line_bounded(std::cin, MAX_PASSWORD_BYTES, "password");
    } catch (...) {
        if (changed) tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
        if (is_tty) std::cerr << "\n";
        throw;
    }
    if (changed) tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
    if (is_tty) std::cerr << "\n";
#endif
    return line;
}

/* ------------------------------------------------------------------ */
/* Common option specs                                                 */
/* ------------------------------------------------------------------ */

void add_input_specs(std::map<std::string, bool>& spec) {
    spec["file"] = true;
    spec["text"] = false;
}

void add_credential_specs(std::map<std::string, bool>& spec, bool allow_weak) {
    spec["password"] = true;
    spec["password-env"] = true;
    spec["prompt-password"] = false;
    spec["key"] = true;
    spec["key-file"] = true;
    spec["logn"] = true;
    spec["passes"] = true;
    spec["unsafe-low-cost"] = false;
    if (allow_weak) spec["allow-weak"] = false;
}

void add_password_specs(std::map<std::string, bool>& spec) {
    spec["password"] = true;
    spec["password-env"] = true;
    spec["prompt-password"] = false;
    spec["kdf"] = true;
    spec["scrypt-logn"] = true;
    spec["logn"] = true;
    spec["passes"] = true;
    spec["unsafe-low-cost"] = false;
}

std::optional<std::string> resolve_password(const Parsed& p) {
    if (p.has("password")) {
        auto pw = p.get("password");
        if (pw) check_text_limit(pw->size(), MAX_PASSWORD_BYTES, "password");
        return pw;
    }
    if (auto env = p.get("password-env"); env && !env->empty())
        return get_env(*env, true, MAX_PASSWORD_BYTES);
    if (p.has("prompt-password")) return prompt_password("Password: ");
    return std::nullopt;
}

std::optional<std::string> resolve_key_arg(const Parsed& p) {
    if (p.has("key")) {
        auto k = p.get("key");
        if (k) check_text_limit(k->size(), MAX_KEY_TEXT_BYTES, "key");
        return k;
    }
    if (auto kf = p.get("key-file")) {
        check_path(*kf, "key file path");
        return trim_copy(read_file_bytes_as_string(*kf, MAX_KEY_TEXT_BYTES));
    }
    return std::nullopt;
}

std::string valid_kdf(const std::string& value) {
    if (value != "auto" && value != "scrypt" && value != "sinha")
        throw ValidationError("invalid choice: '" + value + "' (choose from 'auto', 'scrypt', 'sinha')");
    return value;
}

/* ------------------------------------------------------------------ */
/* Basic commands                                                      */
/* ------------------------------------------------------------------ */

int cmd_keygen(const std::vector<std::string>& argv) {
    auto p = parse_cli(argv, {{"group", true}});
    int group = p.has("group") ? parse_int(p.require("group"), "group") : 11;
    std::cout << encoding::generate_key(group) << "\n";
    return 0;
}

int cmd_passphrase(const std::vector<std::string>& argv) {
    auto p = parse_cli(argv, {{"bits", true}, {"per-word", true}});
    int bits = p.has("bits") ? parse_int(p.require("bits"), "bits") : 128;
    int per = p.has("per-word") ? parse_int(p.require("per-word"), "per-word") : 3;
    std::cout << kdf::generate_passphrase(bits, per) << "\n";
    return 0;
}

int cmd_encrypt(const std::vector<std::string>& argv) {
    std::map<std::string, bool> spec = {{"out", true}, {"group", true}};
    add_input_specs(spec);
    add_credential_specs(spec, true);
    std::vector<std::string> positional;
    auto p = parse_cli_with_positionals(argv, spec, positional);
    auto text = optional_positional_text(positional);
    auto src = read_source(text, p.get("file"), p.has("text"));
    auto password = resolve_password(p);
    auto key = resolve_key_arg(p);
    cipher::Config cfg;
    cfg.password = password;
    cfg.key = key;
    cfg.logn = p.has("logn") ? parse_int(p.require("logn"), "logn") : kdf::MIN_LOGN;
    cfg.passes = p.has("passes") ? parse_int(p.require("passes"), "passes") : 1;
    cfg.group = p.has("group") ? parse_int(p.require("group"), "group") : 8;
    cfg.allow_weak = p.has("allow-weak");
    cfg.unsafe_low_cost = p.has("unsafe-low-cost");
    std::string token = src.is_bytes ? cipher::encrypt(src.bytes, cfg)
                                     : cipher::encrypt(std::string_view(src.text), cfg);
    write_output_text(token, p.get("out"));
    return 0;
}

int cmd_decrypt(const std::vector<std::string>& argv) {
    std::map<std::string, bool> spec = {{"out", true}, {"bytes", false}};
    add_input_specs(spec);
    add_credential_specs(spec, false);
    std::vector<std::string> positional;
    auto p = parse_cli_with_positionals(argv, spec, positional);
    auto text = optional_positional_text(positional);
    std::string token = read_token_source(text, p.get("file"), p.has("text"));
    auto password = resolve_password(p);
    auto key = resolve_key_arg(p);
    cipher::Config cfg;
    cfg.password = password;
    cfg.key = key;
    cfg.logn = p.has("logn") ? parse_int(p.require("logn"), "logn") : kdf::MIN_LOGN;
    cfg.passes = p.has("passes") ? parse_int(p.require("passes"), "passes") : 1;
    cfg.unsafe_low_cost = p.has("unsafe-low-cost");
    if (p.has("bytes")) {
        Bytes plain = cipher::decrypt(token, cfg);
        write_output_bytes(plain, p.get("out"));
    } else {
        std::string plain = cipher::decrypt_string(token, cfg);
        write_output_text(plain, p.get("out"));
    }
    return 0;
}

int cmd_hash(const std::vector<std::string>& argv) {
    std::map<std::string, bool> spec = {{"letters", true}, {"group", true}, {"no-normalize", false}};
    add_input_specs(spec);
    std::vector<std::string> positional;
    auto p = parse_cli_with_positionals(argv, spec, positional);
    auto text = optional_positional_text(positional);
    auto src = read_source(text, p.get("file"), p.has("text"));
    int letters = p.has("letters") ? parse_int(p.require("letters"), "letters") : 43;
    int group = p.has("group") ? parse_int(p.require("group"), "group") : 0;
    bool norm = !p.has("no-normalize");
    std::string h = src.is_bytes ? hashing::sinha_hash(src.bytes, letters, group, norm)
                                 : hashing::sinha_hash(std::string_view(src.text), letters, group, norm);
    std::cout << h << "\n";
    return 0;
}

int cmd_hash_file(const std::vector<std::string>& argv) {
    // hash-file takes exactly one positional path.
    std::vector<std::string> positional;
    std::map<std::string, bool> spec = {{"letters", true}, {"group", true}, {"no-normalize", false}};
    auto p = parse_cli_with_positionals(argv, spec, positional);
    if (positional.size() != 1) throw ValidationError("hash-file requires a file path");
    Bytes data = read_file_bytes(positional[0]);
    int letters = p.has("letters") ? parse_int(p.require("letters"), "letters") : 43;
    int group = p.has("group") ? parse_int(p.require("group"), "group") : 0;
    bool norm = !p.has("no-normalize");
    std::cout << hashing::sinha_hash(data, letters, group, norm) << "\n";
    return 0;
}

int cmd_hash_verify(const std::vector<std::string>& argv) {
    std::vector<std::string> positional;
    std::map<std::string, bool> spec = {{"letters", true}, {"no-normalize", false}};
    add_input_specs(spec);
    auto p = parse_cli_with_positionals(argv, spec, positional);
    if (positional.empty()) throw ValidationError("expected_hash is required");
    std::string expected = positional[0];
    if (positional.size() > 2) throw ValidationError("unrecognized arguments: " + positional[2]);
    std::optional<std::string> text;
    if (positional.size() == 2) text = positional[1];
    // Remove all whitespace from expected.
    std::string clean;
    {
        auto cps = util::utf8_decode(expected, true);
        for (uint32_t cp : cps) {
            if (cp == ' ' || cp == '\t' || cp == '\n' || cp == '\r' || cp == '\f' || cp == '\v') continue;
            if (encoding::is_space(cp)) continue;
            clean += util::utf8_encode(cp);
        }
    }
    auto src = read_source(text, p.get("file"), p.has("text"));
    int letters = 0;
    if (p.has("letters")) letters = parse_int(p.require("letters"), "letters");
    else {
        auto clean_cps = util::utf8_decode(clean, true);
        if (clean_cps.size() > static_cast<size_t>(std::numeric_limits<int>::max()))
            throw ValidationError("expected hash is too long");
        letters = static_cast<int>(clean_cps.size());
        if (letters == 0) letters = 43;
    }
    bool norm = !p.has("no-normalize");
    std::string computed = src.is_bytes ? hashing::sinha_hash(src.bytes, letters, 0, norm)
                                        : hashing::sinha_hash(std::string_view(src.text), letters, 0, norm);
    bool ok = !clean.empty() && core::constant_time_equal_str(computed, clean);
    std::cout << (ok ? "True" : "False") << "\n";
    return ok ? 0 : 1;
}

int cmd_fingerprint(const std::vector<std::string>& argv) {
    std::map<std::string, bool> spec = {{"letters", true}};
    add_input_specs(spec);
    std::vector<std::string> positional;
    auto p = parse_cli_with_positionals(argv, spec, positional);
    auto text = optional_positional_text(positional);
    auto src = read_source(text, p.get("file"), p.has("text"));
    int letters = p.has("letters") ? parse_int(p.require("letters"), "letters") : 8;
    std::string out = src.is_bytes ? hashing::fingerprint(src.bytes, letters)
                                   : hashing::fingerprint(std::string_view(src.text), letters);
    std::cout << out << "\n";
    return 0;
}

int cmd_mac(const std::vector<std::string>& argv) {
    std::vector<std::string> positional;
    std::map<std::string, bool> spec = {{"letters", true}};
    add_input_specs(spec);
    auto p = parse_cli_with_positionals(argv, spec, positional);
    if (positional.empty()) throw ValidationError("key is required");
    if (positional.size() > 2) throw ValidationError("unrecognized arguments: " + positional[2]);
    std::string key = positional[0];
    std::optional<std::string> text;
    if (positional.size() == 2) text = positional[1];
    auto src = read_source(text, p.get("file"), p.has("text"));
    int letters = p.has("letters") ? parse_int(p.require("letters"), "letters") : 22;
    std::string tag = src.is_bytes
                          ? hashing::sinha_mac(std::string_view(key), src.bytes, letters)
                          : hashing::sinha_mac(std::string_view(key),
                                               std::string_view(src.text), letters);
    std::cout << tag << "\n";
    return 0;
}

int cmd_mac_verify(const std::vector<std::string>& argv) {
    std::vector<std::string> positional;
    std::map<std::string, bool> spec = {{"letters", true}};
    add_input_specs(spec);
    auto p = parse_cli_with_positionals(argv, spec, positional);
    if (positional.size() < 2) throw ValidationError("key and tag are required");
    if (positional.size() > 3) throw ValidationError("unrecognized arguments: " + positional[3]);
    std::string key = positional[0];
    std::string tag = positional[1];
    std::optional<std::string> text;
    if (positional.size() == 3) text = positional[2];
    auto src = read_source(text, p.get("file"), p.has("text"));
    int letters = p.has("letters") ? parse_int(p.require("letters"), "letters") : 22;
    bool ok = src.is_bytes
                  ? hashing::mac_verify(Bytes(key.begin(), key.end()),
                                        src.bytes, tag, letters)
                  : hashing::mac_verify(std::string_view(key),
                                        std::string_view(src.text), tag, letters);
    std::cout << (ok ? "True" : "False") << "\n";
    return ok ? 0 : 1;
}

/* ------------------------------------------------------------------ */
/* Rolling hash, check, password, KDF                                  */
/* ------------------------------------------------------------------ */

int cmd_roll(const std::vector<std::string>& argv) {
    // Split at the roll subcommand ("hash" | "bucket" | "find") keeping leading --seed.
    std::optional<std::string> seed;
    size_t i = 0;
    while (i < argv.size()) {
        if (argv[i] == "--seed") {
            if (i + 1 >= argv.size()) throw ValidationError("argument --seed: expected one argument");
            seed = argv[i + 1];
            i += 2;
        } else if (argv[i].rfind("--seed=", 0) == 0) {
            seed = argv[i].substr(7);
            ++i;
        } else {
            break;
        }
    }
    if (i >= argv.size()) throw ValidationError("roll requires a subcommand: hash, bucket or find");
    std::string sub = argv[i];
    std::vector<std::string> rest(argv.begin() + static_cast<std::ptrdiff_t>(i + 1), argv.end());

    std::optional<hashing::SinhaRoll> roll;
    if (seed) roll.emplace(std::string_view(*seed), true);
    else roll.emplace();

    if (sub == "hash") {
        std::map<std::string, bool> spec = {{"letters", true}};
        add_input_specs(spec);
        std::vector<std::string> positional;
        auto p = parse_cli_with_positionals(rest, spec, positional);
        auto text = optional_positional_text(positional);
        auto src = read_source(text, p.get("file"), p.has("text"));
        std::cout << (src.is_bytes ? roll->hash(src.bytes) : roll->hash(std::string_view(src.text))) << "\n";
        return 0;
    }
    if (sub == "bucket") {
        std::map<std::string, bool> spec = {{"buckets", true}};
        add_input_specs(spec);
        std::vector<std::string> positional;
        auto p = parse_cli_with_positionals(rest, spec, positional);
        if (!p.has("buckets")) throw ValidationError("--buckets is required");
        int buckets = parse_int(p.require("buckets"), "buckets");
        auto text = optional_positional_text(positional);
        auto src = read_source(text, p.get("file"), p.has("text"));
        int bucket = src.is_bytes ? roll->bucket(src.bytes, buckets)
                                  : roll->bucket(std::string_view(src.text), buckets);
        std::cout << bucket << "\n";
        return 0;
    }
    if (sub == "find") {
        std::vector<std::string> positional;
        auto p = parse_cli_with_positionals(rest, {}, positional);
        if (positional.size() != 2) throw ValidationError("find requires text and pattern");
        auto positions = roll->find_all(positional[0], positional[1]);
        std::cout << "[";
        for (size_t k = 0; k < positions.size(); ++k) {
            if (k) std::cout << ", ";
            std::cout << positions[k];
        }
        std::cout << "]\n";
        return 0;
    }
    throw ValidationError("unknown roll subcommand: " + sub);
}

int cmd_check(const std::vector<std::string>& argv) {
    if (argv.empty()) throw ValidationError("check requires a subcommand: encode, verify or correct");
    std::string sub = argv[0];
    std::vector<std::string> rest(argv.begin() + 1, argv.end());
    std::vector<std::string> positional;
    parse_cli_with_positionals(rest, {}, positional);
    if (positional.size() != 1) throw ValidationError("text is required");
    const std::string& text = positional[0];
    if (sub == "encode") {
        std::cout << encoding::with_check(text) << "\n";
        return 0;
    }
    if (sub == "verify") {
        bool ok = encoding::verify_check(text);
        std::cout << (ok ? "True" : "False") << "\n";
        return ok ? 0 : 1;
    }
    if (sub == "correct") {
        auto [fixed, status] = encoding::correct_check(text);
        std::cout << fixed << " [" << status << "]\n";
        return status == "uncorrectable" ? 1 : 0;
    }
    throw ValidationError("unknown check subcommand: " + sub);
}

int cmd_password(const std::vector<std::string>& argv) {
    // Python CLI shape: `sinha password check PASSWORD`; also accept the
    // shorthand `sinha password PASSWORD`.
    std::vector<std::string> rest = argv;
    if (!rest.empty() && rest[0] == "check") rest.erase(rest.begin());
    std::vector<std::string> positional;
    parse_cli_with_positionals(rest, {}, positional);
    if (positional.size() != 1) throw ValidationError("password is required");
    double bits = kdf::estimate_entropy(positional[0]);
    std::string offline = kdf::crack_time(bits, 1e10);
    std::string online = kdf::crack_time(bits, 100.0);
    std::ostringstream out;
    out << "entropy: " << std::fixed << std::setprecision(1) << bits
        << " bits | offline(1e10/s): " << offline << " | online(100/s): " << online;
    std::cout << out.str() << "\n";
    return 0;
}

int cmd_kdf(const std::vector<std::string>& argv) {
    if (argv.empty()) throw ValidationError("kdf requires a subcommand: calibrate or derive");
    const std::string& sub = argv[0];
    std::vector<std::string> rest(argv.begin() + 1, argv.end());
    if (sub == "calibrate") {
        auto p = parse_cli(rest, {{"seconds", true}});
        double seconds = p.has("seconds") ? parse_double(p.require("seconds"), "seconds") : 2.0;
        auto [logn, passes] = kdf::calibrate(seconds);
        std::cout << "logn=" << logn << " passes=" << passes << "\n";
        return 0;
    }
    if (sub == "derive") {
        std::vector<std::string> positional;
        auto p = parse_cli_with_positionals(rest, {{"logn", true}, {"passes", true}}, positional);
        if (positional.size() != 2) throw ValidationError("derive requires password and salt");
        int logn = p.has("logn") ? parse_int(p.require("logn"), "logn") : 10;
        int passes = p.has("passes") ? parse_int(p.require("passes"), "passes") : 1;
        Bytes pw(positional[0].begin(), positional[0].end());
        Bytes salt(positional[1].begin(), positional[1].end());
        Bytes key = kdf::derive_key(pw, salt, logn, passes);
        static const char* HEX = "0123456789abcdef";
        std::string hex;
        hex.reserve(key.size() * 2);
        for (uint8_t b : key) {
            hex.push_back(HEX[b >> 4]);
            hex.push_back(HEX[b & 15]);
        }
        std::cout << hex << "\n";
        return 0;
    }
    throw ValidationError("unknown kdf subcommand: " + sub);
}

/* ------------------------------------------------------------------ */
/* RSA commands                                                        */
/* ------------------------------------------------------------------ */

std::optional<std::string> resolve_prompt_confirm(const std::optional<std::string>& password,
                                                  bool confirm) {
    if (!confirm || !password) return password;
    std::string again = prompt_password("Confirm password: ");
    if (*password != again) throw ValidationError("Passwords do not match");
    return password;
}

int cmd_rsa(const std::vector<std::string>& argv) {
    if (argv.empty()) throw ValidationError("rsa requires a subcommand");
    const std::string& sub = argv[0];
    std::vector<std::string> rest(argv.begin() + 1, argv.end());

    if (sub == "keygen") {
        std::map<std::string, bool> spec = {{"bits", true}, {"unsafe-small", false},
                                            {"pub-out", true}, {"priv-out", true},
                                            {"group", true}, {"allow-weak", false}, {"force", false}};
        add_password_specs(spec);
        auto p = parse_cli(rest, spec);
        std::string pub_out = p.require("pub-out");
        std::string priv_out = p.require("priv-out");
        auto ensure_writable = [&](const std::string& path) {
            check_path(path, "output path");
            std::error_code ec;
            if (std::filesystem::exists(fs_path(path), ec) && !p.has("force"))
                throw ValidationError(path + " already exists (use --force to overwrite)");
        };
        ensure_writable(pub_out);
        ensure_writable(priv_out);
        if (fs_path(pub_out) == fs_path(priv_out))
            throw ValidationError("public and private key output paths must differ");
        auto password = resolve_password(p);
        if (p.has("prompt-password") && !p.has("password") && !p.has("password-env"))
            password = resolve_prompt_confirm(password, true);
        int bits = p.has("bits") ? parse_int(p.require("bits"), "bits") : rsa::MIN_BITS;
        int group = p.has("group") ? parse_int(p.require("group"), "group") : 8;
        auto [pub, prv] = rsa::generate_keypair(bits, p.has("unsafe-small"));
        std::string pub_text = rsa::export_public(pub, group);
        rsa::ExportPrivateConfig cfg;
        cfg.group = group;
        cfg.kdf = valid_kdf(p.get_or("kdf", "auto"));
        cfg.scrypt_logn = p.has("scrypt-logn") ? parse_int(p.require("scrypt-logn"), "scrypt-logn") : 17;
        cfg.logn = p.has("logn") ? parse_int(p.require("logn"), "logn") : kdf::MIN_LOGN;
        cfg.passes = p.has("passes") ? parse_int(p.require("passes"), "passes") : 1;
        cfg.allow_weak = p.has("allow-weak");
        cfg.unsafe_low_cost = p.has("unsafe-low-cost");
        if (password && cfg.kdf == "sinha")
            std::cerr << "sealing private key with Sinha ROMix (logn=" << cfg.logn
                      << ", passes=" << cfg.passes << ")..." << std::endl;
        std::string priv_text = rsa::export_private(prv, password, cfg);

        auto write_key = [&](const std::string& path, const std::string& text, bool secret) {
            std::string body = text + "\n";
            write_file_bytes(path, body.data(), body.size(), secret, p.has("force"));
        };
        write_key(pub_out, pub_text, false);
        write_key(priv_out, priv_text, true);
        if (!password)
            std::cerr << "warning: private key stored UNENCRYPTED (use -p / --prompt-password)" << std::endl;
        std::cout << "public key  -> " << pub_out << "\n";
        std::cout << "private key -> " << priv_out << "\n";
        std::cout << "fingerprint : " << rsa::key_fingerprint(pub) << "\n";
        return 0;
    }

    if (sub == "fingerprint") {
        auto p = parse_cli(rest, {{"pub", true}, {"letters", true}, {"group", true}});
        auto pub = rsa::import_public(load_text_arg(p.get("pub"), "pub"));
        int letters = p.has("letters") ? parse_int(p.require("letters"), "letters") : 16;
        int group = p.has("group") ? parse_int(p.require("group"), "group") : 4;
        std::cout << rsa::key_fingerprint(pub, letters, group) << "\n";
        return 0;
    }

    if (sub == "encrypt") {
        std::map<std::string, bool> spec = {{"pub", true}, {"out", true}, {"group", true}};
        add_input_specs(spec);
        std::vector<std::string> positional;
        auto p = parse_cli_with_positionals(rest, spec, positional);
        auto pub = rsa::import_public(load_text_arg(p.get("pub"), "pub"));
        auto text = optional_positional_text(positional);
        auto src = read_source(text, p.get("file"), p.has("text"));
        int group = p.has("group") ? parse_int(p.require("group"), "group") : 8;
        std::string token = src.is_bytes ? rsa::encrypt_pk(src.bytes, pub, group)
                                         : rsa::encrypt_pk(std::string_view(src.text), pub, group);
        write_output_text(token, p.get("out"));
        return 0;
    }

    if (sub == "decrypt" || sub == "sign") {
        std::map<std::string, bool> spec = {{"priv", true}, {"out", true}};
        if (sub == "decrypt") spec["bytes"] = false;
        else spec["group"] = true;
        add_input_specs(spec);
        add_password_specs(spec);
        std::vector<std::string> positional;
        auto p = parse_cli_with_positionals(rest, spec, positional);
        auto text = optional_positional_text(positional);
        rsa::ImportPrivateConfig icfg;
        icfg.kdf = valid_kdf(p.get_or("kdf", "auto"));
        icfg.logn = p.has("logn") ? parse_int(p.require("logn"), "logn") : kdf::MIN_LOGN;
        icfg.passes = p.has("passes") ? parse_int(p.require("passes"), "passes") : 1;
        icfg.unsafe_low_cost = p.has("unsafe-low-cost");
        auto prv = rsa::import_private(load_text_arg(p.get("priv"), "priv"), resolve_password(p), icfg);
        if (sub == "decrypt") {
            std::string token = read_token_source(text, p.get("file"), p.has("text"));
            if (p.has("bytes")) {
                Bytes plain = rsa::decrypt_pk(token, prv);
                write_output_bytes(plain, p.get("out"));
            } else {
                write_output_text(rsa::decrypt_pk_string(token, prv), p.get("out"));
            }
        } else {
            auto src = read_source(text, p.get("file"), p.has("text"));
            int group = p.has("group") ? parse_int(p.require("group"), "group") : 8;
            std::string sig = src.is_bytes ? rsa::sign(src.bytes, prv, group)
                                           : rsa::sign(std::string_view(src.text), prv, group);
            write_output_text(sig, p.get("out"));
        }
        return 0;
    }

    if (sub == "verify") {
        std::map<std::string, bool> spec = {{"pub", true}, {"sig", true}};
        add_input_specs(spec);
        std::vector<std::string> positional;
        auto p = parse_cli_with_positionals(rest, spec, positional);
        auto pub = rsa::import_public(load_text_arg(p.get("pub"), "pub"));
        std::string sig = load_text_arg(p.get("sig"), "sig");
        auto text = optional_positional_text(positional);
        auto src = read_source(text, p.get("file"), p.has("text"));
        bool ok = src.is_bytes ? rsa::verify(src.bytes, sig, pub)
                               : rsa::verify(std::string_view(src.text), sig, pub);
        std::cout << (ok ? "True" : "False") << "\n";
        return ok ? 0 : 1;
    }
    throw ValidationError("unknown rsa subcommand: " + sub);
}

/* ------------------------------------------------------------------ */
/* Pretty JSON + safe terminal output                                  */
/* ------------------------------------------------------------------ */

std::string json_escape_string(const std::string& s) {
    std::string out = "\"";
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    static const char* HEX = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(HEX[c >> 4]);
                    out.push_back(HEX[c & 15]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out += "\"";
    return out;
}

std::string format_double(double d) {
    if (!std::isfinite(d)) throw ValidationError("cannot serialize non-finite JSON number");
    char buf[64];
    auto res = std::to_chars(buf, buf + sizeof(buf), d);
    std::string s;
    if (res.ec == std::errc()) {
        s.assign(buf, res.ptr);
    } else {
        int n = std::snprintf(buf, sizeof(buf), "%.17g", d);
        if (n <= 0 || static_cast<size_t>(n) >= sizeof(buf))
            throw ValidationError("cannot format JSON number");
        s.assign(buf, static_cast<size_t>(n));
    }
    if (s.find('.') == std::string::npos && s.find('e') == std::string::npos &&
        s.find('E') == std::string::npos)
        s += ".0";
    return s;
}

std::string json_pretty_impl(const jwt::Json& value, int depth) {
    constexpr int MAX_JSON_PRETTY_DEPTH = 512;
    if (depth < 0 || depth > MAX_JSON_PRETTY_DEPTH)
        throw ValidationError("JSON nesting is too deep");
    const std::string pad(static_cast<size_t>(depth * 2), ' ');
    const std::string child_pad(static_cast<size_t>((depth + 1) * 2), ' ');
    switch (value.type()) {
        case jwt::Json::Type::Null: return "null";
        case jwt::Json::Type::Bool: return value.as_bool() ? "true" : "false";
        case jwt::Json::Type::Int: {
            int64_t v = 0;
            value.try_as_int64(v);
            return std::to_string(v);
        }
        case jwt::Json::Type::BigInt: return value.bigint_digits();
        case jwt::Json::Type::Double: return format_double(value.as_double());
        case jwt::Json::Type::String: return json_escape_string(value.as_string());
        case jwt::Json::Type::Array: {
            if (value.empty()) return "[]";
            std::string out = "[\n";
            for (size_t i = 0; i < value.items().size(); ++i) {
                out += child_pad + json_pretty_impl(value.items()[i], depth + 1);
                if (i + 1 < value.items().size()) out += ",";
                out += "\n";
            }
            out += pad + "]";
            return out;
        }
        case jwt::Json::Type::Object: {
            if (value.keys().empty()) return "{}";
            std::string out = "{\n";
            const auto& keys = value.keys();
            const auto& vals = value.values();
            for (size_t i = 0; i < keys.size(); ++i) {
                out += child_pad + json_escape_string(keys[i]) + ": " +
                       json_pretty_impl(vals[i], depth + 1);
                if (i + 1 < keys.size()) out += ",";
                out += "\n";
            }
            out += pad + "}";
            return out;
        }
    }
    return "null";
}

std::string safe_text(const std::string& text) {
    auto cps = util::utf8_decode(text, true);
    std::string out;
    out.reserve(text.size());
    auto hex4 = [&](uint32_t cp, int width) {
        static const char* HEX = "0123456789abcdef";
        for (int shift = (width - 1) * 4; shift >= 0; shift -= 4)
            out.push_back(HEX[(cp >> shift) & 15]);
    };
    for (uint32_t cp : cps) {
        bool keep = (cp == '\n' || cp == 0x200C || cp == 0x200D);
        bool printable = keep;
        if (!keep) {
            if (cp < 0x20 || (cp >= 0x7F && cp < 0xA0)) printable = false;
            else if (cp == 0xAD) printable = false;
            else if (cp >= 0x200B && cp <= 0x200F) printable = false;
            else if (cp >= 0x202A && cp <= 0x202E) printable = false;
            else if (cp >= 0x2060 && cp <= 0x206F) printable = false;
            else if (cp == 0xFEFF || (cp >= 0xFFF9 && cp <= 0xFFFB)) printable = false;
            else if (cp >= 0xE0000 && cp <= 0xE007F) printable = false;
            else if (cp >= 0xD800 && cp <= 0xDFFF) printable = false;
            else printable = true;
        }
        if (printable) {
            out += util::utf8_encode(cp);
        } else {
            out += "\\u";
            if (cp <= 0xFFFF) hex4(cp, 4);
            else {
                // Escape as \U00000000 exactly like the Python CLI.
                out.pop_back();
                out.pop_back();
                out += "\\U";
                hex4(cp, 8);
            }
        }
    }
    return out;
}

/* ------------------------------------------------------------------ */
/* Sinhala-JWT CLI                                                     */
/* ------------------------------------------------------------------ */

void add_jwt_key_opts(std::map<std::string, bool>& spec, const std::string& prefix) {
    spec[prefix + "key-file"] = true;
    spec[prefix + "key-env"] = true;
    if (prefix.empty()) spec["key-stdin"] = false;
    spec[prefix + "key"] = true;
}

std::string read_key_file_jwt(const std::string& path) {
    if (path.find('\0') != std::string::npos) throw JWTError("invalid key file path");
#ifndef _WIN32
    struct stat st{};
    if (::stat(path.c_str(), &st) == 0 && (st.st_mode & (S_IRWXG | S_IRWXO))) {
        std::cerr << "warning: key file " << path
                  << " is accessible by other users; run: chmod 600 " << path << std::endl;
    }
#endif
    return trim_copy(read_file_bytes_as_string(path, MAX_KEY_TEXT_BYTES));
}

std::optional<std::string> jwt_key_text(const Parsed& p, const std::string& prefix, bool quiet) {
    const std::string label = prefix.empty() ? "" : (prefix.back() == '-' ? prefix.substr(0, prefix.size() - 1) : prefix);
    std::optional<std::string> text;
    if (p.has(prefix + "key-file")) {
        text = read_key_file_jwt(*p.get(prefix + "key-file"));
    } else if (p.has(prefix + "key-env")) {
        auto var = p.get(prefix + "key-env");
        if (!var) throw JWTError("no environment variable given");
        text = get_env(*var, true, MAX_KEY_TEXT_BYTES);
    } else if (prefix.empty() && p.has("key-stdin")) {
        text = trim_copy(read_line_bounded(std::cin, MAX_KEY_TEXT_BYTES, "key"));
    } else if (p.has(prefix + "key")) {
        text = p.get(prefix + "key");
        if (text) check_text_limit(text->size(), MAX_KEY_TEXT_BYTES, "key");
        if (!quiet)
            std::cerr << "warning: -k/--key exposes the key in the process list and shell history; prefer --key-file" << std::endl;
    } else if (prefix.empty()) {
        const char* env = std::getenv("SINHA_JWT_KEY");
        if (env) {
            size_t n = std::strlen(env);
            check_text_limit(n, MAX_KEY_TEXT_BYTES, "SINHA_JWT_KEY");
            text = std::string(env, n);
        }
    }
    if (!text || text->empty()) {
        std::string lbl = label.empty() ? "" : (label + " ");
        throw JWTError("no " + lbl + "key given: use --key-file, --key-env, --key-stdin (or SINHA_JWT_KEY)");
    }
    return text;
}

jwt::SinhaKey resolve_jwt_key(const Parsed& p, const std::string& prefix, bool quiet) {
    return jwt::SinhaKey::from_sinha_key(*jwt_key_text(p, prefix, quiet));
}

bool has_any_key_flag(const Parsed& p, const std::string& prefix) {
    return p.has(prefix + "key-file") || p.has(prefix + "key-env") || p.has(prefix + "key");
}

jwt::Json read_claims_arg(const Parsed& p) {
    std::string raw;
    if (p.has("claims-file")) {
        raw = read_file_bytes_as_string(*p.get("claims-file"), MAX_JSON_INPUT_BYTES);
    } else if (auto c = p.get("claims"); c && *c == "-") {
        raw = read_stdin_all(MAX_JSON_INPUT_BYTES);
    } else {
        raw = p.get_or("claims", "{}");
        check_text_limit(raw.size(), MAX_JSON_INPUT_BYTES, "claims");
    }
    try {
        jwt::Json value = jwt::json_parse(raw);
        if (!value.is_object()) throw JWTError("claims must be a JSON object");
        return value;
    } catch (const JWTError&) {
        throw;
    } catch (const std::exception& e) {
        throw JWTError(std::string("claims are not valid JSON: ") + e.what());
    }
}

std::string read_token_arg(const Parsed&, const std::vector<std::string>& positional) {
    if (positional.size() != 1) throw ValidationError("token is required");
    const std::string& token = positional[0];
    if (token == "-") {
        std::string line = read_line_bounded(std::cin, MAX_TOKEN_INPUT_BYTES, "token");
        return trim_copy(line);
    }
    check_text_limit(token.size(), MAX_TOKEN_INPUT_BYTES, "token");
    return token;
}

jwt::Duration jwt_duration(const std::optional<std::string>& text, const std::string& name) {
    if (!text) throw ValidationError("--" + name + " is required");
    try {
        return jwt::parse_duration(*text);
    } catch (const std::exception& e) {
        throw ValidationError("invalid " + name + " " + *text + ": " + e.what());
    }
}

int cmd_jwt(const std::vector<std::string>& argv) {
    if (argv.empty()) throw ValidationError("jwt requires a subcommand");
    const std::string& sub = argv[0];
    std::vector<std::string> rest(argv.begin() + 1, argv.end());

    if (sub == "keygen") {
        auto p = parse_cli(rest, {{"group", true}, {"out", true}});
        int group = p.has("group") ? parse_int(p.require("group"), "group") : 11;
        std::string text = encoding::generate_key(group);
        if (auto out = p.get("out")) {
            check_path(*out, "output path");
            std::error_code ec;
            if (std::filesystem::exists(fs_path(*out), ec)) throw JWTError(*out + " already exists");
            std::string body = text + "\n";
            write_file_bytes(*out, body.data(), body.size(), true, false);
            auto key = jwt::SinhaKey::from_sinha_key(text);
            std::cerr << "key written to " << *out << " (mode 0600); fingerprint "
                      << key.fingerprint() << std::endl;
        } else {
            std::cout << text << "\n";
        }
        return 0;
    }

    if (sub == "keyinfo") {
        std::map<std::string, bool> spec = {{"quiet", false}};
        add_jwt_key_opts(spec, "");
        auto p = parse_cli(rest, spec);
        auto key = resolve_jwt_key(p, "", p.has("quiet"));
        jwt::Json out = jwt::Json::object();
        out.set("fingerprint", jwt::Json::string(key.fingerprint()));
        out.set("bits", jwt::Json::integer(256));
        out.set("note", jwt::Json::string("fingerprint is safe to share; the key is not"));
        std::cout << safe_text(json_pretty_impl(out, 0)) << "\n";
        return 0;
    }

    if (sub == "encode" || sub == "sign" || sub == "encrypt") {
        std::map<std::string, bool> spec = {
            {"claims", true}, {"claims-file", true}, {"mode", true}, {"exp", true},
            {"no-exp", false}, {"nbf", true}, {"iss", true}, {"aud", true},
            {"sub", true}, {"jti", false}, {"alg", true}, {"ascii", false},
            {"quiet", false},
        };
        add_jwt_key_opts(spec, "");
        add_jwt_key_opts(spec, "enc-");
        auto p = parse_cli(rest, spec);
        bool quiet = p.has("quiet");
        auto key = resolve_jwt_key(p, "", quiet);
        std::optional<jwt::KeySource> enc_key;
        if (has_any_key_flag(p, "enc-")) enc_key = jwt::KeySource(resolve_jwt_key(p, "enc-", quiet));
        jwt::Json claims = read_claims_arg(p);
        jwt::EncodeOptions o;
        if (sub == "sign") o.mode = "sign";
        else if (sub == "encrypt") o.mode = "encrypt";
        else o.mode = p.get_or("mode", "sign");
        if (o.mode != "sign" && o.mode != "encrypt" && o.mode != "nested")
            throw ValidationError("invalid choice: '" + o.mode + "' (choose from 'sign', 'encrypt', 'nested')");
        o.encryption_key = enc_key;
        if (p.has("no-exp")) o.expires_in = std::nullopt;
        else o.expires_in = jwt_duration(p.get_or("exp", "1h"), "exp");
        if (auto nbf = p.get("nbf")) o.not_before = jwt_duration(nbf, "nbf");
        if (auto iss = p.get("iss")) o.issuer = *iss;
        if (auto aud = p.get("aud")) o.audience = jwt::audience_of(*aud);
        if (auto s = p.get("sub")) o.subject = *s;
        o.jti = p.has("jti") ? jwt::JtiOption::generate() : jwt::JtiOption::off();
        o.alg = p.get_or("alg", "SMAC144");
        if (o.alg != "SMAC144" && o.alg != "SMAC240")
            throw ValidationError("invalid choice: '" + o.alg + "' (choose from 'SMAC144', 'SMAC240')");
        o.encoding = p.has("ascii") ? "b64" : "sinhala";
        std::string token = jwt::encode(claims, jwt::KeySource(key), o);
        std::cout << token << "\n";
        return 0;
    }

    if (sub == "decode" || sub == "verify" || sub == "decrypt") {
        std::map<std::string, bool> spec = {
            {"iss", true}, {"aud", true}, {"sub", true}, {"require", true},
            {"max-age", true}, {"leeway", true}, {"allow-no-exp", false},
            {"claims-only", false}, {"quiet", false},
        };
        add_jwt_key_opts(spec, "");
        add_jwt_key_opts(spec, "enc-");
        std::vector<std::string> positional;
        auto p = parse_cli_with_positionals(rest, spec, positional);
        std::string token = read_token_arg(p, positional);
        bool quiet = p.has("quiet");
        auto key = resolve_jwt_key(p, "", quiet);
        std::optional<jwt::KeySource> enc_key;
        if (has_any_key_flag(p, "enc-")) enc_key = jwt::KeySource(resolve_jwt_key(p, "enc-", quiet));
        jwt::DecodeOptions o;
        o.encryption_key = enc_key;
        if (sub == "verify") o.accept = {"signed"};
        else if (sub == "decrypt") o.accept = {"encrypted", "nested"};
        if (auto iss = p.get("iss")) o.issuer = std::vector<std::string>{*iss};
        if (auto aud = p.get("aud")) o.audience = std::vector<std::string>{*aud};
        if (auto s = p.get("sub")) o.subject = *s;
        o.required = p.all("require");
        if (auto ma = p.get("max-age")) o.max_age = jwt_duration(ma, "max-age");
        o.require_exp = !p.has("allow-no-exp");
        o.leeway = p.has("leeway") ? jwt_duration(p.get_or("leeway", "0"), "leeway") : jwt::Duration(0.0);
        try {
            jwt::Token tok = jwt::decode_complete(token, jwt::KeySource(key), o);
            if (!quiet) {
                if (p.has("claims-only")) {
                    std::cout << safe_text(json_pretty_impl(tok.claims, 0)) << "\n";
                } else {
                    jwt::Json out = jwt::Json::object();
                    out.set("kind", jwt::Json::string(tok.kind));
                    out.set("header", tok.header);
                    out.set("claims", tok.claims);
                    std::cout << safe_text(json_pretty_impl(out, 0)) << "\n";
                }
            }
            return 0;
        } catch (const JWTError& e) {
            if (!quiet)
                std::cerr << "INVALID: " << e.type() << ": " << e.what() << std::endl;
            return 1;
        }
    }

    if (sub == "inspect") {
        std::vector<std::string> positional;
        auto p = parse_cli_with_positionals(rest, {}, positional);
        std::string token = read_token_arg(p, positional);
        jwt::Json out = jwt::inspect_unverified(token);
        std::cout << safe_text(json_pretty_impl(out, 0)) << "\n";
        std::cerr << "# UNVERIFIED - do not trust" << std::endl;
        return 0;
    }

    if (sub == "recode") {
        std::map<std::string, bool> spec = {{"sinhala", false}};
        std::vector<std::string> positional;
        auto p = parse_cli_with_positionals(rest, spec, positional);
        std::string token = read_token_arg(p, positional);
        std::cout << jwt::recode(token, p.has("sinhala") ? "sinhala" : "b64") << "\n";
        return 0;
    }

    if (sub == "rekey") {
        std::map<std::string, bool> spec = {{"ascii", false}, {"quiet", false}};
        add_jwt_key_opts(spec, "old-");
        add_jwt_key_opts(spec, "new-");
        std::vector<std::string> positional;
        auto p = parse_cli_with_positionals(rest, spec, positional);
        std::string token = read_token_arg(p, positional);
        bool quiet = p.has("quiet");
        auto old_key = resolve_jwt_key(p, "old-", quiet);
        auto new_key = resolve_jwt_key(p, "new-", quiet);
        jwt::Token tok = jwt::decode_complete(token, jwt::KeySource(old_key));
        std::string mode = tok.kind == "signed" ? "sign" : (tok.kind == "encrypted" ? "encrypt" : "nested");
        jwt::EncodeOptions o;
        o.mode = mode;
        o.expires_in = std::nullopt;
        o.issued_at = false;
        o.encoding = p.has("ascii") ? "b64" : "sinhala";
        o.expires_in = std::nullopt;
        std::cout << jwt::encode(tok.claims, jwt::KeySource(new_key), o) << "\n";
        return 0;
    }

    if (sub == "pair") {
        std::map<std::string, bool> spec = {
            {"sub", true}, {"claims", true}, {"claims-file", true}, {"iss", true},
            {"aud", true}, {"mode", true}, {"access-ttl", true}, {"refresh-ttl", true},
            {"ascii", false}, {"quiet", false},
        };
        add_jwt_key_opts(spec, "");
        auto p = parse_cli(rest, spec);
        bool quiet = p.has("quiet");
        auto key = resolve_jwt_key(p, "", quiet);
        jwt::Json claims = read_claims_arg(p);
        jwt::JWTOptions jo;
        jo.mode = p.get_or("mode", "sign");
        if (jo.mode != "sign" && jo.mode != "encrypt" && jo.mode != "nested")
            throw ValidationError("invalid choice: '" + jo.mode + "' (choose from 'sign', 'encrypt', 'nested')");
        if (auto iss = p.get("iss")) jo.issuer = *iss;
        if (auto aud = p.get("aud")) jo.audience = *aud;
        jo.access_ttl = jwt_duration(p.get_or("access-ttl", "15m"), "access-ttl");
        jo.refresh_ttl = jwt_duration(p.get_or("refresh-ttl", "7d"), "refresh-ttl");
        jo.encoding = p.has("ascii") ? "b64" : "sinhala";
        jwt::SinhaJWT issuer(jwt::KeySource(key), jo);
        jwt::TokenPair pair = issuer.issue_pair(p.require("sub"), claims);
        jwt::Json out = jwt::Json::object();
        auto epoch = [](double v, const char* label) -> int64_t {
            if (!std::isfinite(v) || v < -9223372036854775808.0 ||
                v >= 9223372036854775808.0)
                throw ValidationError(std::string(label) + " out of range");
            return static_cast<int64_t>(v);
        };
        out.set("access", jwt::Json::string(pair.access));
        out.set("refresh", jwt::Json::string(pair.refresh));
        out.set("family", jwt::Json::string(pair.family));
        out.set("access_expires_at",
                jwt::Json::integer(epoch(pair.access_expires_at, "access expiry")));
        out.set("refresh_expires_at",
                jwt::Json::integer(epoch(pair.refresh_expires_at, "refresh expiry")));
        std::cout << safe_text(json_pretty_impl(out, 0)) << "\n";
        return 0;
    }

    throw ValidationError("unknown jwt subcommand: " + sub);
}

int cmd_smoke(const std::vector<std::string>& argv, bool self_test_command) {
    std::map<std::string, bool> spec;
    if (self_test_command) spec["no-rsa"] = false;
    auto p = parse_cli(argv, spec);
    bool include_rsa = !p.has("no-rsa");
    SelfTestResult result = self_test(include_rsa);
    std::cout << format_self_test_report(result) << "\n";
    return result.ok() ? 0 : 1;
}

// Mirror of Python sinha.cli.run_smoke_test() (used by `sinha smoke`).
std::string python_ljust(std::string_view text, size_t width) {
    auto cps = util::utf8_decode(text, true);
    std::string out(text);
    if (cps.size() < width) out.append(width - cps.size(), ' ');
    return out;
}

int cmd_smoke_demo(const std::vector<std::string>& argv) {
    if (!argv.empty()) throw ValidationError("unrecognized arguments: " + argv[0]);

    std::cout << "== hash ==\n";
    for (const char* msg : {"hello world", "ishan", "ශ්‍රී ලංකා", "ආයුබෝවන්"}) {
        std::cout << python_ljust(msg, 14) << " -> "
                  << hashing::sinha_hash(std::string_view(msg), 43, 8, true) << "\n";
    }
    std::cout << "fingerprint(ishan): " << hashing::fingerprint(std::string_view("ishan"), 8) << "\n";
    std::string tag = hashing::sinha_mac(std::string_view("key"), std::string_view("hello"), 22);
    bool mac_ok = hashing::mac_verify(std::string_view("key"), std::string_view("hello"), tag, 22);
    bool mac_bad = hashing::mac_verify(std::string_view("x"), std::string_view("hello"), tag, 22);
    std::cout << "mac verify: " << (mac_ok ? "True" : "False")
              << " | wrong key: " << (mac_bad ? "True" : "False") << "\n";

    std::cout << "\n== encrypt/decrypt ==\n";
    std::string key = encoding::generate_key();
    cipher::Config key_cfg;
    key_cfg.key = key;
    std::string ciphertext = cipher::encrypt(std::string_view("hello world"), key_cfg);
    std::cout << "key mode  : " << cipher::decrypt_string(ciphertext, key_cfg) << "\n";
    std::string passphrase = kdf::generate_passphrase(128);
    std::cout << "passphrase: " << passphrase << "\n";
    cipher::Config pw_cfg;
    pw_cfg.password = passphrase;
    pw_cfg.logn = 8;
    pw_cfg.passes = 1;
    pw_cfg.group = 8;
    pw_cfg.unsafe_low_cost = true;
    std::string pw_cipher = cipher::encrypt(std::string_view("ආයුබෝවන්"), pw_cfg);
    std::cout << "password  : " << cipher::decrypt_string(pw_cipher, pw_cfg) << "\n";

    std::cout << "\n== roll & check ==\n";
    hashing::SinhaRoll roller(std::string_view("demo"), true);
    std::cout << "roll bucket: " << roller.bucket(std::string_view("කතාවස්"), 1009) << "\n";
    auto positions = roller.find_all("ශ්‍රී ලංකාව ශ්‍රී ලංකා", "ශ්‍රී ලංකා");
    std::cout << "find_all   : [";
    for (size_t i = 0; i < positions.size(); ++i) {
        if (i) std::cout << ", ";
        std::cout << positions[i];
    }
    std::cout << "]\n";

    std::string demo = "කඛගඝඞඅආ";
    std::string coded = encoding::with_check(demo);
    bool check_ok = encoding::verify_check(coded);
    auto corrected = encoding::correct_check(coded);
    std::cout << "check ok   : " << (check_ok ? "True" : "False")
              << " | correct    : ('" << corrected.first << "', '" << corrected.second << "')\n";
    std::cout << "demo       : " << demo << "  ->  " << coded << "  (2 check letters)\n";

    auto coded_cps = util::utf8_decode(coded, true);
    auto cp_a = util::utf8_decode("අ", true).at(0);
    auto cp_aa = util::utf8_decode("ආ", true).at(0);
    std::string typo;
    if (coded_cps.size() >= 4) {
        for (size_t i = 0; i < 3; ++i) typo += util::utf8_encode(coded_cps[i]);
        typo += util::utf8_encode(coded_cps[3] != cp_a ? cp_a : cp_aa);
        for (size_t i = 4; i < coded_cps.size(); ++i) typo += util::utf8_encode(coded_cps[i]);
    } else {
        typo = coded;
    }
    auto fixed = encoding::correct_check(typo);
    std::cout << "with typo  : " << typo << "\n";
    std::cout << "corrected  : " << fixed.first << "  [" << fixed.second
              << "]  restored: " << (fixed.first == coded ? "True" : "False") << "\n";
    try {
        (void)encoding::with_check("ආයුබෝවන්");
    } catch (const std::exception& e) {
        std::cout << "outside alphabet (expected): " << e.what() << "\n";
    }

    std::cout << "\n== rsa (public key) ==\n";
    auto [public_key, private_key] = rsa::generate_keypair(2048);
    std::cout << "fingerprint: " << rsa::key_fingerprint(public_key) << "\n";
    std::string token = rsa::encrypt_pk(std::string_view("ආයුබෝවන්"), public_key);
    std::cout << "pk decrypt : " << rsa::decrypt_pk_string(token, private_key) << "\n";
    std::string signature = rsa::sign(std::string_view("pay 100"), private_key);
    bool sig_ok = rsa::verify(std::string_view("pay 100"), signature, public_key);
    bool sig_bad = rsa::verify(std::string_view("pay 900"), signature, public_key);
    std::cout << "sig verify : " << (sig_ok ? "True" : "False")
              << " | forged: " << (sig_bad ? "True" : "False") << "\n";
    std::string demo_pw = kdf::generate_passphrase(128);
    std::string sealed = rsa::export_private(private_key, demo_pw);
    rsa::PrivateKey restored = rsa::import_private(sealed, demo_pw);
    std::cout << "key export : " << (restored.d == private_key.d ? "True" : "False") << "\n";

    std::cout << "\nAll functions OK ✔\n";
    return 0;
}

void print_help() {
    std::cout <<
        "usage: sinha [-h] [--version] COMMAND ...\n\n"
        "Sinha experimental Sinhala-encoded cryptographic toolkit CLI.\n\n"
        "commands:\n"
        "  keygen       Generate a 256-bit Sinhala key\n"
        "  passphrase   Generate a pronounceable passphrase\n"
        "  encrypt      Encrypt text or file into Sinhala ciphertext\n"
        "  decrypt      Decrypt and verify Sinhala ciphertext\n"
        "  hash         Compute sponge hash in Sinhala letters\n"
        "  hash-file    Compute sponge hash of a file\n"
        "  hash-verify  Verify text or file against an expected Sinhala hash\n"
        "  fingerprint  Compute 8-letter human-comparable fingerprint\n"
        "  mac          Compute keyed MAC tag\n"
        "  mac-verify   Verify keyed MAC tag\n"
        "  roll         Non-cryptographic rolling hash utilities\n"
        "  check        GF(2^6) Sinhala-alphabet error check/correction\n"
        "  password     Estimate password entropy and crack time\n"
        "  kdf          Memory-hard KDF utilities\n"
        "  rsa          Public-key encryption and signatures (RSA-OAEP / RSA-PSS)\n"
        "  jwt          Sinhala-JWT: signed / encrypted tokens (MAC + AEAD)\n"
        "  smoke        Run built-in smoke self-test\n"
        "  selftest     Run the built-in known-answer self-test\n";
}

} // namespace

int main(int argc, char** argv) {
#ifdef _WIN32
    // Harden the process against DLL search-order hijacking for any later
    // dynamic loads: restrict search to the application directory and
    // System32 (PATH/current directory are excluded).
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_APPLICATION_DIR);
    SetDllDirectoryW(L"");
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#endif
    init_console();
    std::vector<std::string> args;
#ifdef _WIN32
    (void)argc;
    (void)argv;
    args = utf8_command_line_args();
#else
    for (int i = 1; i < argc; ++i) args.emplace_back(argv[i]);
#endif
    if (args.empty()) {
        print_help();
        return 0;
    }
    try {
        const std::string& command = args[0];
        std::vector<std::string> rest(args.begin() + 1, args.end());
        if (command == "--version" || command == "-V") {
            std::cout << "sinha " << VERSION << "\n";
            return 0;
        }
        if (command == "-h" || command == "--help" || command == "help") {
            print_help();
            return 0;
        }
        if (command == "keygen") return cmd_keygen(rest);
        if (command == "passphrase") return cmd_passphrase(rest);
        if (command == "encrypt") return cmd_encrypt(rest);
        if (command == "decrypt") return cmd_decrypt(rest);
        if (command == "hash") return cmd_hash(rest);
        if (command == "hash-file") return cmd_hash_file(rest);
        if (command == "hash-verify") return cmd_hash_verify(rest);
        if (command == "fingerprint") return cmd_fingerprint(rest);
        if (command == "mac") return cmd_mac(rest);
        if (command == "mac-verify") return cmd_mac_verify(rest);
        if (command == "roll") return cmd_roll(rest);
        if (command == "check") return cmd_check(rest);
        if (command == "password") return cmd_password(rest);
        if (command == "kdf") return cmd_kdf(rest);
        if (command == "rsa") return cmd_rsa(rest);
        if (command == "jwt") return cmd_jwt(rest);
        if (command == "smoke") return cmd_smoke_demo(rest);
        if (command == "selftest") return cmd_smoke(rest, true);
        throw ValidationError("invalid choice: '" + command + "'");
    } catch (const Error& e) {
        std::cerr << "error: " << e.what() << std::endl;
        return 1;
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << std::endl;
        return 1;
    }
}
