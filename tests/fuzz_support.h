// Seeded, bounded random-input fuzzing helpers for the gtest suites.
//
// No new dependency: std::mt19937 with a fixed default seed, so a run is
// reproducible and a failure names the seed + iteration that produced it.
//
//   FUZZ_ITERATIONS  iterations per target (default 200; a target may scale it)
//   FUZZ_SEED        PRNG seed (default 20261230)
//
// Every generator deliberately mixes in out-of-range inputs: empty strings,
// 100k-char strings, NUL bytes, invalid UTF-8 and lone surrogates, path
// traversal (plain and percent-encoded), absolute paths, huge and negative
// numbers rendered as text, NaN/Infinity, deeply nested JSON, homoglyphs.
#pragma once

#include <gtest/gtest.h>

#include <cstdint>
#include <cstdlib>
#include <limits>
#include <random>
#include <string>
#include <vector>

namespace fuzz {

inline uint32_t seed() {
    const char* s = std::getenv("FUZZ_SEED");
    if (s && *s) return static_cast<uint32_t>(std::strtoul(s, nullptr, 10));
    return 20261230u;
}

inline int iterations(int def = 200) {
    const char* s = std::getenv("FUZZ_ITERATIONS");
    if (s && *s) {
        const long v = std::strtol(s, nullptr, 10);
        if (v > 0 && v < 10000000) return static_cast<int>(v);
    }
    return def;
}

// Printable, truncated rendering of an arbitrary byte string for failure output.
inline std::string show(const std::string& s, size_t max = 160) {
    static const char* hex = "0123456789abcdef";
    std::string o;
    for (size_t i = 0; i < s.size() && o.size() < max; ++i) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c >= 0x20 && c < 0x7f && c != '\\') o.push_back(static_cast<char>(c));
        else { o += "\\x"; o.push_back(hex[c >> 4]); o.push_back(hex[c & 15]); }
    }
    if (o.size() >= max) o += "...(" + std::to_string(s.size()) + " bytes)";
    return "\"" + o + "\"";
}

class Gen {
public:
    explicit Gen(uint32_t s) : rng_(s) {}

    std::mt19937& rng() { return rng_; }
    uint32_t u32() { return static_cast<uint32_t>(rng_()); }
    uint64_t u64() { return (static_cast<uint64_t>(rng_()) << 32) | rng_(); }
    int range(int lo, int hi) { return std::uniform_int_distribution<int>(lo, hi)(rng_); }
    bool coin(int pct = 50) { return range(0, 99) < pct; }
    template <class T> const T& pick(const std::vector<T>& v) {
        return v[static_cast<size_t>(range(0, static_cast<int>(v.size()) - 1))];
    }

    std::string bytes(size_t n) {
        std::string s(n, '\0');
        for (auto& c : s) c = static_cast<char>(rng_() & 0xff);
        return s;
    }
    std::string fromAlphabet(const std::string& alpha, size_t n) {
        std::string s;
        for (size_t i = 0; i < n; ++i) s.push_back(alpha[static_cast<size_t>(range(0, static_cast<int>(alpha.size()) - 1))]);
        return s;
    }
    std::string printable(size_t n) {
        std::string s;
        for (size_t i = 0; i < n; ++i) s.push_back(static_cast<char>(range(0x20, 0x7e)));
        return s;
    }

    // Long (64-bit) values with the out-of-range edges over-represented.
    long edgeLong() {
        static const std::vector<long> edges = {
            0, -1, 1, -2, 2, std::numeric_limits<long>::max(), std::numeric_limits<long>::min(),
            std::numeric_limits<long>::max() - 1, std::numeric_limits<long>::min() + 1,
            std::numeric_limits<int>::max(), static_cast<long>(std::numeric_limits<int>::max()) + 1,
            std::numeric_limits<int>::min(), 4294967295L, 4294967296L, 1800, 1801, 1799,
            1L << 62, -(1L << 62)};
        if (coin(40)) return pick(edges);
        if (coin(50)) return static_cast<long>(u64());
        return range(-1000, 100000);
    }

    // The hostile-string corpus: one of the deliberate out-of-range classes,
    // or random bytes/printables. `typical` is mutated or returned sometimes so
    // the in-range path is exercised too.
    std::string hostile(const std::string& typical = "") {
        static const std::vector<std::string> fixed = {
            "", " ", "\t", std::string("\0", 1), std::string("a\0b", 3),
            "\xff\xfe", "\xc0\xaf", "\xc3\x28", "\xed\xa0\x80", "\xed\xbf\xbf",  // invalid UTF-8, lone surrogates
            "\xf4\x90\x80\x80",                                                 // > U+10FFFF
            "../", "../../etc/passwd", "/etc/passwd", "..\\..\\windows", "%2e%2e%2f", "%2e%2e/",
            "..%2f..%2f", "%252e%252e%252f", "....//", "/./", "//", "C:\\", "\\\\server\\share",
            "-1", "0", "-0", "9223372036854775807", "9223372036854775808", "18446744073709551616",
            "-9223372036854775809", "NaN", "nan", "Infinity", "-Infinity", "1e309", "0x10", "1.5",
            "null", "true", "[]", "{}", "[\"a\"]", "{\"a\":1}",
            "\xd0\xb0dmin", "l\xd0\xbegin", "\xef\xbd\x8c\xef\xbd\x8f\xef\xbd\x87\xef\xbd\x89\xef\xbd\x8e",  // homoglyphs
            "\xe2\x80\xae" "fdp.exe", "\xc2\xa0", "\xe2\x80\x8b",                 // RTL override, NBSP, ZWSP
            "%", "%%", "%0", "%zz", "%00", "%0a", "%0d%0a", "\r\nX-Injected: 1", "<script>", "\"'><",
            "*", "?", "#", "&", ";", ",", "=", "@", ":", "~", "`", "$(id)", "${IFS}",
        };
        switch (range(0, 9)) {
            case 0: return pick(fixed);
            case 1: return std::string(100000, static_cast<char>(range(0x21, 0x7e)));   // very long
            case 2: return bytes(static_cast<size_t>(range(0, 64)));                     // raw bytes
            case 3: return printable(static_cast<size_t>(range(0, 40)));
            case 4: return deepJson(static_cast<size_t>(range(1, 20000)));
            case 5: return typical;
            case 6: {  // typical with a hostile splice
                std::string t = typical;
                const std::string ins = pick(fixed);
                const size_t at = t.empty() ? 0 : static_cast<size_t>(range(0, static_cast<int>(t.size())));
                t.insert(at, ins);
                return t;
            }
            case 7: return std::to_string(edgeLong());
            case 8: return pick(fixed) + pick(fixed) + printable(static_cast<size_t>(range(0, 8)));
            default: return mutate(typical);
        }
    }

    std::string mutate(std::string s) {
        const int n = range(1, 4);
        for (int i = 0; i < n; ++i) {
            if (s.empty() || coin(25)) { s.push_back(static_cast<char>(rng_() & 0xff)); continue; }
            const size_t at = static_cast<size_t>(range(0, static_cast<int>(s.size()) - 1));
            switch (range(0, 3)) {
                case 0: s[at] = static_cast<char>(rng_() & 0xff); break;
                case 1: s.erase(at, 1); break;
                case 2: s.insert(at, 1, s[at]); break;
                default: s[at] = static_cast<char>(s[at] ^ (1 << range(0, 7))); break;
            }
        }
        return s;
    }

    std::string deepJson(size_t depth) {
        std::string s(depth, coin() ? '[' : '{');
        if (s[0] == '{') {
            s.clear();
            for (size_t i = 0; i < depth; ++i) s += "{\"a\":";
            s += "1";
            s += std::string(depth, '}');
            return s;
        }
        return s + std::string(depth, ']');
    }

private:
    std::mt19937 rng_;
};

// Prints the seed once per target so a failing CI log is reproducible.
inline Gen start(const char* target) {
    const uint32_t s = seed();
    std::printf("[fuzz] %s: seed=%u iterations=%d (FUZZ_SEED / FUZZ_ITERATIONS)\n", target, s,
                iterations());
    return Gen(s);
}

}  // namespace fuzz

// Every assertion in a fuzz loop carries this so the failure reproduces.
#define FUZZ_TRACE(i, input) \
    SCOPED_TRACE(::testing::Message() << "FUZZ_SEED=" << ::fuzz::seed() << " iteration=" << (i) << " input=" << ::fuzz::show(input))
