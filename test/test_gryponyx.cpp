// Gryponyx self-test.
//
// default   known-answer vectors, distinct strings get distinct hashes (every string
//           of <= 2 bytes, sparse keys across 13-20 B, TwoBytes pairs the long tiers
//           once merged, 400k low-entropy strings to 200 B); exits non-zero on failure.
// digest    prints one digest over 1M hashes; `make test` builds hardware and scalar
//           rounds and requires the digests to match.
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <random>
#include <string>
#include <unordered_set>

#include "gryponyx/gryponyx.h"

using gryponyx::Gryponyx;
using gryponyx::Hash128;

namespace {

// Fixed keys, for the tests only. Real use draws them at random per process.
const gryponyx::Keys kTestKeys = {{{0x9E3779B97F4A7C15ull, 0xC2B2AE3D27D4EB4Full},
                                   {0x165667B19E3779F9ull, 0xD6E8FEB86659FD93ull},
                                   {0xFF51AFD7ED558CCDull, 0xC4CEB9FE1A85EC53ull},
                                   {0x2545F4914F6CDD1Dull, 0x8CB92BA72F3D8DD7ull}}};

int failures = 0;
void check(bool ok, const char* what) {
    if (!ok) {
        std::printf("FAIL: %s\n", what);
        ++failures;
    }
}

struct HHash {
    size_t operator()(const Hash128& k) const { return k.lo ^ (k.hi * 0x9E3779B97F4A7C15ull); }
};

Hash128 h(const Gryponyx& g, const std::string& s) { return g.hash(s.data(), s.size()); }

int digest(const Gryponyx& g) {
    std::mt19937_64 rng(3);
    uint8_t buf[300];
    uint64_t d = 0;
    for (int i = 0; i < 1000000; ++i) {
        const uint32_t len = static_cast<uint32_t>(rng() % 300);
        for (uint32_t b = 0; b < len; ++b) buf[b] = static_cast<uint8_t>(rng());
        const Hash128 x = g.hash(buf, len);
        d = (d * 0x100000001B3ull) ^ x.lo ^ (x.hi << 1);
    }
    std::printf("%016llx\n", static_cast<unsigned long long>(d));
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    const Gryponyx g(kTestKeys);
    if (argc > 1 && std::strcmp(argv[1], "digest") == 0) return digest(g);

    // Known answers: "a" repeated n times, one per tier boundary. A change here is a
    // change of hash.
    struct Kat { uint32_t n; uint64_t lo, hi; };
    const Kat kats[] = {
#include "kat.inc"
    };
    for (const Kat& k : kats) {
        const Hash128 x = h(g, std::string(k.n, 'a'));
        if (x.lo != k.lo || x.hi != k.hi) {
            std::printf("FAIL: known answer, %u B: %016llx %016llx\n", k.n,
                        static_cast<unsigned long long>(x.lo), static_cast<unsigned long long>(x.hi));
            ++failures;
        }
    }

    // Zero keys with two set bytes that shared a hash before combine4 and the gxB tail
    // round (SMHasher3 TwoBytes, 2026-12-17): {len, pos, val, pos, val} x 2.
    const uint8_t twobytes[][9] = {{48, 16, 0x16, 21, 0xe3, 21, 0xa5, 31, 0xbe},
                                   {48, 17, 0xe0, 22, 0xb4, 27, 0xea, 28, 0x37},
                                   {79, 5, 0x8d, 15, 0x01, 0, 0xcf, 10, 0xbc},
                                   {79, 64, 0xf9, 66, 0xe9, 63, 0xf9, 65, 0x10}};
    for (auto& t : twobytes) {
        std::string a(t[0], '\0'), b(t[0], '\0');
        a[t[1]] = static_cast<char>(t[2]), a[t[3]] = static_cast<char>(t[4]);
        b[t[5]] = static_cast<char>(t[6]), b[t[7]] = static_cast<char>(t[8]);
        check(h(g, a) != h(g, b), "a TwoBytes pair from SMHasher3 collides");
    }

    std::unordered_set<std::string> strs;
    for (uint32_t v = 0; v < 65536u + 256u + 1u; ++v) {
        const uint32_t n = v < 65536u ? 2u : (v < 65536u + 256u ? 1u : 0u);
        std::string s(n, '\0');
        for (uint32_t b = 0; b < n; ++b) s[b] = static_cast<char>((v >> (8 * b)) & 0xFF);
        strs.insert(s);
    }
    // Across lengths 13..20: a 15 B key once shared its hash with a 16 B key.
    for (uint32_t n = 13; n <= 20; ++n)
        for (uint32_t x = 0; x < n; ++x)
            for (uint32_t y = x + 1; y < n; ++y)
                for (uint32_t v = 0; v < 225; ++v) {
                    std::string s(n, '\0');
                    s[x] = static_cast<char>(v / 15 + 1);
                    s[y] = static_cast<char>(v % 15 + 1);
                    strs.insert(s);
                }
    std::mt19937_64 rng(7);
    for (int i = 0; i < 400000; ++i) {
        const uint32_t len = static_cast<uint32_t>(rng() % 200);
        std::string s(len, '\0');
        for (uint32_t b = 0; b < len; ++b) s[b] = static_cast<char>('a' + rng() % 3);
        strs.insert(s);
    }
    std::unordered_set<Hash128, HHash> seen;
    for (const std::string& s : strs)
        if (!seen.insert(h(g, s)).second) {
            check(false, "two strings share a hash");
            break;
        }

    if (failures == 0) std::printf("gryponyx: all checks passed (%zu strings)\n", strs.size());
    return failures == 0 ? 0 : 1;
}
