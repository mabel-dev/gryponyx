#pragma once
// gryponyx.h — Gryponyx, a keyed 128-bit hash of byte strings built from AES rounds.
//
// Made for one job: an in-process identity for DISTINCT, GROUP BY and JOIN keys in
// the Opteryx engine, where equal 128-bit ids are taken as equal keys with no byte
// compare. It is NOT a general-purpose hash, NOT a MAC and NOT for anything that
// leaves the process: the keys must be secret and random per process (with known
// keys the rounds invert and collisions can be solved for), and the ids must never
// be stored or sent.
//
//   len <= 12     P4(slot): the 16-byte slot (uint32 length, then the bytes
//                 zero-padded) through a 4-round keyed AES permutation. Exact.
//   13-15 B       P4 of a second slot encoding: byte 0 = length (13..15), bytes 1-15
//                 the string zero-padded. Disjoint from every <= 12 B slot. Exact.
//   16 B          Q4: the 16 bytes through 4 rounds on a key schedule of its own.
//                 Exact within 16 B; vs shorter, the 2^-128 class.
//   17-63 B       gxS4: four overlapping 16-byte loads, four whitened lanes.
//   >= 64 B       gxB: four chains over 64-byte groups, the last 64 B as tail (one
//                 more round on each chain first, as the tail overlaps).
//                 Both long tiers end in combine4: the lanes absorbed in sequence,
//                 two rounds each, so two lanes' differences cannot cancel.
//
// The long tiers follow the design of GxHash by Olivier Giniaux
// (https://github.com/ogxd/gxhash, MIT); no GxHash code is included. See NOTICE.
//
// Copyright 2026 Justin Joyce. Licensed under the Apache License, Version 2.0.
//
// The same code as opteryx-core draken/ops/key_id128.h (string ids): for the same
// keys, Gryponyx::hash(p, len) equals KeyId128Ctx::string_id on that string.
// Little-endian hosts; AArch64+AES, x86 AES-NI, or the portable scalar round.

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "aes128.h"

namespace gryponyx {

// Four 128-bit round keys. Draw them at random once per process.
struct Keys {
    uint64_t k[4][2];
};

struct Hash128 {
    uint64_t lo, hi;
    bool operator==(const Hash128& o) const noexcept { return lo == o.lo && hi == o.hi; }
    bool operator!=(const Hash128& o) const noexcept { return !(*this == o); }
    bool operator<(const Hash128& o) const noexcept { return lo < o.lo || (lo == o.lo && hi < o.hi); }
};

class Gryponyx {
  public:
    explicit Gryponyx(const Keys& k) {
        K0 = aes::words(k.k[0][0], k.k[0][1]);
        K1 = aes::words(k.k[1][0], k.k[1][1]);
        K2 = aes::words(k.k[2][0], k.k[2][1]);
        K3 = aes::words(k.k[3][0], k.k[3][1]);
        for (uint32_t L = 13; L <= 16; ++L) {
            const bool s16 = L == 16;
            uint8_t m[16];   // 13-15 B: byte 0 left for the length, s[0..6] at 1..7, s[7..L-1] at 8..
            for (uint32_t j = 0; j < 16; ++j)
                m[j] = s16 ? static_cast<uint8_t>(j)
                     : j == 0 ? 0x80
                     : j < 8 ? static_cast<uint8_t>(j - 1)
                     : j <= L ? static_cast<uint8_t>(j + 15 - L) : 0x80;
            gxm_sh[L - 13] = aes::load(m);
            gxm_w[L - 13] = s16 ? K3 : aes::vxor(K0, aes::words(L, 0));
            gxm_r1[L - 13] = s16 ? K2 : K1;
            gxm_r2[L - 13] = s16 ? K1 : K2;
        }
    }

    // len < 2^32. Reads only [p, p + len).
    Hash128 hash(const void* data, size_t n) const {
        const uint8_t* p = static_cast<const uint8_t*>(data);
        const uint32_t len = static_cast<uint32_t>(n);
        if (len <= 12) {
            uint8_t slot[16] = {0};
            std::memcpy(slot, &len, 4);
            if (len) std::memcpy(slot + 4, p, len);
            return out(p4(aes::load(slot)));
        }
        if (len <= 16) return out(gxM(p, len));
        if (len < 64) return out(gxS4(p, len));
        return out(gxB(p, len));
    }

  private:
    aes::v128 K0, K1, K2, K3;
    // gxM per-length tables, index len - 13: the byte shuffle from the loads at 0 and
    // len-8 to the block, the whitening (length byte folded in), the round keys.
    aes::v128 gxm_sh[4], gxm_w[4], gxm_r1[4], gxm_r2[4];

    static Hash128 out(aes::v128 v) { return {aes::lo64(v), aes::hi64(v)}; }

    aes::v128 p4(aes::v128 x) const {
        return aes::round(aes::round(aes::round(aes::round(aes::vxor(x, K0), K1), K2), K0), K1);
    }
    aes::v128 finish(aes::v128 h, uint32_t len) const {
        h = aes::add32(h, len);
        h = aes::round(h, K0);
        h = aes::round(h, K1);
        return aes::round(h, K2);
    }
    // Each lane's last block has had one round; a lane meets the next only after the
    // running state has had a further round, so two lanes' differences never cancel at
    // one S-box layer each (the 2^-32 column cancel SMHasher3 found, 2026-12-17).
    aes::v128 combine4(aes::v128 c0, aes::v128 c1, aes::v128 c2, aes::v128 c3, uint32_t len) const {
        aes::v128 h = aes::round(aes::round(c0, K2), K3);
        h = aes::round(aes::round(aes::vxor(h, c1), K2), K3);
        h = aes::round(aes::round(aes::vxor(h, c2), K2), K3);
        return finish(aes::vxor(h, c3), len);
    }
    static aes::v128 ld8x2(const uint8_t* a, const uint8_t* b) {
        uint64_t x, y;
        std::memcpy(&x, a, 8);
        std::memcpy(&y, b, 8);
        return aes::words(x, y);
    }
    // 13-16 B. Loads stay inside [p, p + len). Length must not meet the data only by
    // XOR before one shared permutation: that made every 13-15 B key share its id with
    // a 16 B key (SMHasher TwoBytes, 2026-12-16).
    // 13-15 B is P4 of the second slot encoding, 16 B is Q4 (own key schedule). No
    // branch on 16 (mispredicts on mixed lengths): one byte shuffle of the two loads,
    // per-length tables.
    aes::v128 gxM(const uint8_t* p, uint32_t len) const {
        const uint32_t i = len - 13;
        const aes::v128 x = aes::vxor(aes::shuffle(ld8x2(p, p + len - 8), gxm_sh[i]), gxm_w[i]);
        return aes::round(aes::round(aes::round(aes::round(x, gxm_r1[i]), gxm_r2[i]), K0), gxm_r1[i]);
    }
    aes::v128 short4(aes::v128 b0, aes::v128 b1, aes::v128 b2, aes::v128 b3, uint32_t len) const {
        const aes::v128 c0 = aes::round(aes::vxor(b0, K0), K1), c1 = aes::round(aes::vxor(b1, K1), K1);
        const aes::v128 c2 = aes::round(aes::vxor(b2, K2), K1), c3 = aes::round(aes::vxor(b3, K3), K1);
        return combine4(c0, c1, c2, c3, len);
    }
    // 16-63 B: loads at 0, min(16, len-16), max(len-32, 0), len-16 cover [0, len).
    aes::v128 gxS4(const uint8_t* p, uint32_t len) const {
        const uint32_t o1 = len - 16 < 16 ? len - 16 : 16;
        const uint32_t o2 = len < 32 ? 0 : len - 32;
        return short4(aes::load(p), aes::load(p + o1), aes::load(p + o2), aes::load(p + len - 16), len);
    }
    // >= 64 B: four chains over 64-byte groups, then the last 64 bytes (overlapping).
    aes::v128 gxB(const uint8_t* p, uint32_t len) const {
        const uint32_t ngroups = (len - 1) / 64;
        aes::v128 c0 = aes::round(aes::vxor(aes::load(p), K0), K1);
        aes::v128 c1 = aes::round(aes::vxor(aes::load(p + 16), K1), K1);
        aes::v128 c2 = aes::round(aes::vxor(aes::load(p + 32), K2), K1);
        aes::v128 c3 = aes::round(aes::vxor(aes::load(p + 48), K3), K1);
        for (uint32_t g = 1; g < ngroups; ++g) {
            const uint8_t* q = p + 64 * static_cast<size_t>(g);
            c0 = aes::round(aes::vxor(c0, aes::load(q)), K1);
            c1 = aes::round(aes::vxor(c1, aes::load(q + 16)), K1);
            c2 = aes::round(aes::vxor(c2, aes::load(q + 32)), K1);
            c3 = aes::round(aes::vxor(c3, aes::load(q + 48)), K1);
        }
        // The tail overlaps each chain's previous block: one more round first, so a byte
        // in both is not cancelled one round apart (TwoBytes 74-79 B, 2026-12-18).
        const uint8_t* t = p + len - 64;
        c0 = aes::round(aes::vxor(aes::round(c0, K3), aes::load(t)), K1);
        c1 = aes::round(aes::vxor(aes::round(c1, K3), aes::load(t + 16)), K1);
        c2 = aes::round(aes::vxor(aes::round(c2, K3), aes::load(t + 32)), K1);
        c3 = aes::round(aes::vxor(aes::round(c3, K3), aes::load(t + 48)), K1);
        return combine4(c0, c1, c2, c3, len);
    }
};

}  // namespace gryponyx
