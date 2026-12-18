/*
 * Gryponyx, adapter for SMHasher3 (https://gitlab.com/fwojcik/smhasher3).
 *
 * Seeding: Gryponyx takes four secret 128-bit round keys, drawn at random per process.
 * Here the SMHasher3 seed stands in for that draw: the 8 key words come from
 * splitmix64 over the seed (as Opteryx derives them from OPTERYX_KEY_SEED), so the
 * seed tests measure the hash across key sets.
 */
#include "Platform.h"
#include "Hashlib.h"

#include "gryponyx/gryponyx.h"

namespace {

struct GxSeeded {
    gryponyx::Gryponyx * g;
    alignas(16) unsigned char mem[sizeof(gryponyx::Gryponyx)];
};

thread_local GxSeeded t_gx;

uint64_t gx_splitmix( uint64_t & x ) {
    uint64_t z = (x += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

} // namespace

static uintptr_t GxSeed( const seed_t seed ) {
    gryponyx::Keys k;
    uint64_t       x = (uint64_t)seed;

    for (int i = 0; i < 4; ++i) {
        k.k[i][0] = gx_splitmix(x);
        k.k[i][1] = gx_splitmix(x);
    }
    t_gx.g = new (t_gx.mem) gryponyx::Gryponyx(k);
    return (uintptr_t)&t_gx;
}

static void Gx128( const void * in, const size_t len, const seed_t seed, void * out ) {
    const gryponyx::Hash128 h = ((const GxSeeded *)(uintptr_t)seed)->g->hash(in, len);

    memcpy(out, &h, 16);
}

static void Gx128Lo64( const void * in, const size_t len, const seed_t seed, void * out ) {
    const gryponyx::Hash128 h = ((const GxSeeded *)(uintptr_t)seed)->g->hash(in, len);

    memcpy(out, &h.lo, 8);
}

REGISTER_FAMILY(gryponyx,
   $.src_url    = "https://github.com/mabel-dev/gryponyx",
   $.src_status = HashFamilyInfo::SRC_ACTIVE
 );

REGISTER_HASH(gryponyx,
   $.desc            = "Gryponyx 128-bit (seed -> round keys)",
   $.hash_flags      =
         FLAG_HASH_AES_BASED,
   $.impl_flags      =
         FLAG_IMPL_CANONICAL_LE,
   $.bits            = 128,
   $.verification_LE = 0xE49495F2,
   $.verification_BE = 0x0,
   $.seedfn          = GxSeed,
   $.hashfn_native   = Gx128,
   $.hashfn_bswap    = Gx128
 );

REGISTER_HASH(gryponyx_lo64,
   $.desc            = "Gryponyx, lo word only (Opteryx's routing word)",
   $.hash_flags      =
         FLAG_HASH_AES_BASED,
   $.impl_flags      =
         FLAG_IMPL_CANONICAL_LE,
   $.bits            = 64,
   $.verification_LE = 0x796469F9,
   $.verification_BE = 0x0,
   $.seedfn          = GxSeed,
   $.hashfn_native   = Gx128Lo64,
   $.hashfn_bswap    = Gx128Lo64
 );
