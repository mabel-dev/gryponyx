# Gryponyx

A keyed 128-bit hash of byte strings, built from AES rounds. It is the key identity
behind `DISTINCT`, `GROUP BY` and `JOIN` in the [Opteryx](https://github.com/mabel-dev/opteryx-core)
engine: two keys with the same 128-bit id are taken to be the same key, with no byte
compare.

> **Use it only for that.** Gryponyx is not a general-purpose hash, not a MAC and not
> a fingerprint. Its keys must be secret and drawn at random once per process: with
> known keys the AES rounds invert and anyone can solve for a collision. Its outputs
> must never be stored, sent or compared across processes.

## Use

Header-only C++17. Copy `include/gryponyx/` into your include path.

```cpp
#include "gryponyx/gryponyx.h"

gryponyx::Keys keys;            // fill k[4][2] from a CSPRNG, once per process
gryponyx::Gryponyx g(keys);     // keep it; the round keys stay in registers
gryponyx::Hash128 id = g.hash(data, len);   // len < 2^32; reads only [data, data + len)
```

Hosts: little-endian. AArch64 with the AES extension (`-march=armv8-a+aes`), x86-64
with AES-NI (`-maes -msse4.1`), or the portable scalar round on anything else (define
`GRYPONYX_AES_FORCE_SCALAR`). All three give the same bits.

## How it works

| length | construction | collisions |
|---|---|---|
| ≤ 12 B | the 16-byte slot (`uint32` length, then the bytes zero-padded) through a 4-round keyed AES permutation | none: a permutation of a unique encoding |
| 13–15 B | the same permutation on a second encoding: byte 0 the length (13–15), bytes 1–15 the string. It can't meet a ≤ 12 B slot | none |
| 16 B | the 16 bytes through 4 rounds on a key schedule of their own | none among 16 B strings; 2⁻¹²⁸ against shorter ones |
| 17–63 B | four overlapping 16-byte loads, each through one whitened round, then `combine4` | 2⁻¹²⁸ class |
| ≥ 64 B | four chains over 64-byte groups; one more round on each chain, then the last 64 bytes (which overlap the group before); then `combine4` | 2⁻¹²⁸ class |

`combine4` absorbs the four lanes one after another, with two rounds before the next
lane joins, then three finishing rounds with the length.

## Evidence

[SMHasher3](https://gitlab.com/fwojcik/smhasher3) `--extra`, x86-64 (2026-12-18):

| hash | passed | full 128-bit collisions |
|---|---|---|
| **Gryponyx** | **252 / 252** | 0 |
| Gryponyx, low 64 bits | 252 / 252 | 0 |
| XXH3-128 | 214 / 250 | in 16 cross-seed keysets |
| gxhash (published SMHasher3 result) | 225 / 250 | 4,160 in TwoBytes |

Two extra tests aimed at its structure:

- **TwoBytes window sweep:** for every length 17–200 B and every 16-byte window (step 4,
  4,370 windows), all keys of that length that are zero except one or two bytes inside the
  window, about 7.8M keys each. 0 collisions.
- **Templated strings:** 135.2M strings of 128 B, made from 200,000 random templates, each
  with two one-letter fields at bytes 80 and 101. 0 collisions. Before the fix described
  below there were 12, against 10.6 expected at 2⁻³².

`make test` checks known answers, that the hardware and scalar rounds agree, and
686,517 low-entropy and structured strings for repeats, under ASan and UBSan.

## Speed

ns per string on an Apple Silicon Mac (NEON), one column of independent strings, best
of 5. The hash alone, not a query.

| length | Gryponyx | XXH3-64 | XXH3-128 |
|---|---|---|---|
| 8 | 0.50 | 1.71 | 1.96 |
| 16 | 1.76 | 1.62 | 2.40 |
| 24–32 | 2.4 | 2.0 | 2.8 |
| 48–63 | 2.45 | 2.9 | 3.65 |
| 100–128 | 2.7 | 3.4 | 4.1 |
| 200–256 | 3.5 | 5.5 | 7.1 |

A 64-bit hash used to key a hash table also needs the bytes compared on every match;
these times leave that out.

## History

- **2026-12-16:** 13–15 B strings shared ids with 16 B strings (SMHasher TwoBytes).
  Fixed by the second encoding and the 16 B key schedule above.
- **2026-12-17:** the long tiers combined their lanes as `R(R(c0, c1), R(c2, c3))`. Two
  lanes whose last blocks had one round each met after one S-box layer, so changes to
  bytes in one AES column of each could cancel at 2⁻³² (SMHasher3 TwoBytes at 48 B,
  Sparse at 96 B). Strings over 64 B also cancelled at about 2⁻⁴² where the tail
  overlaps a chain's previous block. Fixed by `combine4` and the extra round before the
  tail, at about 10% on strings over 16 B.

## Run the SMHasher3 tests yourself

1. Copy `smhasher3/gryponyx.cpp` into SMHasher3's `hashes/` and add it to
   `hashes/Hashsrc.cmake`.
2. Add `include/` to its include path, for example in `CMakeLists.txt`:
   `set_source_files_properties(hashes/gryponyx.cpp PROPERTIES COMPILE_OPTIONS "-std=c++17;-I/path/to/gryponyx/include")`
3. Build and run `./SMHasher3 --extra gryponyx`.

The adapter turns the SMHasher3 seed into the four round keys with splitmix64.

Verification values: `gryponyx` 0xE49495F2, `gryponyx-lo64` 0x796469F9.

## Acknowledgements

The long-string tiers follow the design of [GxHash](https://github.com/ogxd/gxhash)
by Olivier Giniaux: AES-round lanes over 16-byte blocks, with an overlapping final
load. Gryponyx changes how the lanes are combined and adds a round before the tail,
which removes the TwoBytes and Sparse collisions above. It also hashes strings of
16 B or less exactly. No GxHash code is included.

## License

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
