# HCTR++ reference implementation

Implementation of **HCTR++**, the beyond-birthday-bound secure HCTR2 variant
specified in *"HCTR++: A Beyond Birthday Bound Secure HCTR2 Variant"*
(Öztürk, Koçak, Yayla — ePrint 2026/383), Figure 4, instantiated with
AES-128 (n = 128).

Two mutually validating implementations:

* `python/hctrpp.py` — executable specification (readability, test-vector
  generation)
* `src/hctrpp.c` + `include/hctrpp.h` — optimized C (AES-NI + PCLMULQDQ,
  with an AVX-512 VAES/VPCLMULQDQ path selected at compile time when the
  required target features are enabled)

## Instantiation details fixed by this implementation

The paper leaves the concrete 2n-bit hash open: its security theorem holds
for any ε-uniform-AXU hash family. This implementation defines the
normative instantiation, mirroring the HCTR2 reference conventions
(ePrint 2021/1441):

* **POLYVAL256** — a polynomial hash over GF(2²⁵⁶) extending the recurrence
  used by POLYVAL in [RFC 8452](https://www.rfc-editor.org/rfc/rfc8452.html#section-3),
  using `P(x) = x^256 + x^254 + x^251 + x^246 + 1`, the reciprocal of
  `x^256 + x^10 + x^5 + x^2 + 1` — the lexicographically first minimum-weight
  irreducible polynomial of degree 256 listed by
  [Seroussi, HPL-98-135](https://shiftleft.com/mirrors/www.hpl.hp.com/techreports/98/HPL-98-135.pdf).
  RFC 8452 specifies the 128-bit version; POLYVAL256 is the extension chosen
  for this implementation. Field elements are 256-bit strings in little-endian order
  (bit *i* of the string is the coefficient of `x^i`).
  `POLYVAL256(h, M_1..M_l): S_j = (S_{j-1} xor M_j) * h * x^-256`, `S_0 = 0`.
* **Hash input encoding** `H_h(T, M)` — HCTR2's encoding with 32-byte blocks:
  `bin256(2|T| + 2 [+1 if |M| mod 256 != 0]) || pad(T) || (M | pad(M || 0x01))`
  with `|T|` the tweak length in bits, `bin256`/`pad` little-endian /
  zero-padding to 32 bytes.
* **Re-keying hash** — `H_Kbar(r)` is the same `H` with empty tweak and
  message `r` (16 bytes).
* **Subkeys** — `h1 = E_K(bin(1)) || E_K(bin(2))`,
  `h2 = E_K(bin(3)) || E_K(bin(4))`, `Kbar = E_K(bin(5)) || E_K(bin(6))`,
  `bin(i)` the 16-byte little-endian encoding.
* **Counters** — `J_i = J xor bin128(i)`, `r_i = r xor bin128(i)`,
  `i = 1..m` (XCTR convention).
* **Halves** — for a 2n-bit string `s`, `MSB_n(s)` is the leading 16 bytes,
  `LSB_n(s)` the trailing 16 bytes; in hash outputs `u||v` and `r||J`, the
  first-named half is the leading one.

The software accepts byte-string messages of length >= 16. The stated
security theorem covers messages of at least two blocks (32 bytes for
AES-128); the accepted 16–31-byte messages are outside that theorem's
scope. All benchmarked lengths satisfy the 32-byte minimum.
Tweaks are variable-length byte strings. For the C length encoding to
match the Python reference, callers must keep the tweak length below
`2^60` bytes; the C API does not explicitly check this bound.
Decryption uses the same mode routine with the roles of `h1`/`h2` swapped
(the structural symmetry from the paper).

On a fixed input domain with at most `L_enc` encoded 32-byte blocks per
hash input, the polynomial root bound gives `epsilon = L_enc / 2^256`
for uniformity and almost-XOR-universality. `L_enc` includes the length
prefix and encoded tweak as well as the message. The nonzero prefix and
unambiguous padding make the encoding injective within the stated limits.
The R3 hash is the same hash evaluated with an empty tweak and a 16-byte
message, and is included in this domain.

## Build and validate

Requires x86-64 with AES-NI + PCLMULQDQ, gcc, and Python 3 with
`pycryptodomex` for the specification. The default `-march=native` build
enables the VAES/VPCLMULQDQ path when the build target supports the required
features. There is no runtime CPU dispatch in the HCTR++ implementation;
the resulting binary must run on a compatible CPU.

```
python python/hctrpp.py                       # spec self-test
make kat                                      # regenerate testvectors/ from spec
make hctrpp_validation && ./hctrpp_validation # C vs spec: KATs + round-trips
```

`hctrpp_validation` checks two POLYVAL256 unit vectors, 18 Python-generated
mode KATs (encrypt / decrypt / in-place encryption), and 145 round-trips over
varied message and tweak lengths.

## Benchmark: HCTR++ vs BBB-DDD-AES vs HCTR+ vs CHCTR2 vs HCTR2-TwKD

`benchmark.c` compares selected BBB wide-block constructions in one binary
using a common encryption benchmark:

* **HCTR++** — this repository (16-byte tweak)
* **BBB-DDD-AES** — Intel's reference, *performance* variant
  (`vendor/bbb-ddd-aes-perf/`, MIT), 12-byte tweak as fixed by that code,
  zeroization disabled; two small benchmark patches are marked with
  `[benchmark patch]` comments
* **PHCTR+** — HCTR+ with PHash, linked directly from the authors'
  `../HCTR_PLUS` checkout (Deoxys-BC-128-256 based), 16-byte tweak
* **CHCTR2** and **HCTR2-TwKD** — the constructions of Chen et al.,
  ePrint 2026/085, compiled from the public implementation in the
  `../CHCTR-HCTR2TwKD` checkout through the adapter in `bench/`,
  each in two instantiations:
  * `-256`: AES-256 as the paper specifies, using the upstream algorithm
    routines through the benchmark adapter described below.
    CHCTR2 key `K1 || K2` (2 x 32 bytes), 16-byte tweak; TwKD 126-bit tweak
    (16 bytes, top two bits zero), KDF key `L` (32 bytes), tweak-dependent key
    `(E_L(00||T) ^ E_L(01||T)) || (E_L(00||T) ^ E_L(10||T))`.
  * `-128`: AES-128 variants for comparison with HCTR++, not part of the
    paper. CHCTR2 with two AES-128 keys; TwKD with an AES-128 `L` and the
    one-block CENC output `E_L(00||T) ^ E_L(01||T)` (the first half of the
    256-bit derivation) as the AES-128 HCTR2 key.

On MinGW, the upstream Linux-kernel assembly (SysV ABI, ELF) is built by
the Makefile as follows: it preprocesses the sources, rewrites the ELF-only
section directives for COFF, renames the entry points to `sysv_*`, and calls
them through GCC `sysv_abi` thunks (`bench/win64_sysv_thunks.c`). On Linux
the assembly links unchanged. Upstream's conformance suite cannot exercise
the accelerated paths on Windows, so the benchmark self-tests the build
before timing. It checks the 72 frozen upstream vectors (encrypt and decrypt)
through the accelerated path, and compares the accelerated path against
upstream's generic C path for both key sizes across 11 message lengths
(16 B to 64 KiB). CHCTR2 is checked at five tweak lengths; HCTR2-TwKD uses
its fixed 126-bit tweak interface. It also checks that CHCTR2 equals two
black-box HCTR2 calls, and that the TwKD-128 key equals the first half of
upstream's derivation.

Methodology (after the HCTR_PLUS benchmark): per data point, 16 samples,
each timing 128 consecutive encryptions after 1024 cache-warming calls.
One output byte is fed back into the input after each call. The upper
median sample (index 8 after sorting 16 samples) is selected, and the
smallest median of three full passes is reported for each table cell.
The unit is `rdtsc` time-stamp-counter (TSC) ticks per byte. The program's
existing `cycles` and `cpb` output labels refer to these TSC counts,
not processor core cycles at the current boosted frequency.

Long-lived key/context setup is excluded from the encryption measurements
and reported separately. HCTR2-TwKD derives its tweak-dependent key and
initializes its HCTR2 context inside each encryption call, so that work
is included in the table. Setup values use the same sampling and batch
procedure but are measured once, rather than over the three full
encryption passes.

SMT guard: a 4 KiB store-throughput probe is used as a relative heuristic
to reduce contention-related outliers. It compares the probe time with
125% of its fastest observed value before and after a sample. Waits and
retries are bounded: a sample is accepted after at most eight retries
even if the probe remains slow, and repeated wait timeouts disable the
guard. The run reports retries, timeouts, and the probe baseline
(47 TSC ticks in the reported measurement). Persistent contention can
also affect calibration, so the probe does not establish that the sibling
thread is idle. The benchmark does not itself set CPU affinity or
explicitly serialize its `rdtsc` reads.

```
make benchmark && ./benchmark
```

Needs the sibling checkouts `../HCTR_PLUS` and `../CHCTR-HCTR2TwKD`, and
Python 3 to convert the latter's frozen test vectors.

### Results

AMD Ryzen 7 9800X3D (Zen 5), gcc 15.2.0 (MSYS2), `-O3 -march=native`,
Windows 11, with the HCTR++ VAES/VPCLMULQDQ path enabled.

Encryption, TSC ticks per byte:

| Message bytes | HCTR++ | BBB-DDD-AES | PHCTR+ | CHCTR2-128 | CHCTR2-256 | TwKD-128 | TwKD-256 |
|--------------:|-------:|------------:|-------:|-----------:|-----------:|---------:|---------:|
|           512 |   3.73 |        1.99 |   1.78 |       2.36 |       2.64 |     2.86 |     3.36 |
|          1024 |   2.75 |        1.78 |   1.31 |       2.18 |       2.44 |     2.06 |     2.36 |
|          2048 |   2.27 |        1.76 |   1.08 |       2.09 |       2.33 |     1.65 |     1.87 |
|          4096 |   2.02 |        1.65 |   0.97 |       2.04 |       2.28 |     1.45 |     1.62 |
|          8192 |   1.90 |        1.53 |   0.91 |       2.03 |       2.27 |     1.36 |     1.49 |
|         16384 |   1.85 |        1.48 |   0.88 |       2.02 |       2.25 |     1.31 |     1.44 |
|         32768 |   1.82 |        1.45 |   0.87 |       2.03 |       2.28 |     1.29 |     1.41 |
|         65536 |   1.80 |        1.45 |   0.88 |       2.03 |       2.27 |     1.27 |     1.40 |

Key/context setup, TSC ticks: HCTR++ 373, BBB-DDD-AES 153, PHCTR+ 762,
CHCTR2-128 148595, CHCTR2-256 149466, TwKD-128 220, TwKD-256 315.
For HCTR2-TwKD, 220/315 measure only initialization of the long-lived
KDF key schedule. They do not measure the complete per-message key
derivation and HCTR2 setup, which are included in the encryption table.

All columns come from a single run. Three runs of this build agreed within
+-0.03 TSC ticks per byte in every cell.

Notes:

* HCTR++ computes an AES-128 key schedule **plus** one GF(2^256)
  multiplication per 16-byte counter block (the R3 re-keying), yet lands within
  ~25% of BBB-DDD-AES at large messages. The VAES path computes the
  re-keying hash, key schedule, and AES for four blocks lane-parallel in
  zmm registers; message hashing uses 4-block aggregated POLYVAL256 with
  precomputed key powers. The field multiply is a POLYVAL-style Montgomery
  product `a*b*x^-256`: modulo the reciprocal polynomial,
  `1 = x^256 + C*x^192` for `C = x^62 + x^59 + x^54`. The scalar C
  implementation uses four CLMULs for reduction on top of the 12 for the
  256x256 product, without `x^-256` key premultiplication. Python instead
  pre-multiplies the key because its multiplication routine returns the
  ordinary field product.
* HCTR++ and BBB-DDD-AES numbers are stable across runs and builds (within
  0.03 TSC ticks per byte from 1 KiB up). PHCTR+ is sensitive to code layout: builds of
  byte-identical object code (different link order, or unrelated changes
  elsewhere in the binary) measure between 0.85 and 1.12 TSC ticks per byte
  at 64 KiB. The measured build gives 0.85-0.88 TSC ticks per byte at 64 KiB.
* This CHCTR2 implementation has a bulk cost of 2 AES calls and 3 GF(2^128)
  multiplications per block; the
  two middle hash layers are merged into one pass over precomputed
  `H1^j ^ H2^j`. Its setup (~150k TSC ticks, once per key) is dominated by
  that implementation-specific 4104-entry table. Inputs above ~64 KiB fall back to two passes
  (4 multiplications per block); all measured sizes use the merged pass.
* HCTR2-TwKD has HCTR2's bulk per-block cost (1 AES call, 2
  multiplications), but derives and schedules its tweak-dependent key on
  every encryption call: 3 KDF AES calls (2 for TwKD-128), AES key
  expansion, and initialization of HCTR2 subkeys and POLYVAL key powers.
  Reusing a tweak gives the same derived key, although the benchmark
  recomputes it on each call. This fixed per-call work contributes to the
  higher cost per byte on short messages; it is included in the table.
* At 64 KiB, CHCTR2-256 / TwKD-256 = 1.62. Upstream's own WSL2
  measurement on this machine gives 1.61; the paper reports 1.67 on Zen 5.
  AES-256 costs these modes 10-12% at 64 KiB against AES-128.
* PHCTR+ uses Deoxys-BC-128-256; HCTR++ and BBB-DDD-AES use AES-128.
  The measurements therefore reflect different primitive choices and
  implementations.
* Security guarantees apply under different models and resource bounds.
  In particular, HCTR++ has a beyond-birthday-bound guarantee in the
  ideal-cipher model under the stated hash, message-length,
  primitive-query, and tweak-repetition conditions. The AES-128
  CHCTR2/TwKD benchmark variants are not the instantiations analyzed in
  the cited paper.
* The benchmark measures encryption throughput only. Decryption is
  exercised by correctness checks; its throughput was not measured.
  The reported performance evaluation also excludes messages shorter
  than 512 bytes and other processor/operating-system configurations.

## Licenses

This implementation, including `bench/`: MIT. `vendor/bbb-ddd-aes-perf/` is
Intel's MIT-licensed code with marked benchmark patches. The HCTR_PLUS and
CHCTR-HCTR2TwKD sources are linked from the sibling checkouts, not copied.
The latter's x86-64 assembly comes from the Linux kernel and is GPLv2 (one
file dual GPLv2/BSD-3). The `benchmark` binary links it, so redistributing
that binary must follow GPLv2.
