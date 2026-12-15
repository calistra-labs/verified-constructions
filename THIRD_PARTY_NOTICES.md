# Third-Party Notices and Upstream Attributions

All original constructions, standalone strict ISO C11 verifiers, and documentation in this
repository are released under the MIT License (see `LICENSE`). Upstream baselines and
public benchmark instances included for offline verification retain their original notices:

1. **AES S-Box Upstream Provenance (`aes-sbox/`)**
   - `aes-sbox-a33-ad8-g101-gd37-xx68-7.circ.txt` (101 gates, depth 37) is derived by
     depth rebalancing and fanout resubstitution from the 101-gate, depth-44 circuit
     submitted by `@chunfeng11221` (alias `qingfengmu`) in
     `https://github.com/few-shots/few-shots/pull/31` (commit `8c4074482965`,
     2026-10-29, dedicated to the public domain under **CC0 1.0 Universal**).
   - `aes-sbox-a32-ad7-g102-gd27-xx70-8.circ.txt`, `aes-sbox-a32-ad7-g103-gd26-xx71-9.circ.txt`,
     and `aes-sbox-a32-ad7-g104-gd25-xx72-8.circ.txt` reuse the 13-gate `GF(2^4)`
     inversion core from NIST's `aes-sbox-a32-ad7-g103-gd32-xx71-10.circ.txt` in
     `https://github.com/usnistgov/Circuits` (commit `12030e3`, 2026-11-26, NIST
     public-domain work).
   - All `a32-ad5` and `a33-ad4` circuits were synthesized independently.

2. **Exact Ternary Matrix Multiplication Baselines (`matrix-multiplication/`)**
   - Prior published ternary additive-complexity baselines audited against
     `https://github.com/dronperminov/FastMatrixMultiplication` (commit `b9778e8`,
     2026-12-04): `<3,4,4>` rank 38 = 123 additions (Perminov), `<4,4,6>` rank 73 = 243
     additions (Stapleton / Perminov), and `<4,5,5>` rank 76 = 256 additions
     (mizar-107 / Perminov).
