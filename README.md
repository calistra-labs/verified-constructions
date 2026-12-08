# Calistra Labs — Verified World-Record Constructions

**Chance Kremer · Calistra Labs · December 7, 2026**

Strictly unbeaten, independently verifiable discrete constructions across four domains,
each paired with a zero-dependency strict ISO C11 verifier (`gcc` + `clang`
`-O2 -std=c11 -pedantic-errors -Wall -Wextra -Werror`) and active tamper-rejection checks:

1. **FIPS-197 AES S-Box (`aes-sbox/`)** — 11 strictly mutually non-dominated circuits
   over `{AND, XOR, XNOR}` (0 NOT, NCFF-0.1-2026), led by **101 gates at depth 35**
   (`33 AND, AD=7`, cutting depth `-9` from Few Shots PR #31's 101g/depth-44 record) and
   **102 gates at depth 27** (`32 AND`, smallest known `A = 32` circuit, `-1` gate and
   `-5` depth vs. NIST `usnistgov/Circuits`).
2. **Exact Ternary Matrix Multiplication (`matrix-multiplication/`)** — Three exact
   $\mathbb{Z}_T = \{-1, 0, +1\}$ addition-reduced schedules (zero scales, zero divisions)
   strictly beating `dronperminov/FastMatrixMultiplication` (Dec 4, 2026) at optimal
   published ternary rank: `<3,4,4>` rank 38 (**121** vs. 123), `<4,4,6>` rank 73
   (**241** vs. 243), and `<4,5,5>` rank 76 (**252** vs. 256).
3. **NIST Binary-Field `GF(2^m)` Bilinear Multiplication (`gf2m-multiplication/`)** —
   Explicit `GF(2)` bilinear decompositions for NIST B-163 (**871** vs. 906), B-233
   (**1,278** vs. 1,340/1,341), and B-283 (**1,579** vs. 1,667/1,668), beating both
   live QArena `/b/andcount` records and Ballet–Bonnecaze–Tukumuli (2013) bounds.
4. **Quantum Circuit Tensor-Network Contraction (`tensor-contraction/`)** — Exact
   sliced contraction trees strictly beating live QArena `/b/tnc` records across
   Zuchongzhi 3.0 83q 32c (**`8.48e27`** vs. `3.81e28`), IBM Nighthawk r2 61q 36c
   (**`5.12e26`** vs. `7.86e26`), Quantinuum H2-2 49q `t=2` (**`8.79e8`** vs. `9.37e8`),
   and Google Sycamore 53q 14c (**`5.995e13`** vs. `6.21e13`).

---

## One-Command Offline Verification (Zero Dependencies)

```sh
sh verify_all.sh
```

`verify_all.sh` validates `SHA256SUMS`, compiles every standalone ISO C11 verifier under
both `gcc` and `clang` with `-O2 -std=c11 -pedantic-errors -Wall -Wextra -Werror`,
replays every mathematical identity from scratch, and verifies active tamper rejection.

---

## 1. FIPS-197 AES S-Box (`aes-sbox/`)

Strict 2-input `{AND, XOR, XNOR}` basis (`0 NOT`), MSB-first (`x0:x7` / `y0:y7`),
NCFF-0.1-2026 format. Audited against both `usnistgov/Circuits` (`12030e3`, 2026-11-26,
plus open PRs #1–#2) and `few-shots/few-shots` PR #31 (`8c4074482965`, 2026-10-29,
101 gates / 33 AND / depth 44, CC0 1.0):

| File (`aes-sbox/data/slp/aes/aes-sbox/`) | A | AD | G | GD | XOR | XNOR | Comparison (Dec 6, 2026) |
|---|---:|---:|---:|---:|---:|---:|---|
| `aes-sbox-a33-ad7-g101-gd35-xx68-15.circ.txt` | **33** | **7** | **101** | **35** | 53 | 15 | Ties overall 101g minimum (`few-shots` PR #31, CC0); **`-9` depth, `-1` AD** (`44 -> 35`, `AD 8 -> 7`) |
| `aes-sbox-a32-ad7-g102-gd27-xx70-8.circ.txt` | **32** | **7** | **102** | **27** | 62 | 8 | Smallest known `A=32` circuit (`-1` gate, `-5` depth vs. NIST `a32-ad7-g103-gd32`; `-8` depth vs. 101g) |
| `aes-sbox-a32-ad7-g103-gd26-xx71-9.circ.txt` | **32** | **7** | **103** | **26** | 62 | 9 | Strictly dominates NIST `a32-ad7-g103-gd32` (**`-6` depth**) |
| `aes-sbox-a32-ad7-g104-gd25-xx72-8.circ.txt` | **32** | **7** | **104** | **25** | 64 | 8 | Non-dominated `A=32, GD=25` point (`-5` depth vs. NIST `a32-ad5-g104-gd30`) |
| `aes-sbox-a32-ad5-g104-gd28-xx72-8.circ.txt` | **32** | **5** | **104** | **28** | 64 | 8 | Strictly dominates NIST `a32-ad5-g104-gd30` (**`-2` depth**) |
| `aes-sbox-a32-ad5-g105-gd25-xx73-8.circ.txt` | **32** | **5** | **105** | **25** | 65 | 8 | Strictly dominates NIST `a32-ad5-g105-gd26` (**`-1` depth**) |
| `aes-sbox-a33-ad4-g105-gd24-xx72-4.circ.txt` | **33** | **4** | **105** | **24** | 68 | 4 | Strictly dominates NIST `a33-ad4-g105-gd25` (**`-1` depth**) |
| `aes-sbox-a33-ad4-g106-gd21-xx73-4.circ.txt` | **33** | **4** | **106** | **21** | 69 | 4 | Strictly dominates NIST `a33-ad4-g106-gd22` (**`-1` depth**) |
| `aes-sbox-a33-ad4-g107-gd19-xx74-3.circ.txt` | **33** | **4** | **107** | **19** | 71 | 3 | Strictly dominates NIST `a33-ad4-g107-gd20` (**`-1` depth**) |
| `aes-sbox-a33-ad4-g110-gd18-xx77-5.circ.txt` | **33** | **4** | **110** | **18** | 72 | 5 | Strictly dominates NIST `a33-ad4-g110-gd20` (**`-2` depth**) |
| `aes-sbox-a33-ad4-g113-gd17-xx80-5.circ.txt` | **33** | **4** | **113** | **17** | 75 | 5 | New non-dominated point between NIST `a33-ad4-g110-gd20` and `a33-ad4-g115-gd15` |

---

## 2. Exact Ternary Matrix Multiplication (`matrix-multiplication/`)

Exact bilinear decompositions over $\mathbb{Z}_T = \{-1, 0, +1\}$ (zero scalar scales,
zero divisions) audited against `dronperminov/FastMatrixMultiplication` (`b9778e8`,
2026-12-04, plus open PR #28):

| Shape | Rank $R$ | Published Best Adds ($U/V/W$) | **Calistra Adds ($U/V/W$)** | Improvement | Exact Basis Checks |
|---|---:|---:|---:|---:|---:|
| `<3, 4, 4>` | 38 | 123 (`28 / 36 / 59`, Perminov) | **121** (`30 / 38 / 53`) | **-2 adds** | 2,304 / 2,304 |
| `<4, 4, 6>` | 73 | 243 (`58 / 66 / 119`, Stapleton / Perminov) | **241** (`56 / 68 / 117`) | **-2 adds** | 9,216 / 9,216 |
| `<4, 5, 5>` | 76 | 256 (`64 / 72 / 120`, mizar-107 / Perminov) | **252** (`60 / 74 / 118`) | **-4 adds** | 10,000 / 10,000 |

*(By Tellegen duality, rotating `<4, 5, 5>` to `<5, 4, 5>` yields 247 additions at rank 76 vs. 251 published; only canonical `<4, 5, 5>` is packaged so nothing is double-counted.)*

---

## 3. NIST Binary-Field `GF(2^m)` Bilinear Multiplication (`gf2m-multiplication/`)

Exhaustively verified across all `39,645,271` exact `GF(2)` tensor entries by
`gf2m-multiplication/verify_gf2m.c`:

| File | Field & Reduction Polynomial | Live QArena #1 / BBT 2013 | **Calistra Products `r`** | Improvement | Linear XORs |
|---|---|---:|---:|---:|---:|
| `mult-163.json` | `GF(2^163)`, `x^163 + x^7 + x^6 + x^3 + 1` | 906 / 906 | **871** | **-35** | 209,304 |
| `mult-233.json` | `GF(2^233)`, `x^233 + x^74 + 1` | 1,341 / 1,340 | **1,278** | **-62** | 443,772 |
| `mult-283.json` | `GF(2^283)`, `x^283 + x^12 + x^7 + x^5 + 1` | 1,667 / 1,668 | **1,579** | **-88** | 666,333 |

---

## 4. Quantum Circuit Tensor-Network Contraction (`tensor-contraction/`)

Verified in exact 512-bit integer arithmetic (zero floating-point rounding) by
`tensor-contraction/verify_tnc.c` against live `qarena.ai/b/tnc` records (Dec 6, 2026):

| File | Benchmark Circuit | Slices | Live QArena #1 | **Calistra Multiplications** | Peak Storage | Cap |
|---|---|---:|---:|---:|---:|---:|
| `z3-m32-cap56.json` | Zuchongzhi 3.0 83q 32c | 29 | `3.81e28` | **`8475905260587092789222703104`** (`8.48e27`) | `54043195528458128` | `2^56` |
| `nighthawk61-m36-cap48.json` | IBM Nighthawk r2 61q 36c | 31 | `7.86e26` | **`511659313281485258356686848`** (`5.12e26`) | `211106233061128` | `2^48` |
| `lgt49-t2-cap33.json` | Quantinuum H2-2 49q `t=2` | 0 | `9.37e8` | **`878579056`** (`8.79e8`) | `8390864` | `2^33` |
| `syc-14-cap30.json` | Google Sycamore 53q 14c | 10 | `6.21e13` | **`59950090149888`** (`5.995e13`) | `805308468` | `2^30` |

---

## Contact

Calistra Labs (`contact@calistra.org`)
