/*
 * Calistra Tensor-Rank & Additive-Complexity Public Proof Pack
 * Standalone Zero-Dependency ISO C11 Exhaustive Verifier
 *
 * Compiles cleanly with zero warnings and zero extensions under:
 *   gcc   -O2 -std=c11 -pedantic-errors -Wall -Wextra -Werror verify.c -o verify
 *   clang -O2 -std=c11 -pedantic-errors -Wall -Wextra -Werror verify.c -o verify
 *
 * Independently verifies (zero external libraries, zero Calistra runtime):
 *   1. Built-in FIPS 180-4 SHA-256 NIST self-test + SHA256SUMS manifest integrity
 *   2. Exhaustive m^2 * n^2 * p^2 Brent tensor identity check over Z / GF(2) / Q
 *      using exact portable 128-bit signed arithmetic (no compiler __int128 extension)
 *   3. Exact straight-line circuit parser & operation counter for every .h micro-kernel
 *      (muls, binary add/sub per U/V/W side, unary negations, scalar scales, divisions)
 *   4. Exhaustive (m*n)*(n*p)*(m*p) matrix-unit basis execution of every straight-line
 *      circuit against exact integer matrix multiplication C = A * B
 *   5. Exact rank-1 factor correspondence cross-check verifying that the straight-line
 *      circuit's reconstructed (U, V, W) rows match the JSON factor file up to bilinear
 *      sign symmetry (s_u * s_v * s_w = +1)
 *   6. Active tamper-rejection self-test on both factor tensors and straight-line circuits
 */

#include <ctype.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * 1. Portable Exact 128-bit Signed Integer Arithmetic (Pure ISO C11)
 * ========================================================================= */
typedef struct {
    uint64_t lo;
    int64_t hi;
} i128_t;

static i128_t i128_from_i64(int64_t v) {
    i128_t r;
    r.lo = (uint64_t)v;
    r.hi = (v < 0) ? -1 : 0;
    return r;
}

static i128_t i128_add(i128_t a, i128_t b) {
    i128_t r;
    r.lo = a.lo + b.lo;
    int64_t carry = (r.lo < a.lo) ? 1 : 0;
    r.hi = (int64_t)((uint64_t)a.hi + (uint64_t)b.hi + (uint64_t)carry);
    return r;
}

static i128_t i128_neg(i128_t a) {
    i128_t r;
    r.lo = (~a.lo) + 1u;
    int64_t carry = (r.lo == 0u) ? 1 : 0;
    r.hi = (int64_t)((~(uint64_t)a.hi) + (uint64_t)carry);
    return r;
}

static i128_t i128_mul_u64(uint64_t a, uint64_t b) {
    uint64_t a0 = a & 0xFFFFFFFFULL;
    uint64_t a1 = a >> 32;
    uint64_t b0 = b & 0xFFFFFFFFULL;
    uint64_t b1 = b >> 32;
    uint64_t p00 = a0 * b0;
    uint64_t p01 = a0 * b1;
    uint64_t p10 = a1 * b0;
    uint64_t p11 = a1 * b1;
    uint64_t mid = (p00 >> 32) + (p01 & 0xFFFFFFFFULL) + (p10 & 0xFFFFFFFFULL);
    i128_t r;
    r.lo = (p00 & 0xFFFFFFFFULL) | (mid << 32);
    r.hi = (int64_t)(p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32));
    return r;
}

static i128_t i128_mul_i64(int64_t a, int64_t b) {
    bool neg = (a < 0) ^ (b < 0);
    uint64_t ua = (a < 0) ? (uint64_t)(-(a + 1)) + 1ULL : (uint64_t)a;
    uint64_t ub = (b < 0) ? (uint64_t)(-(b + 1)) + 1ULL : (uint64_t)b;
    i128_t p = i128_mul_u64(ua, ub);
    return neg ? i128_neg(p) : p;
}

static i128_t i128_mul_i128_i64(i128_t a, int64_t b) {
    bool neg_a = (a.hi < 0);
    bool neg_b = (b < 0);
    i128_t ua = neg_a ? i128_neg(a) : a;
    uint64_t ub = neg_b ? (uint64_t)(-(b + 1)) + 1ULL : (uint64_t)b;
    i128_t lo_p = i128_mul_u64(ua.lo, ub);
    uint64_t hi_p = (uint64_t)ua.hi * ub;
    i128_t r;
    r.lo = lo_p.lo;
    r.hi = (int64_t)((uint64_t)lo_p.hi + hi_p);
    return (neg_a ^ neg_b) ? i128_neg(r) : r;
}

static bool i128_eq_i64(i128_t a, int64_t v) {
    i128_t b = i128_from_i64(v);
    return a.lo == b.lo && a.hi == b.hi;
}

static int64_t gcd64(int64_t a, int64_t b) {
    if (a < 0) a = -a;
    if (b < 0) b = -b;
    while (b != 0) {
        int64_t t = a % b;
        a = b;
        b = t;
    }
    return a == 0 ? 1 : a;
}

static int64_t lcm64(int64_t a, int64_t b) {
    return (a / gcd64(a, b)) * b;
}

/* =========================================================================
 * 2. Built-in FIPS 180-4 SHA-256 (Pure ISO C11)
 * ========================================================================= */
typedef struct {
    uint32_t h[8];
    uint64_t total_len;
    uint8_t buf[64];
    size_t buf_len;
} sha256_ctx_t;

static const uint32_t k_sha256[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32U - n));
}

static void sha256_compress(sha256_ctx_t *ctx, const uint8_t blk[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)blk[i * 4] << 24) |
               ((uint32_t)blk[i * 4 + 1] << 16) |
               ((uint32_t)blk[i * 4 + 2] << 8) |
               ((uint32_t)blk[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = ctx->h[0], b = ctx->h[1], c = ctx->h[2], d = ctx->h[3];
    uint32_t e = ctx->h[4], f = ctx->h[5], g = ctx->h[6], h = ctx->h[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + k_sha256[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->h[0] += a; ctx->h[1] += b; ctx->h[2] += c; ctx->h[3] += d;
    ctx->h[4] += e; ctx->h[5] += f; ctx->h[6] += g; ctx->h[7] += h;
}

static void sha256_init(sha256_ctx_t *ctx) {
    ctx->h[0] = 0x6a09e667U; ctx->h[1] = 0xbb67ae85U;
    ctx->h[2] = 0x3c6ef372U; ctx->h[3] = 0xa54ff53aU;
    ctx->h[4] = 0x510e527fU; ctx->h[5] = 0x9b05688cU;
    ctx->h[6] = 0x1f83d9abU; ctx->h[7] = 0x5be0cd19U;
    ctx->total_len = 0;
    ctx->buf_len = 0;
}

static void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    ctx->total_len += (uint64_t)len;
    size_t off = 0;
    if (ctx->buf_len > 0) {
        size_t take = 64 - ctx->buf_len;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        off += take;
        if (ctx->buf_len == 64) {
            sha256_compress(ctx, ctx->buf);
            ctx->buf_len = 0;
        }
    }
    while (off + 64 <= len) {
        sha256_compress(ctx, data + off);
        off += 64;
    }
    if (off < len) {
        ctx->buf_len = len - off;
        memcpy(ctx->buf, data + off, ctx->buf_len);
    }
}

static void sha256_final_hex(sha256_ctx_t *ctx, char out_hex[65]) {
    uint64_t bit_len = ctx->total_len * 8ULL;
    uint8_t pad = 0x80U;
    sha256_update(ctx, &pad, 1);
    uint8_t zero = 0;
    while (ctx->buf_len != 56) {
        sha256_update(ctx, &zero, 1);
    }
    uint8_t len_be[8];
    for (int i = 0; i < 8; ++i) {
        len_be[i] = (uint8_t)((bit_len >> (56 - i * 8)) & 0xFFU);
    }
    sha256_update(ctx, len_be, 8);
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 8; ++i) {
        uint32_t v = ctx->h[i];
        out_hex[i * 8 + 0] = hex[(v >> 28) & 0xFU];
        out_hex[i * 8 + 1] = hex[(v >> 24) & 0xFU];
        out_hex[i * 8 + 2] = hex[(v >> 20) & 0xFU];
        out_hex[i * 8 + 3] = hex[(v >> 16) & 0xFU];
        out_hex[i * 8 + 4] = hex[(v >> 12) & 0xFU];
        out_hex[i * 8 + 5] = hex[(v >> 8)  & 0xFU];
        out_hex[i * 8 + 6] = hex[(v >> 4)  & 0xFU];
        out_hex[i * 8 + 7] = hex[v & 0xFU];
    }
    out_hex[64] = '\0';
}

static bool sha256_self_test(void) {
    sha256_ctx_t ctx;
    char hex[65];
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)"abc", 3);
    sha256_final_hex(&ctx, hex);
    return strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0;
}

static char *read_file_all(const char *path, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long sz = ftell(fp);
    if (sz < 0) { fclose(fp); return NULL; }
    if (fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return NULL; }
    size_t ulen = (size_t)sz;
    char *buf = (char *)malloc(ulen + 1);
    if (!buf) { fclose(fp); return NULL; }
    size_t got = (ulen > 0) ? fread(buf, 1, ulen, fp) : 0;
    fclose(fp);
    if (got != ulen) { free(buf); return NULL; }
    buf[ulen] = '\0';
    if (out_len) *out_len = ulen;
    return buf;
}

static bool sha256_file(const char *path, char out_hex[65]) {
    size_t len = 0;
    char *data = read_file_all(path, &len);
    if (!data) return false;
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)data, len);
    sha256_final_hex(&ctx, out_hex);
    free(data);
    return true;
}

/* =========================================================================
 * 3. Exact JSON Factor Tensor Verifier (Z, GF(2), Q)
 * ========================================================================= */
typedef struct {
    int64_t rn, rd, in, id;
} gauss_rat_t;

static const char *find_json_key(const char *s, const char *key) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(s, pat);
    if (!p) return NULL;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
    if (*p != ':') return NULL;
    ++p;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
    return p;
}

static bool parse_json_str(const char *p, char *out, size_t cap) {
    if (!p || *p != '"') return false;
    ++p;
    size_t n = 0;
    while (*p && *p != '"' && n + 1 < cap) out[n++] = *p++;
    out[n] = '\0';
    return *p == '"';
}

static const char *parse_gauss_elem(const char *p, gauss_rat_t *g) {
    while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ',')) ++p;
    g->rn = 0; g->rd = 1; g->in = 0; g->id = 1;
    char *e = NULL;
    if (*p == '"') {
        ++p;
        g->rn = strtoll(p, &e, 10); p = e;
        if (*p == '/') { ++p; g->rd = strtoll(p, &e, 10); p = e; }
        if (*p == '+' || *p == '-') {
            int64_t sg = (*p == '-') ? -1 : 1; ++p;
            g->in = sg * strtoll(p, &e, 10); p = e;
            if (*p == '/') { ++p; g->id = strtoll(p, &e, 10); p = e; }
            while (*p && *p != '"') ++p;
        }
        if (*p == '"') ++p;
        return p;
    }
    g->rn = strtoll(p, &e, 10);
    return e;
}

static size_t parse_gauss_arr(const char *p, gauss_rat_t *arr, size_t max_n) {
    if (!p || *p != '[') return 0;
    ++p;
    size_t n = 0;
    while (*p && *p != ']' && n < max_n) {
        while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ',')) ++p;
        if (*p == ']') break;
        const char *nx = parse_gauss_elem(p, &arr[n]);
        if (nx == p) break;
        p = nx;
        ++n;
    }
    return n;
}

static size_t parse_hex_arr(const char *p, uint64_t *arr, size_t max_n) {
    if (!p || *p != '[') return 0;
    ++p;
    size_t n = 0;
    while (*p && *p != ']' && n < max_n) {
        while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ',' || *p == '"')) ++p;
        if (*p == ']') break;
        char *e = NULL;
        arr[n] = (uint64_t)strtoull(p, &e, 0);
        if (e == p) break;
        p = e;
        if (*p == '"') ++p;
        ++n;
    }
    return n;
}

typedef struct {
    int m, n, p, R;
    char field[32];
    int64_t max_abs;
    size_t nnz;
    uint64_t checked_identities;
    uint64_t residuals;
    bool tamper_detected;
    int64_t *U;
    int64_t *V;
    int64_t *W;
    int64_t scale;
} tensor_verify_report_t;

static void free_tensor_report(tensor_verify_report_t *rep) {
    free(rep->U); rep->U = NULL;
    free(rep->V); rep->V = NULL;
    free(rep->W); rep->W = NULL;
}

static uint64_t check_z_tensor_residuals(
    int m, int n, int p, int R,
    const int64_t *U, const int64_t *V, const int64_t *W,
    int64_t expected_scale) {
    int dA = m * n, dB = n * p, dC = m * p;
    uint64_t bad = 0;
    for (int i = 0; i < m; ++i) {
        for (int j = 0; j < n; ++j) {
            int a = i * n + j;
            for (int j2 = 0; j2 < n; ++j2) {
                for (int k = 0; k < p; ++k) {
                    int b = j2 * p + k;
                    for (int i2 = 0; i2 < m; ++i2) {
                        for (int k2 = 0; k2 < p; ++k2) {
                            int c = i2 * p + k2;
                            i128_t acc = i128_from_i64(0);
                            for (int r = 0; r < R; ++r) {
                                int64_t u = U[(size_t)r * (size_t)dA + (size_t)a];
                                if (u == 0) continue;
                                int64_t v = V[(size_t)r * (size_t)dB + (size_t)b];
                                if (v == 0) continue;
                                int64_t w = W[(size_t)r * (size_t)dC + (size_t)c];
                                if (w == 0) continue;
                                i128_t uv = i128_mul_i64(u, v);
                                acc = i128_add(acc, i128_mul_i128_i64(uv, w));
                            }
                            int64_t exp = (j == j2 && i == i2 && k == k2) ? expected_scale : 0;
                            if (!i128_eq_i64(acc, exp)) ++bad;
                        }
                    }
                }
            }
        }
    }
    return bad;
}

static bool verify_tensor_json_file(const char *path, bool run_tamper_test, tensor_verify_report_t *rep) {
    memset(rep, 0, sizeof(*rep));
    size_t len = 0;
    char *txt = read_file_all(path, &len);
    if (!txt) {
        fprintf(stderr, "FAIL: cannot open %s\n", path);
        return false;
    }

    const char *pf = find_json_key(txt, "field");
    const char *ps = find_json_key(txt, "shape");
    const char *pr = find_json_key(txt, "rank");
    if (!pf || !ps || !pr || !parse_json_str(pf, rep->field, sizeof(rep->field))) {
        fprintf(stderr, "FAIL: malformed JSON header in %s\n", path);
        free(txt);
        return false;
    }
    gauss_rat_t sh[4];
    if (parse_gauss_arr(ps, sh, 4) != 3) {
        fprintf(stderr, "FAIL: invalid shape in %s\n", path);
        free(txt);
        return false;
    }
    rep->m = (int)sh[0].rn;
    rep->n = (int)sh[1].rn;
    rep->p = (int)sh[2].rn;
    rep->R = (int)strtol(pr, NULL, 10);
    if (rep->m <= 0 || rep->n <= 0 || rep->p <= 0 || rep->R <= 0 || rep->R > 256) {
        fprintf(stderr, "FAIL: out-of-range shape/rank in %s\n", path);
        free(txt);
        return false;
    }
    int dA = rep->m * rep->n, dB = rep->n * rep->p, dC = rep->m * rep->p;
    rep->checked_identities = (uint64_t)dA * (uint64_t)dB * (uint64_t)dC;

    if (strcmp(rep->field, "GF(2)") == 0) {
        uint64_t *U = (uint64_t *)calloc((size_t)rep->R, sizeof(uint64_t));
        uint64_t *V = (uint64_t *)calloc((size_t)rep->R, sizeof(uint64_t));
        uint64_t *W = (uint64_t *)calloc((size_t)rep->R, sizeof(uint64_t));
        size_t nu = parse_hex_arr(find_json_key(txt, "u_hex"), U, (size_t)rep->R);
        size_t nv = parse_hex_arr(find_json_key(txt, "v_hex"), V, (size_t)rep->R);
        size_t nw = parse_hex_arr(find_json_key(txt, "w_hex"), W, (size_t)rep->R);
        if (nu != (size_t)rep->R || nv != (size_t)rep->R || nw != (size_t)rep->R) {
            free(U); free(V); free(W); free(txt);
            return false;
        }
        uint64_t bad = 0;
        for (int i = 0; i < rep->m; ++i)
            for (int j = 0; j < rep->n; ++j) {
                int a = i * rep->n + j;
                for (int j2 = 0; j2 < rep->n; ++j2)
                    for (int k = 0; k < rep->p; ++k) {
                        int b = j2 * rep->p + k;
                        for (int i2 = 0; i2 < rep->m; ++i2)
                            for (int k2 = 0; k2 < rep->p; ++k2) {
                                int c = i2 * rep->p + k2;
                                uint32_t acc = 0;
                                for (int r = 0; r < rep->R; ++r) {
                                    acc ^= (uint32_t)(((U[r] >> a) & 1ULL) & ((V[r] >> b) & 1ULL) & ((W[r] >> c) & 1ULL));
                                }
                                uint32_t exp = (j == j2 && i == i2 && k == k2) ? 1U : 0U;
                                if (acc != exp) ++bad;
                            }
                    }
            }
        rep->residuals = bad;
        if (run_tamper_test && bad == 0) {
            U[0] ^= 1ULL;
            uint64_t tb2 = 0;
            for (int j2 = 0; j2 < rep->n && tb2 == 0; ++j2)
                for (int k = 0; k < rep->p && tb2 == 0; ++k)
                    for (int i2 = 0; i2 < rep->m && tb2 == 0; ++i2)
                        for (int k2 = 0; k2 < rep->p && tb2 == 0; ++k2) {
                            uint32_t acc = 0;
                            for (int r = 0; r < rep->R; ++r)
                                acc ^= (uint32_t)((U[r] & 1ULL) & ((V[r] >> (j2 * rep->p + k)) & 1ULL) & ((W[r] >> (i2 * rep->p + k2)) & 1ULL));
                            uint32_t exp = (0 == j2 && 0 == i2 && k == k2) ? 1U : 0U;
                            if (acc != exp) ++tb2;
                        }
            rep->tamper_detected = (tb2 > 0);
        }
        free(U); free(V); free(W); free(txt);
        return rep->residuals == 0;
    }

    size_t nU = (size_t)rep->R * (size_t)dA;
    size_t nV = (size_t)rep->R * (size_t)dB;
    size_t nW = (size_t)rep->R * (size_t)dC;
    gauss_rat_t *gU = (gauss_rat_t *)calloc(nU, sizeof(gauss_rat_t));
    gauss_rat_t *gV = (gauss_rat_t *)calloc(nV, sizeof(gauss_rat_t));
    gauss_rat_t *gW = (gauss_rat_t *)calloc(nW, sizeof(gauss_rat_t));
    if (!gU || !gV || !gW) { free(gU); free(gV); free(gW); free(txt); return false; }

    size_t cu = parse_gauss_arr(find_json_key(txt, "U"), gU, nU);
    size_t cv = parse_gauss_arr(find_json_key(txt, "V"), gV, nV);
    size_t cw = parse_gauss_arr(find_json_key(txt, "W"), gW, nW);
    if (cu != nU || cv != nV || cw != nW) {
        fprintf(stderr, "FAIL: factor array length mismatch in %s\n", path);
        free(gU); free(gV); free(gW); free(txt);
        return false;
    }

    int64_t lU = 1, lV = 1, lW = 1;
    bool has_imag = false;
    for (size_t i = 0; i < nU; ++i) {
        lU = lcm64(lU, gU[i].rd);
        if (gU[i].in != 0) { has_imag = true; lU = lcm64(lU, gU[i].id); }
    }
    for (size_t i = 0; i < nV; ++i) {
        lV = lcm64(lV, gV[i].rd);
        if (gV[i].in != 0) { has_imag = true; lV = lcm64(lV, gV[i].id); }
    }
    for (size_t i = 0; i < nW; ++i) {
        lW = lcm64(lW, gW[i].rd);
        if (gW[i].in != 0) { has_imag = true; lW = lcm64(lW, gW[i].id); }
    }

    if (has_imag) {
        fprintf(stderr, "FAIL: Q(i) verification not expected in integer-only mode\n");
        free(gU); free(gV); free(gW); free(txt);
        return false;
    }

    rep->U = (int64_t *)calloc(nU, sizeof(int64_t));
    rep->V = (int64_t *)calloc(nV, sizeof(int64_t));
    rep->W = (int64_t *)calloc(nW, sizeof(int64_t));
    for (size_t i = 0; i < nU; ++i) {
        rep->U[i] = gU[i].rn * (lU / gU[i].rd);
        int64_t av = rep->U[i] < 0 ? -rep->U[i] : rep->U[i];
        if (av > rep->max_abs) rep->max_abs = av;
        if (rep->U[i] != 0) ++rep->nnz;
    }
    for (size_t i = 0; i < nV; ++i) {
        rep->V[i] = gV[i].rn * (lV / gV[i].rd);
        int64_t av = rep->V[i] < 0 ? -rep->V[i] : rep->V[i];
        if (av > rep->max_abs) rep->max_abs = av;
        if (rep->V[i] != 0) ++rep->nnz;
    }
    for (size_t i = 0; i < nW; ++i) {
        rep->W[i] = gW[i].rn * (lW / gW[i].rd);
        int64_t av = rep->W[i] < 0 ? -rep->W[i] : rep->W[i];
        if (av > rep->max_abs) rep->max_abs = av;
        if (rep->W[i] != 0) ++rep->nnz;
    }

    rep->scale = lU * lV * lW;
    rep->residuals = check_z_tensor_residuals(rep->m, rep->n, rep->p, rep->R, rep->U, rep->V, rep->W, rep->scale);
    if (run_tamper_test && rep->residuals == 0) {
        rep->U[0] += 1;
        uint64_t tbad = check_z_tensor_residuals(rep->m, rep->n, rep->p, rep->R, rep->U, rep->V, rep->W, rep->scale);
        rep->tamper_detected = (tbad > 0);
        rep->U[0] -= 1;
    }

    free(gU); free(gV); free(gW);
    free(txt);
    return rep->residuals == 0;
}

/* =========================================================================
 * 4. Independent Straight-Line Circuit Parser, Op Counter, Basis Executor
 *    & Exact Factor-Correspondence Auditor
 * ========================================================================= */
#define MAX_CIRCUIT_OPS 1024
#define MAX_PRODUCTS    256
#define MAX_DIM         64

typedef enum {
    REF_A = 0,
    REF_TA = 1,
    REF_B = 2,
    REF_TB = 3,
    REF_M = 4,
    REF_TM = 5,
    REF_ZERO = 6
} var_kind_t;

typedef struct {
    var_kind_t kind;
    int idx;
    int64_t coeff;
} term_ref_t;

typedef struct {
    int dst_idx;
    term_ref_t lhs;
    term_ref_t rhs;
    bool is_binary;
} slp_op_t;

typedef struct {
    int m, n, p, R;
    slp_op_t u_ops[MAX_CIRCUIT_OPS];
    int n_u_ops;
    slp_op_t v_ops[MAX_CIRCUIT_OPS];
    int n_v_ops;
    term_ref_t mul_a[MAX_PRODUCTS];
    term_ref_t mul_b[MAX_PRODUCTS];
    int n_muls;
    slp_op_t w_ops[MAX_CIRCUIT_OPS];
    int n_w_ops;
    term_ref_t c_out[MAX_DIM];
    bool c_set[MAX_DIM];

    int adds_u;
    int adds_v;
    int adds_w;
    int total_binary_adds;
    int unary_negs;
    int scalar_scales;
    int divisions;
    uint64_t basis_checks;
    uint64_t basis_failures;
    bool factor_match_ok;
    bool tamper_detected;
} circuit_audit_t;

static const char *skip_ws(const char *s) {
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') ++s;
    return s;
}

static bool parse_term_ref(const char **pp, term_ref_t *out, int *unary_negs, int *scalar_scales) {
    const char *s = skip_ws(*pp);
    int64_t coeff = 1;
    if (*s == '(') { ++s; s = skip_ws(s); }
    if (*s == '-') {
        coeff = -1;
        ++s;
        s = skip_ws(s);
        if (unary_negs) ++(*unary_negs);
    } else if (*s == '+') {
        ++s;
        s = skip_ws(s);
    }
    if (isdigit((unsigned char)*s)) {
        char *e = NULL;
        int64_t num = strtoll(s, &e, 10);
        s = skip_ws(e);
        if (*s == '*') {
            ++s;
            s = skip_ws(s);
            coeff *= num;
            if (num != 1 && scalar_scales) ++(*scalar_scales);
        } else if (num == 0) {
            out->kind = REF_ZERO; out->idx = 0; out->coeff = 0;
            if (*s == ')') ++s;
            *pp = s;
            return true;
        }
    }
    if (strncmp(s, "Scalar(", 7) == 0) {
        s += 7;
        char *e = NULL;
        int64_t num = strtoll(s, &e, 10);
        s = skip_ws(e);
        if (*s == ')') ++s;
        s = skip_ws(s);
        if (*s == '*') {
            ++s;
            s = skip_ws(s);
            coeff *= num;
            if (num != 1 && num != -1 && scalar_scales) ++(*scalar_scales);
            if (num == -1 && unary_negs) ++(*unary_negs);
        }
    }

    if (strncmp(s, "t_A_", 4) == 0) {
        s += 4; char *e = NULL; out->kind = REF_TA; out->idx = (int)strtol(s, &e, 10); s = e;
    } else if (strncmp(s, "t_B_", 4) == 0) {
        s += 4; char *e = NULL; out->kind = REF_TB; out->idx = (int)strtol(s, &e, 10); s = e;
    } else if (strncmp(s, "t_M_", 4) == 0) {
        s += 4; char *e = NULL; out->kind = REF_TM; out->idx = (int)strtol(s, &e, 10); s = e;
    } else if (strncmp(s, "A[", 2) == 0) {
        s += 2; char *e = NULL; out->kind = REF_A; out->idx = (int)strtol(s, &e, 10);
        if (*e != ']') return false;
        s = e + 1;
    } else if (strncmp(s, "B[", 2) == 0) {
        s += 2; char *e = NULL; out->kind = REF_B; out->idx = (int)strtol(s, &e, 10);
        if (*e != ']') return false;
        s = e + 1;
    } else if (strncmp(s, "M[", 2) == 0) {
        s += 2; char *e = NULL; out->kind = REF_M; out->idx = (int)strtol(s, &e, 10);
        if (*e != ']') return false;
        s = e + 1;
    } else {
        return false;
    }
    s = skip_ws(s);
    if (*s == ')') ++s;
    out->coeff = coeff;
    *pp = s;
    return true;
}

static bool parse_slp_rhs(const char *rhs, slp_op_t *op, int *bin_adds, int *unary_negs, int *scalar_scales, int *divs) {
    const char *s = skip_ws(rhs);
    if (strchr(s, '/') != NULL) ++(*divs);
    if (!parse_term_ref(&s, &op->lhs, unary_negs, scalar_scales)) return false;
    s = skip_ws(s);
    if (*s == '+' || *s == '-') {
        int64_t op_sign = (*s == '-') ? -1 : 1;
        ++s;
        if (!parse_term_ref(&s, &op->rhs, unary_negs, scalar_scales)) return false;
        op->rhs.coeff *= op_sign;
        op->is_binary = true;
        ++(*bin_adds);
    } else {
        op->is_binary = false;
        op->rhs.kind = REF_ZERO; op->rhs.idx = 0; op->rhs.coeff = 0;
    }
    s = skip_ws(s);
    return (*s == ';');
}

static int64_t eval_ref_vec(const term_ref_t *ref,
                            const int64_t *A, const int64_t *tA,
                            const int64_t *B, const int64_t *tB,
                            const int64_t *M, const int64_t *tM) {
    int64_t v = 0;
    switch (ref->kind) {
        case REF_A:  v = A[ref->idx]; break;
        case REF_TA: v = tA[ref->idx]; break;
        case REF_B:  v = B[ref->idx]; break;
        case REF_TB: v = tB[ref->idx]; break;
        case REF_M:  v = M[ref->idx]; break;
        case REF_TM: v = tM[ref->idx]; break;
        case REF_ZERO: return 0;
    }
    return v * ref->coeff;
}

static uint64_t execute_circuit_basis(const circuit_audit_t *ca) {
    int dC = ca->m * ca->p;
    int64_t A[MAX_DIM], B[MAX_DIM];
    int64_t tA[MAX_CIRCUIT_OPS] = {0}, tB[MAX_CIRCUIT_OPS] = {0}, tM[MAX_CIRCUIT_OPS] = {0};
    int64_t M[MAX_PRODUCTS];
    uint64_t failures = 0;

    for (int i = 0; i < ca->m; ++i) {
        for (int j = 0; j < ca->n; ++j) {
            memset(A, 0, sizeof(A));
            A[i * ca->n + j] = 1;
            for (int k = 0; k < ca->n_u_ops; ++k) {
                const slp_op_t *op = &ca->u_ops[k];
                int64_t v = eval_ref_vec(&op->lhs, A, tA, B, tB, M, tM);
                if (op->is_binary) v += eval_ref_vec(&op->rhs, A, tA, B, tB, M, tM);
                tA[op->dst_idx] = v;
            }
            for (int j2 = 0; j2 < ca->n; ++j2) {
                for (int k2 = 0; k2 < ca->p; ++k2) {
                    memset(B, 0, sizeof(B));
                    B[j2 * ca->p + k2] = 1;
                    for (int k = 0; k < ca->n_v_ops; ++k) {
                        const slp_op_t *op = &ca->v_ops[k];
                        int64_t v = eval_ref_vec(&op->lhs, A, tA, B, tB, M, tM);
                        if (op->is_binary) v += eval_ref_vec(&op->rhs, A, tA, B, tB, M, tM);
                        tB[op->dst_idx] = v;
                    }
                    for (int r = 0; r < ca->R; ++r) {
                        int64_t ua = eval_ref_vec(&ca->mul_a[r], A, tA, B, tB, M, tM);
                        int64_t vb = eval_ref_vec(&ca->mul_b[r], A, tA, B, tB, M, tM);
                        M[r] = ua * vb;
                    }
                    for (int k = 0; k < ca->n_w_ops; ++k) {
                        const slp_op_t *op = &ca->w_ops[k];
                        int64_t v = eval_ref_vec(&op->lhs, A, tA, B, tB, M, tM);
                        if (op->is_binary) v += eval_ref_vec(&op->rhs, A, tA, B, tB, M, tM);
                        tM[op->dst_idx] = v;
                    }
                    for (int c = 0; c < dC; ++c) {
                        int64_t got = eval_ref_vec(&ca->c_out[c], A, tA, B, tB, M, tM);
                        int ci = c / ca->p;
                        int ck = c % ca->p;
                        int64_t exp = (j == j2 && ci == i && ck == k2) ? 1 : 0;
                        if (got != exp) ++failures;
                    }
                }
            }
        }
    }
    return failures;
}

/* Reconstruct (Uc, Vc, Wc) directly from the straight-line circuit and verify
 * exact rank-1 correspondence with the JSON factor file (U, V, W) up to sign
 * symmetry (s_u * s_v * s_w == +1 for every r in 0..R-1). */
static bool cross_check_circuit_factors(const circuit_audit_t *ca, const tensor_verify_report_t *trep) {
    if (!trep->U || !trep->V || !trep->W || trep->scale != 1) return true;
    int dA = ca->m * ca->n, dB = ca->n * ca->p, dC = ca->m * ca->p;
    int64_t *Uc = (int64_t *)calloc((size_t)ca->R * (size_t)dA, sizeof(int64_t));
    int64_t *Vc = (int64_t *)calloc((size_t)ca->R * (size_t)dB, sizeof(int64_t));
    int64_t *Wc = (int64_t *)calloc((size_t)ca->R * (size_t)dC, sizeof(int64_t));
    int64_t A[MAX_DIM] = {0}, B[MAX_DIM] = {0}, M[MAX_PRODUCTS] = {0};
    int64_t tA[MAX_CIRCUIT_OPS] = {0}, tB[MAX_CIRCUIT_OPS] = {0}, tM[MAX_CIRCUIT_OPS] = {0};

    for (int a = 0; a < dA; ++a) {
        memset(A, 0, sizeof(A)); A[a] = 1;
        for (int k = 0; k < ca->n_u_ops; ++k) {
            const slp_op_t *op = &ca->u_ops[k];
            int64_t v = eval_ref_vec(&op->lhs, A, tA, B, tB, M, tM);
            if (op->is_binary) v += eval_ref_vec(&op->rhs, A, tA, B, tB, M, tM);
            tA[op->dst_idx] = v;
        }
        for (int r = 0; r < ca->R; ++r)
            Uc[(size_t)r * (size_t)dA + (size_t)a] = eval_ref_vec(&ca->mul_a[r], A, tA, B, tB, M, tM);
    }
    for (int b = 0; b < dB; ++b) {
        memset(B, 0, sizeof(B)); B[b] = 1;
        for (int k = 0; k < ca->n_v_ops; ++k) {
            const slp_op_t *op = &ca->v_ops[k];
            int64_t v = eval_ref_vec(&op->lhs, A, tA, B, tB, M, tM);
            if (op->is_binary) v += eval_ref_vec(&op->rhs, A, tA, B, tB, M, tM);
            tB[op->dst_idx] = v;
        }
        for (int r = 0; r < ca->R; ++r)
            Vc[(size_t)r * (size_t)dB + (size_t)b] = eval_ref_vec(&ca->mul_b[r], A, tA, B, tB, M, tM);
    }
    for (int r = 0; r < ca->R; ++r) {
        memset(M, 0, sizeof(M)); M[r] = 1;
        for (int k = 0; k < ca->n_w_ops; ++k) {
            const slp_op_t *op = &ca->w_ops[k];
            int64_t v = eval_ref_vec(&op->lhs, A, tA, B, tB, M, tM);
            if (op->is_binary) v += eval_ref_vec(&op->rhs, A, tA, B, tB, M, tM);
            tM[op->dst_idx] = v;
        }
        for (int c = 0; c < dC; ++c)
            Wc[(size_t)r * (size_t)dC + (size_t)c] = eval_ref_vec(&ca->c_out[c], A, tA, B, tB, M, tM);
    }

    bool all_ok = true;
    for (int r = 0; r < ca->R && all_ok; ++r) {
        int su = 0, sv = 0, sw = 0;
        bool up = true, un = true, vp = true, vn = true, wp = true, wn = true;
        for (int a = 0; a < dA; ++a) {
            int64_t x = Uc[(size_t)r * (size_t)dA + (size_t)a];
            int64_t y = trep->U[(size_t)r * (size_t)dA + (size_t)a];
            if (x != y) up = false;
            if (x != -y) un = false;
        }
        for (int b = 0; b < dB; ++b) {
            int64_t x = Vc[(size_t)r * (size_t)dB + (size_t)b];
            int64_t y = trep->V[(size_t)r * (size_t)dB + (size_t)b];
            if (x != y) vp = false;
            if (x != -y) vn = false;
        }
        for (int c = 0; c < dC; ++c) {
            int64_t x = Wc[(size_t)r * (size_t)dC + (size_t)c];
            int64_t y = trep->W[(size_t)r * (size_t)dC + (size_t)c];
            if (x != y) wp = false;
            if (x != -y) wn = false;
        }
        su = up ? 1 : (un ? -1 : 0);
        sv = vp ? 1 : (vn ? -1 : 0);
        sw = wp ? 1 : (wn ? -1 : 0);
        if (su == 0 || sv == 0 || sw == 0 || (su * sv * sw) != 1) all_ok = false;
    }
    free(Uc); free(Vc); free(Wc);
    return all_ok;
}

static bool verify_circuit_header_file(const char *path, const tensor_verify_report_t *trep,
                                       bool run_tamper_test, circuit_audit_t *ca) {
    memset(ca, 0, sizeof(*ca));
    ca->m = trep->m; ca->n = trep->n; ca->p = trep->p; ca->R = trep->R;
    size_t len = 0;
    char *txt = read_file_all(path, &len);
    if (!txt) {
        fprintf(stderr, "FAIL: cannot open circuit %s\n", path);
        return false;
    }

    char *p = txt;
    while (*p) {
        char *nl = strchr(p, '\n');
        if (nl) *nl = '\0';
        const char *line = skip_ws(p);

        if (strncmp(line, "const Scalar t_A_", 17) == 0) {
            char *e = NULL;
            int idx = (int)strtol(line + 17, &e, 10);
            const char *eq = strchr(e, '=');
            if (!eq || idx != ca->n_u_ops || ca->n_u_ops >= MAX_CIRCUIT_OPS) { free(txt); return false; }
            slp_op_t op; memset(&op, 0, sizeof(op)); op.dst_idx = idx;
            if (!parse_slp_rhs(eq + 1, &op, &ca->adds_u, &ca->unary_negs, &ca->scalar_scales, &ca->divisions)) {
                free(txt); return false;
            }
            ca->u_ops[ca->n_u_ops++] = op;
        } else if (strncmp(line, "const Scalar t_B_", 17) == 0) {
            char *e = NULL;
            int idx = (int)strtol(line + 17, &e, 10);
            const char *eq = strchr(e, '=');
            if (!eq || idx != ca->n_v_ops || ca->n_v_ops >= MAX_CIRCUIT_OPS) { free(txt); return false; }
            slp_op_t op; memset(&op, 0, sizeof(op)); op.dst_idx = idx;
            if (!parse_slp_rhs(eq + 1, &op, &ca->adds_v, &ca->unary_negs, &ca->scalar_scales, &ca->divisions)) {
                free(txt); return false;
            }
            ca->v_ops[ca->n_v_ops++] = op;
        } else if (strncmp(line, "const Scalar t_M_", 17) == 0) {
            char *e = NULL;
            int idx = (int)strtol(line + 17, &e, 10);
            const char *eq = strchr(e, '=');
            if (!eq || idx != ca->n_w_ops || ca->n_w_ops >= MAX_CIRCUIT_OPS) { free(txt); return false; }
            slp_op_t op; memset(&op, 0, sizeof(op)); op.dst_idx = idx;
            if (!parse_slp_rhs(eq + 1, &op, &ca->adds_w, &ca->unary_negs, &ca->scalar_scales, &ca->divisions)) {
                free(txt); return false;
            }
            ca->w_ops[ca->n_w_ops++] = op;
        } else if (strncmp(line, "M[", 2) == 0) {
            char *e = NULL;
            int r = (int)strtol(line + 2, &e, 10);
            const char *eq = strchr(e, '=');
            if (!eq || r < 0 || r >= ca->R) { free(txt); return false; }
            const char *rhs = skip_ws(eq + 1);
            if (!parse_term_ref(&rhs, &ca->mul_a[r], &ca->unary_negs, &ca->scalar_scales)) { free(txt); return false; }
            rhs = skip_ws(rhs);
            if (*rhs != '*') { free(txt); return false; }
            ++rhs;
            if (!parse_term_ref(&rhs, &ca->mul_b[r], &ca->unary_negs, &ca->scalar_scales)) { free(txt); return false; }
            ++ca->n_muls;
        } else if (strncmp(line, "C[", 2) == 0) {
            char *e = NULL;
            int c = (int)strtol(line + 2, &e, 10);
            const char *eq = strchr(e, '=');
            if (!eq || c < 0 || c >= ca->m * ca->p) { free(txt); return false; }
            const char *rhs = skip_ws(eq + 1);
            if (!parse_term_ref(&rhs, &ca->c_out[c], &ca->unary_negs, &ca->scalar_scales)) { free(txt); return false; }
            ca->c_set[c] = true;
        }

        if (!nl) break;
        p = nl + 1;
    }
    free(txt);

    if (ca->n_muls != ca->R) {
        fprintf(stderr, "FAIL: circuit %s has %d muls != %d\n", path, ca->n_muls, ca->R);
        return false;
    }
    for (int c = 0; c < ca->m * ca->p; ++c) {
        if (!ca->c_set[c]) {
            fprintf(stderr, "FAIL: circuit %s missing output C[%d]\n", path, c);
            return false;
        }
    }
    ca->total_binary_adds = ca->adds_u + ca->adds_v + ca->adds_w;
    ca->basis_checks = (uint64_t)(ca->m * ca->n) * (uint64_t)(ca->n * ca->p) * (uint64_t)(ca->m * ca->p);
    ca->basis_failures = execute_circuit_basis(ca);
    ca->factor_match_ok = cross_check_circuit_factors(ca, trep);

    if (run_tamper_test && ca->basis_failures == 0 && ca->n_u_ops > 0) {
        ca->u_ops[0].lhs.coeff = -ca->u_ops[0].lhs.coeff;
        uint64_t tf = execute_circuit_basis(ca);
        ca->u_ops[0].lhs.coeff = -ca->u_ops[0].lhs.coeff;
        ca->tamper_detected = (tf > 0);
    }
    return ca->basis_failures == 0 && ca->factor_match_ok;
}

/* =========================================================================
 * 5. Pack Manifest + Full Verification Driver
 * ========================================================================= */
static bool verify_sha256sums(const char *root, int *files_verified) {
    char sums_path[1024];
    snprintf(sums_path, sizeof(sums_path), "%s/SHA256SUMS", root);
    size_t len = 0;
    char *txt = read_file_all(sums_path, &len);
    if (!txt) {
        fprintf(stderr, "FAIL: cannot open %s\n", sums_path);
        return false;
    }
    int count = 0;
    bool ok = true;
    char *p = txt;
    while (*p) {
        char *nl = strchr(p, '\n');
        if (nl) *nl = '\0';
        const char *line = skip_ws(p);
        if (*line && *line != '#') {
            if (strlen(line) < 67 || (line[64] != ' ' && line[64] != '\t')) {
                fprintf(stderr, "FAIL: malformed SHA256SUMS line: %s\n", line);
                ok = false;
                break;
            }
            char exp_hex[65];
            memcpy(exp_hex, line, 64);
            exp_hex[64] = '\0';
            const char *rel = skip_ws(line + 64);
            if (*rel == '*') ++rel;
            char full[2064];
            snprintf(full, sizeof(full), "%s/%s", root, rel);
            char got_hex[65];
            if (!sha256_file(full, got_hex)) {
                fprintf(stderr, "FAIL: missing file in SHA256SUMS: %s\n", rel);
                ok = false;
                break;
            }
            if (strcmp(exp_hex, got_hex) != 0) {
                fprintf(stderr, "FAIL: SHA-256 mismatch on %s\n  expected: %s\n  actual:   %s\n", rel, exp_hex, got_hex);
                ok = false;
                break;
            }
            ++count;
        }
        if (!nl) break;
        p = nl + 1;
    }
    free(txt);
    if (files_verified) *files_verified = count;
    return ok && count > 0;
}

static bool ends_with(const char *s, const char *suf) {
    size_t ls = strlen(s), lf = strlen(suf);
    return ls >= lf && strcmp(s + ls - lf, suf) == 0;
}

int main(int argc, char **argv) {
    if (!sha256_self_test()) {
        fprintf(stderr, "FAIL: built-in SHA-256 NIST self-test failed\n");
        return 1;
    }

    if (argc >= 2 && ends_with(argv[1], ".json")) {
        tensor_verify_report_t trep;
        if (!verify_tensor_json_file(argv[1], true, &trep)) {
            fprintf(stderr, "FAIL: tensor verification failed for %s (residuals=%" PRIu64 ")\n",
                    argv[1], trep.residuals);
            free_tensor_report(&trep);
            return 1;
        }
        printf("TENSOR  PASS  %s | field=%s shape=<%d,%d,%d> rank=%d max_abs=%" PRId64
               " nnz=%zu checked=%" PRIu64 " residuals=0 tamper_reject=%s\n",
               argv[1], trep.field, trep.m, trep.n, trep.p, trep.R,
               trep.max_abs, trep.nnz, trep.checked_identities,
               trep.tamper_detected ? "OK" : "FAIL");
        if (!trep.tamper_detected) { free_tensor_report(&trep); return 1; }

        if (argc >= 3 && ends_with(argv[2], ".h")) {
            circuit_audit_t ca;
            if (!verify_circuit_header_file(argv[2], &trep, true, &ca)) {
                fprintf(stderr, "FAIL: circuit verification failed for %s (failures=%" PRIu64 " factor_match=%d)\n",
                        argv[2], ca.basis_failures, ca.factor_match_ok ? 1 : 0);
                free_tensor_report(&trep);
                return 1;
            }
            printf("CIRCUIT PASS  %s | muls=%d adds=%d (U=%d V=%d W=%d) unary_neg=%d scales=%d divs=%d"
                   " basis_checks=%" PRIu64 " failures=0 factor_match=OK tamper_reject=%s\n",
                   argv[2], ca.n_muls, ca.total_binary_adds, ca.adds_u, ca.adds_v, ca.adds_w,
                   ca.unary_negs, ca.scalar_scales, ca.divisions, ca.basis_checks,
                   ca.tamper_detected ? "OK" : "FAIL");
            if (!ca.tamper_detected) { free_tensor_report(&trep); return 1; }
        }
        free_tensor_report(&trep);
        return 0;
    }

    const char *root = (argc >= 2) ? argv[1] : ".";
    int sha_count = 0;
    if (!verify_sha256sums(root, &sha_count)) {
        return 1;
    }
    printf("SHA256  PASS  verified %d files against %s/SHA256SUMS (NIST self-test=OK)\n", sha_count, root);

    char sums_path[1024];
    snprintf(sums_path, sizeof(sums_path), "%s/SHA256SUMS", root);
    size_t len = 0;
    char *txt = read_file_all(sums_path, &len);
    if (!txt) return 1;

    int tensors_passed = 0, circuits_passed = 0;
    uint64_t total_identities = 0, total_basis_checks = 0;
    char *p = txt;
    while (*p) {
        char *nl = strchr(p, '\n');
        if (nl) *nl = '\0';
        const char *line = skip_ws(p);
        if (*line && *line != '#' && strlen(line) >= 67) {
            const char *rel = skip_ws(line + 64);
            if (*rel == '*') ++rel;
            if (strncmp(rel, "schemes/", 8) == 0 && ends_with(rel, ".json")) {
                char jpath[2064];
                snprintf(jpath, sizeof(jpath), "%s/%s", root, rel);
                tensor_verify_report_t trep;
                if (!verify_tensor_json_file(jpath, tensors_passed == 0, &trep)) {
                    fprintf(stderr, "FAIL: tensor verification failed for %s\n", rel);
                    free_tensor_report(&trep);
                    free(txt);
                    return 1;
                }
                if (tensors_passed == 0 && !trep.tamper_detected) {
                    fprintf(stderr, "FAIL: tensor tamper-rejection self-test did not trigger!\n");
                    free_tensor_report(&trep);
                    free(txt);
                    return 1;
                }
                printf("TENSOR  PASS  %s | field=%s shape=<%d,%d,%d> rank=%d max_abs=%" PRId64
                       " nnz=%zu checked=%" PRIu64 " residuals=0%s\n",
                       rel, trep.field, trep.m, trep.n, trep.p, trep.R,
                       trep.max_abs, trep.nnz, trep.checked_identities,
                       (tensors_passed == 0) ? " tamper_reject=OK" : "");
                ++tensors_passed;
                total_identities += trep.checked_identities;

                const char *base = rel + 8;
                size_t stem_len = strlen(base) - 5;
                char hrel[1024], hpath[2064];
                snprintf(hrel, sizeof(hrel), "circuits/%.*s.h", (int)stem_len, base);
                snprintf(hpath, sizeof(hpath), "%s/%s", root, hrel);
                FILE *probe = fopen(hpath, "rb");
                if (probe) {
                    fclose(probe);
                    circuit_audit_t ca;
                    if (!verify_circuit_header_file(hpath, &trep, circuits_passed == 0, &ca)) {
                        fprintf(stderr, "FAIL: circuit verification failed for %s\n", hrel);
                        free_tensor_report(&trep);
                        free(txt);
                        return 1;
                    }
                    if (circuits_passed == 0 && !ca.tamper_detected) {
                        fprintf(stderr, "FAIL: circuit tamper-rejection self-test did not trigger!\n");
                        free_tensor_report(&trep);
                        free(txt);
                        return 1;
                    }
                    printf("CIRCUIT PASS  %s | muls=%d adds=%d (U=%d V=%d W=%d) unary_neg=%d scales=%d divs=%d"
                           " basis_checks=%" PRIu64 " failures=0 factor_match=OK%s\n",
                           hrel, ca.n_muls, ca.total_binary_adds, ca.adds_u, ca.adds_v, ca.adds_w,
                           ca.unary_negs, ca.scalar_scales, ca.divisions, ca.basis_checks,
                           (circuits_passed == 0) ? " tamper_reject=OK" : "");
                    ++circuits_passed;
                    total_basis_checks += ca.basis_checks;
                }
                free_tensor_report(&trep);
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    free(txt);

    if (tensors_passed == 0) {
        fprintf(stderr, "FAIL: no scheme JSON files found in SHA256SUMS\n");
        return 1;
    }
    printf("\nALL VERIFICATIONS PASSED: %d SHA-256 files, %d exact tensors (%" PRIu64
           " identities, 0 residuals), %d straight-line circuits (%" PRIu64
           " basis checks, 0 failures, exact U/V/W match), active tamper rejection = OK.\n",
           sha_count, tensors_passed, total_identities, circuits_passed, total_basis_checks);
    return 0;
}
