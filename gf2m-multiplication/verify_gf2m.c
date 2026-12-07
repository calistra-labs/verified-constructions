/*
 * Independent Zero-Dependency ISO C11 Verifier for NIST/SEC 1 GF(2^m) bilinear multiplication (hex-v1 JSON)
 * Verifies:
 *   1. Strict RFC 8259 JSON: exact key set {"m","encoding","U","V","W"},
 *      rejects extra keys, duplicate keys, missing/trailing commas, trailing bytes,
 *      control characters, invalid escapes, embedded NULs, and size > 20 MiB.
 *   2. Strict hex-v1 format: lowercase [0-9a-f], exact ceil(b/4) digits,
 *      zero padding bits above bit b-1.
 *   3. ALL m^3 tensor entries (zero sampling, exact GF(2) arithmetic):
 *        sum_k U[k][i] * V[k][j] * W[l][k] == [x^l](x^{i+j} mod P_m(x))  (mod 2)
 *      against NIST / SEC 1 reduction polynomials (m = 163, 233, 283).
 */
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_FILE_BYTES (20U * 1024U * 1024U)

static int parity64(uint64_t x) {
    x ^= x >> 32;
    x ^= x >> 16;
    x ^= x >> 8;
    x ^= x >> 4;
    x ^= x >> 2;
    x ^= x >> 1;
    return (int)(x & 1ULL);
}

static char* read_all(const char* path, size_t* out_len) {
    FILE* f = fopen(path, "rb");
    if (!f) { perror(path); return NULL; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    if (sz <= 0 || (unsigned long)sz > (unsigned long)MAX_FILE_BYTES) {
        fclose(f);
        return NULL;
    }
    char* buf = (char*)malloc((size_t)sz + 1U);
    if (!buf) { fclose(f); return NULL; }
    if (fread(buf, 1U, (size_t)sz, f) != (size_t)sz) {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    if (memchr(buf, '\0', (size_t)sz) != NULL) {
        free(buf);
        return NULL;
    }
    buf[sz] = '\0';
    *out_len = (size_t)sz;
    return buf;
}

typedef struct {
    const char* p;
    const char* end;
    char* arena;
    size_t arena_cap;
    size_t arena_used;
} JsonParser;

static void skip_ws(JsonParser* jp) {
    while (jp->p < jp->end) {
        char c = *jp->p;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') jp->p++;
        else break;
    }
}

static int hex_digit_any(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static int hex_digit_lower(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    return -1;
}

static int arena_push(JsonParser* jp, char c) {
    if (jp->arena_used >= jp->arena_cap) return 0;
    jp->arena[jp->arena_used++] = c;
    return 1;
}

static int parse_u4(JsonParser* jp, uint32_t* out) {
    if (jp->end - jp->p < 4) return 0;
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) {
        int d = hex_digit_any(jp->p[i]);
        if (d < 0) return 0;
        v = (v << 4) | (uint32_t)d;
    }
    jp->p += 4;
    *out = v;
    return 1;
}

static int push_utf8(JsonParser* jp, uint32_t cp) {
    if (cp <= 0x7FU) {
        return arena_push(jp, (char)cp);
    } else if (cp <= 0x7FFU) {
        return arena_push(jp, (char)(0xC0U | (cp >> 6))) &&
               arena_push(jp, (char)(0x80U | (cp & 0x3FU)));
    } else if (cp <= 0xFFFFU) {
        return arena_push(jp, (char)(0xE0U | (cp >> 12))) &&
               arena_push(jp, (char)(0x80U | ((cp >> 6) & 0x3FU))) &&
               arena_push(jp, (char)(0x80U | (cp & 0x3FU)));
    } else if (cp <= 0x10FFFFU) {
        return arena_push(jp, (char)(0xF0U | (cp >> 18))) &&
               arena_push(jp, (char)(0x80U | ((cp >> 12) & 0x3FU))) &&
               arena_push(jp, (char)(0x80U | ((cp >> 6) & 0x3FU))) &&
               arena_push(jp, (char)(0x80U | (cp & 0x3FU)));
    }
    return 0;
}

static int parse_json_string(JsonParser* jp, const char** out_s, size_t* out_len) {
    if (jp->p >= jp->end || *jp->p != '"') return 0;
    jp->p++;
    size_t start = jp->arena_used;
    while (jp->p < jp->end) {
        unsigned char c = (unsigned char)*jp->p++;
        if (c == '"') {
            size_t len = jp->arena_used - start;
            if (!arena_push(jp, '\0')) return 0;
            *out_s = jp->arena + start;
            *out_len = len;
            return 1;
        }
        if (c < 0x20U) return 0; /* unescaped control character */
        if (c == '\\') {
            if (jp->p >= jp->end) return 0;
            char e = *jp->p++;
            switch (e) {
                case '"':  if (!arena_push(jp, '"')) return 0; break;
                case '\\': if (!arena_push(jp, '\\')) return 0; break;
                case '/':  if (!arena_push(jp, '/')) return 0; break;
                case 'b':  if (!arena_push(jp, '\b')) return 0; break;
                case 'f':  if (!arena_push(jp, '\f')) return 0; break;
                case 'n':  if (!arena_push(jp, '\n')) return 0; break;
                case 'r':  if (!arena_push(jp, '\r')) return 0; break;
                case 't':  if (!arena_push(jp, '\t')) return 0; break;
                case 'u': {
                    uint32_t u1 = 0;
                    if (!parse_u4(jp, &u1)) return 0;
                    if (u1 >= 0xD800U && u1 <= 0xDBFFU) {
                        if (jp->end - jp->p < 2 || jp->p[0] != '\\' || jp->p[1] != 'u') return 0;
                        jp->p += 2;
                        uint32_t u2 = 0;
                        if (!parse_u4(jp, &u2) || u2 < 0xDC00U || u2 > 0xDFFFU) return 0;
                        uint32_t cp = 0x10000U + (((u1 - 0xD800U) << 10) | (u2 - 0xDC00U));
                        if (!push_utf8(jp, cp)) return 0;
                    } else if (u1 >= 0xDC00U && u1 <= 0xDFFFU) {
                        return 0;
                    } else {
                        if (!push_utf8(jp, u1)) return 0;
                    }
                    break;
                }
                default:
                    return 0;
            }
        } else {
            if (!arena_push(jp, (char)c)) return 0;
        }
    }
    return 0;
}

static int parse_json_int(JsonParser* jp, int* out) {
    if (jp->p >= jp->end) return 0;
    int neg = 0;
    if (*jp->p == '-') {
        neg = 1;
        jp->p++;
        if (jp->p >= jp->end) return 0;
    }
    uint64_t val = 0;
    if (*jp->p == '0') {
        jp->p++;
        if (jp->p < jp->end && *jp->p >= '0' && *jp->p <= '9') return 0; /* leading zero */
    } else if (*jp->p >= '1' && *jp->p <= '9') {
        while (jp->p < jp->end && *jp->p >= '0' && *jp->p <= '9') {
            uint64_t d = (uint64_t)(*jp->p - '0');
            if (val > ((uint64_t)INT_MAX + 1ULL - d) / 10ULL) return 0;
            val = val * 10ULL + d;
            jp->p++;
        }
    } else {
        return 0;
    }
    if (jp->p < jp->end && (*jp->p == '.' || *jp->p == 'e' || *jp->p == 'E')) return 0;
    if (neg) {
        if (val > (uint64_t)INT_MAX + 1ULL) return 0;
        *out = (val == (uint64_t)INT_MAX + 1ULL) ? INT_MIN : -(int)val;
    } else {
        if (val > (uint64_t)INT_MAX) return 0;
        *out = (int)val;
    }
    return 1;
}

typedef struct {
    const char** s;
    size_t* len;
    size_t count;
    size_t cap;
} StrVec;

static void strvec_free(StrVec* v) {
    free(v->s);
    free(v->len);
    v->s = NULL;
    v->len = NULL;
    v->count = 0;
    v->cap = 0;
}

static int strvec_push(StrVec* v, const char* s, size_t len) {
    if (v->count == v->cap) {
        size_t ncap = v->cap ? v->cap * 2U : 256U;
        const char** ns = (const char**)realloc(v->s, ncap * sizeof(const char*));
        if (!ns) return 0;
        v->s = ns;
        size_t* nl = (size_t*)realloc(v->len, ncap * sizeof(size_t));
        if (!nl) return 0;
        v->len = nl;
        v->cap = ncap;
    }
    v->s[v->count] = s;
    v->len[v->count] = len;
    v->count++;
    return 1;
}

static int parse_str_array(JsonParser* jp, StrVec* out) {
    if (jp->p >= jp->end || *jp->p != '[') return 0;
    jp->p++;
    skip_ws(jp);
    if (jp->p < jp->end && *jp->p == ']') {
        jp->p++;
        return 1;
    }
    for (;;) {
        const char* s = NULL;
        size_t len = 0;
        if (!parse_json_string(jp, &s, &len)) return 0;
        if (!strvec_push(out, s, len)) return 0;
        skip_ws(jp);
        if (jp->p >= jp->end) return 0;
        if (*jp->p == ',') {
            jp->p++;
            skip_ws(jp);
            if (jp->p >= jp->end || *jp->p == ']') return 0; /* trailing comma rejected */
        } else if (*jp->p == ']') {
            jp->p++;
            return 1;
        } else {
            return 0; /* missing comma or bad token */
        }
    }
}

static int key_eq(const char* s, size_t len, const char* lit) {
    size_t l = strlen(lit);
    return len == l && memcmp(s, lit, l) == 0;
}

static int parse_hex_v1(const char* s, size_t len, int nbits, uint64_t* words, int nwords, uint64_t* out_pop) {
    size_t want = (size_t)((nbits + 3) / 4);
    if (len != want) return 0;
    memset(words, 0, (size_t)nwords * sizeof(uint64_t));
    uint64_t pop = 0;
    for (size_t d = 0; d < len; ++d) {
        int v = hex_digit_lower(s[len - 1U - d]);
        if (v < 0) return 0;
        for (int b = 0; b < 4; ++b) {
            int bit = (int)(d * 4U + (size_t)b);
            if ((v >> b) & 1) {
                if (bit >= nbits) return 0;
                words[bit >> 6] |= (1ULL << (bit & 63));
                pop++;
            }
        }
    }
    *out_pop = pop;
    return 1;
}

static int verify_one(const char* path) {
    size_t flen = 0;
    char* buf = read_all(path, &flen);
    if (!buf) {
        fprintf(stderr, "[FAIL] %s: cannot read (empty, NUL byte, or > 20 MiB)\n", path);
        return 1;
    }

    char* arena = (char*)malloc(flen + 16U);
    if (!arena) {
        free(buf);
        return 1;
    }

    JsonParser jp;
    jp.p = buf;
    jp.end = buf + flen;
    jp.arena = arena;
    jp.arena_cap = flen + 16U;
    jp.arena_used = 0;

    int m = 0;
    const char* enc_s = NULL;
    size_t enc_len = 0;
    StrVec U = {0}, V = {0}, W = {0};
    unsigned seen = 0;

    uint64_t* U_col = NULL;
    uint64_t* V_col = NULL;
    uint64_t* W_row = NULL;
    uint64_t* prod = NULL;
    int rc = 1;

    skip_ws(&jp);
    if (jp.p >= jp.end || *jp.p != '{') {
        fprintf(stderr, "[FAIL] %s: JSON root must be an object\n", path);
        goto cleanup;
    }
    jp.p++;
    skip_ws(&jp);
    if (jp.p >= jp.end || *jp.p == '}') {
        fprintf(stderr, "[FAIL] %s: empty JSON object\n", path);
        goto cleanup;
    }

    for (;;) {
        const char* k = NULL;
        size_t klen = 0;
        if (!parse_json_string(&jp, &k, &klen)) {
            fprintf(stderr, "[FAIL] %s: invalid JSON object key\n", path);
            goto cleanup;
        }
        skip_ws(&jp);
        if (jp.p >= jp.end || *jp.p != ':') {
            fprintf(stderr, "[FAIL] %s: expected ':' after key\n", path);
            goto cleanup;
        }
        jp.p++;
        skip_ws(&jp);

        unsigned bit = 0;
        if (key_eq(k, klen, "m")) {
            bit = 1U << 0;
            if (seen & bit) { fprintf(stderr, "[FAIL] %s: duplicate key \"m\"\n", path); goto cleanup; }
            if (!parse_json_int(&jp, &m)) { fprintf(stderr, "[FAIL] %s: invalid integer for \"m\"\n", path); goto cleanup; }
        } else if (key_eq(k, klen, "encoding")) {
            bit = 1U << 1;
            if (seen & bit) { fprintf(stderr, "[FAIL] %s: duplicate key \"encoding\"\n", path); goto cleanup; }
            if (!parse_json_string(&jp, &enc_s, &enc_len)) { fprintf(stderr, "[FAIL] %s: invalid string for \"encoding\"\n", path); goto cleanup; }
        } else if (key_eq(k, klen, "U")) {
            bit = 1U << 2;
            if (seen & bit) { fprintf(stderr, "[FAIL] %s: duplicate key \"U\"\n", path); goto cleanup; }
            if (!parse_str_array(&jp, &U)) { fprintf(stderr, "[FAIL] %s: invalid string array for \"U\"\n", path); goto cleanup; }
        } else if (key_eq(k, klen, "V")) {
            bit = 1U << 3;
            if (seen & bit) { fprintf(stderr, "[FAIL] %s: duplicate key \"V\"\n", path); goto cleanup; }
            if (!parse_str_array(&jp, &V)) { fprintf(stderr, "[FAIL] %s: invalid string array for \"V\"\n", path); goto cleanup; }
        } else if (key_eq(k, klen, "W")) {
            bit = 1U << 4;
            if (seen & bit) { fprintf(stderr, "[FAIL] %s: duplicate key \"W\"\n", path); goto cleanup; }
            if (!parse_str_array(&jp, &W)) { fprintf(stderr, "[FAIL] %s: invalid string array for \"W\"\n", path); goto cleanup; }
        } else {
            fprintf(stderr, "[FAIL] %s: unexpected extra key \"%.*s\"\n", path, (int)klen, k);
            goto cleanup;
        }
        seen |= bit;

        skip_ws(&jp);
        if (jp.p >= jp.end) {
            fprintf(stderr, "[FAIL] %s: unexpected EOF in JSON object\n", path);
            goto cleanup;
        }
        if (*jp.p == ',') {
            jp.p++;
            skip_ws(&jp);
            if (jp.p >= jp.end || *jp.p == '}') {
                fprintf(stderr, "[FAIL] %s: trailing comma in JSON object\n", path);
                goto cleanup;
            }
        } else if (*jp.p == '}') {
            jp.p++;
            break;
        } else {
            fprintf(stderr, "[FAIL] %s: missing comma or '}' in JSON object\n", path);
            goto cleanup;
        }
    }

    skip_ws(&jp);
    if (jp.p != jp.end) {
        fprintf(stderr, "[FAIL] %s: trailing bytes after JSON root object\n", path);
        goto cleanup;
    }
    if (seen != 0x1FU) {
        fprintf(stderr, "[FAIL] %s: missing required key(s) (seen mask 0x%x != 0x1f)\n", path, seen);
        goto cleanup;
    }
    if (!key_eq(enc_s, enc_len, "hex-v1")) {
        fprintf(stderr, "[FAIL] %s: encoding must be \"hex-v1\"\n", path);
        goto cleanup;
    }
    if (m != 163 && m != 233 && m != 283) {
        fprintf(stderr, "[FAIL] %s: unsupported m=%d\n", path, m);
        goto cleanup;
    }
    if (U.count == 0 || U.count != V.count || W.count != (size_t)m || U.count > (size_t)INT_MAX) {
        fprintf(stderr, "[FAIL] %s: bad dimensions |U|=%zu |V|=%zu |W|=%zu (m=%d)\n",
                path, U.count, V.count, W.count, m);
        goto cleanup;
    }

    int r = (int)U.count;
    int rwords = (r + 63) / 64;
    int mwords = (m + 63) / 64;

    U_col = (uint64_t*)calloc((size_t)m * (size_t)rwords, sizeof(uint64_t));
    V_col = (uint64_t*)calloc((size_t)m * (size_t)rwords, sizeof(uint64_t));
    W_row = (uint64_t*)calloc((size_t)m * (size_t)rwords, sizeof(uint64_t));
    prod  = (uint64_t*)malloc((size_t)rwords * sizeof(uint64_t));
    if (!U_col || !V_col || !W_row || !prod) {
        fprintf(stderr, "[FAIL] %s: out of memory\n", path);
        goto cleanup;
    }

    uint64_t xor_total = 0;
    for (int k = 0; k < r; ++k) {
        uint64_t tmp[5];
        uint64_t popu = 0, popv = 0;
        if (!parse_hex_v1(U.s[k], U.len[k], m, tmp, mwords, &popu)) {
            fprintf(stderr, "[FAIL] %s: invalid hex-v1 in U[%d]\n", path, k);
            goto cleanup;
        }
        if (popu > 0) xor_total += (popu - 1ULL);
        for (int i = 0; i < m; ++i) {
            if ((tmp[i >> 6] >> (i & 63)) & 1ULL) {
                U_col[(size_t)i * (size_t)rwords + (size_t)(k >> 6)] |= (1ULL << (k & 63));
            }
        }
        if (!parse_hex_v1(V.s[k], V.len[k], m, tmp, mwords, &popv)) {
            fprintf(stderr, "[FAIL] %s: invalid hex-v1 in V[%d]\n", path, k);
            goto cleanup;
        }
        if (popv > 0) xor_total += (popv - 1ULL);
        for (int j = 0; j < m; ++j) {
            if ((tmp[j >> 6] >> (j & 63)) & 1ULL) {
                V_col[(size_t)j * (size_t)rwords + (size_t)(k >> 6)] |= (1ULL << (k & 63));
            }
        }
    }
    for (int l = 0; l < m; ++l) {
        uint64_t popw = 0;
        if (!parse_hex_v1(W.s[l], W.len[l], r, &W_row[(size_t)l * (size_t)rwords], rwords, &popw)) {
            fprintf(stderr, "[FAIL] %s: invalid hex-v1 in W[%d]\n", path, l);
            goto cleanup;
        }
        if (popw > 0) xor_total += (popw - 1ULL);
    }

    /* Exact reduction table red[d] = x^d mod P_m(x) for d = 0..2m-2 */
    uint64_t red[600][5];
    memset(red, 0, sizeof(red));
    uint64_t mod_poly[5] = {0};
    if (m == 163) {
        mod_poly[0] = (1ULL << 0) | (1ULL << 3) | (1ULL << 6) | (1ULL << 7);
    } else if (m == 233) {
        mod_poly[0] = 1ULL;
        mod_poly[1] = (1ULL << (74 - 64));
    } else if (m == 283) {
        mod_poly[0] = (1ULL << 0) | (1ULL << 5) | (1ULL << 7) | (1ULL << 12);
    }

    for (int d = 0; d < m; ++d) red[d][d >> 6] |= (1ULL << (d & 63));
    for (int d = m; d < 2 * m - 1; ++d) {
        uint64_t carry = 0;
        for (int w = 0; w < mwords; ++w) {
            uint64_t v = red[d - 1][w];
            red[d][w] = (v << 1) | carry;
            carry = v >> 63;
        }
        if ((red[d][m >> 6] >> (m & 63)) & 1ULL) {
            red[d][m >> 6] ^= (1ULL << (m & 63));
            for (int w = 0; w < mwords; ++w) red[d][w] ^= mod_poly[w];
        }
    }

    /* Exact exhaustive check of ALL m^3 entries: (i, j, l) */
    long long mismatches = 0;
    for (int i = 0; i < m; ++i) {
        const uint64_t* ui = &U_col[(size_t)i * (size_t)rwords];
        for (int j = 0; j < m; ++j) {
            const uint64_t* vj = &V_col[(size_t)j * (size_t)rwords];
            for (int w = 0; w < rwords; ++w) prod[w] = ui[w] & vj[w];
            const uint64_t* expected = red[i + j];
            for (int l = 0; l < m; ++l) {
                const uint64_t* wl = &W_row[(size_t)l * (size_t)rwords];
                uint64_t acc = 0;
                for (int w = 0; w < rwords; ++w) acc ^= (prod[w] & wl[w]);
                int got = parity64(acc);
                int want = (int)((expected[l >> 6] >> (l & 63)) & 1ULL);
                if (got != want) {
                    if (mismatches < 5) {
                        fprintf(stderr, "[MISMATCH] %s: (i=%d,j=%d,l=%d) got=%d want=%d\n",
                                path, i, j, l, got, want);
                    }
                    mismatches++;
                }
            }
        }
    }
    if (mismatches != 0) {
        fprintf(stderr, "[FAIL] %s: %lld / %lld tensor mismatches\n",
                path, mismatches, (long long)m * m * m);
        goto cleanup;
    }

    const char* base = strrchr(path, '/');
    base = base ? base + 1 : path;
    printf("[PASS] %-16s | m=%3d | r=%4d products | xor=%6llu | exact %lld/%lld m^3 entries | hex-v1=STRICT_OK (%zu B)\n",
           base, m, r, (unsigned long long)xor_total, (long long)m * m * m, (long long)m * m * m, flen);
    rc = 0;

cleanup:
    free(prod);
    free(U_col);
    free(V_col);
    free(W_row);
    strvec_free(&U);
    strvec_free(&V);
    strvec_free(&W);
    free(arena);
    free(buf);
    return rc;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <mult-M.json>...\n", argv[0]);
        return 1;
    }
    int fails = 0;
    for (int i = 1; i < argc; ++i) fails += verify_one(argv[i]);
    printf("SUMMARY: %d/%d PASS\n", (argc - 1) - fails, argc - 1);
    return fails ? 1 : 0;
}
