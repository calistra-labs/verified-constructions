/*
 * Independent Zero-Dependency ISO C11 Verifier for Sliced Quantum Circuit Tensor-Network Contraction Plans
 * Checks against benchmark instance JSONs:
 *   1. Strict RFC 8259 JSON for both instance and solution files; solution file enforces
 *      exact key set {"slices", "path"} and strict structural limits:
 *      <= 20 MiB, <= 131,072 arrays+objects, <= 4,096 quotation marks, <= 262,144 commas.
 *   2. Exact T-1 contraction steps, valid SSA tensor IDs 0..2T-2, every ID 0..2T-3 used once.
 *   3. Slice list validity: distinct valid bond IDs, count <= max_slices (default 64), no open bond sliced.
 *   4. Exact 512-bit integer arithmetic (portable ISO C11, no floating-point or compiler extensions):
 *      exact peak storage <= 2^cap_log2 and exact decimal multiplication count.
 */
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_SOL_BYTES      (20U * 1024U * 1024U)
#define MAX_INST_BYTES     (64U * 1024U * 1024U)
#define MAX_SOL_CONTAINERS 131072U
#define MAX_SOL_QUOTES     4096U
#define MAX_SOL_COMMAS     262144U

#define BIG_LIMBS 16
#define BIG_BITS  (BIG_LIMBS * 32)

typedef struct {
    uint32_t w[BIG_LIMBS];
} BigUInt;

static void big_zero(BigUInt* a) {
    memset(a->w, 0, sizeof(a->w));
}

static int big_set_pow2(BigUInt* a, int exp) {
    if (exp < 0 || exp >= BIG_BITS) return 0;
    big_zero(a);
    a->w[exp >> 5] = (uint32_t)1U << (exp & 31);
    return 1;
}

static int big_add_pow2(BigUInt* a, int exp) {
    if (exp < 0 || exp >= BIG_BITS) return 0;
    int idx = exp >> 5;
    uint64_t carry = (uint64_t)1ULL << (exp & 31);
    for (int i = idx; i < BIG_LIMBS && carry; ++i) {
        uint64_t sum = (uint64_t)a->w[i] + carry;
        a->w[i] = (uint32_t)(sum & 0xFFFFFFFFULL);
        carry = sum >> 32;
    }
    return carry == 0;
}

static int big_sub_pow2(BigUInt* a, int exp) {
    if (exp < 0 || exp >= BIG_BITS) return 0;
    int idx = exp >> 5;
    uint64_t borrow = (uint64_t)1ULL << (exp & 31);
    for (int i = idx; i < BIG_LIMBS && borrow; ++i) {
        uint64_t cur = (uint64_t)a->w[i];
        if (cur >= borrow) {
            a->w[i] = (uint32_t)(cur - borrow);
            borrow = 0;
        } else {
            a->w[i] = (uint32_t)((cur + (1ULL << 32)) - borrow);
            borrow = 1;
        }
    }
    return borrow == 0;
}

static int big_shl(BigUInt* a, int shift) {
    if (shift < 0 || shift >= BIG_BITS) return 0;
    if (shift == 0) return 1;
    int word_shift = shift >> 5;
    int bit_shift = shift & 31;
    /* Check overflow: any non-zero bit shifted to >= BIG_BITS fails */
    for (int i = BIG_LIMBS - word_shift; i < BIG_LIMBS; ++i) {
        if (a->w[i] != 0) return 0;
    }
    if (bit_shift != 0) {
        int top = BIG_LIMBS - 1 - word_shift;
        if ((a->w[top] >> (32 - bit_shift)) != 0) return 0;
    }
    for (int i = BIG_LIMBS - 1; i >= 0; --i) {
        int src = i - word_shift;
        if (src < 0) {
            a->w[i] = 0;
        } else if (bit_shift == 0) {
            a->w[i] = a->w[src];
        } else {
            uint32_t hi = a->w[src] << bit_shift;
            uint32_t lo = (src > 0) ? (a->w[src - 1] >> (32 - bit_shift)) : 0U;
            a->w[i] = hi | lo;
        }
    }
    return 1;
}

static int big_cmp(const BigUInt* a, const BigUInt* b) {
    for (int i = BIG_LIMBS - 1; i >= 0; --i) {
        if (a->w[i] < b->w[i]) return -1;
        if (a->w[i] > b->w[i]) return 1;
    }
    return 0;
}

static void big_to_dec(const BigUInt* a, char* out, size_t out_cap) {
    BigUInt tmp = *a;
    uint32_t chunks[24];
    int nchunks = 0;
    for (;;) {
        int nonzero = 0;
        for (int i = 0; i < BIG_LIMBS; ++i) {
            if (tmp.w[i] != 0) { nonzero = 1; break; }
        }
        if (!nonzero) break;
        uint64_t rem = 0;
        for (int i = BIG_LIMBS - 1; i >= 0; --i) {
            uint64_t cur = (rem << 32) | (uint64_t)tmp.w[i];
            tmp.w[i] = (uint32_t)(cur / 1000000000ULL);
            rem = cur % 1000000000ULL;
        }
        chunks[nchunks++] = (uint32_t)rem;
    }
    if (nchunks == 0) {
        snprintf(out, out_cap, "0");
        return;
    }
    size_t pos = 0;
    int w = snprintf(out + pos, out_cap - pos, "%u", chunks[nchunks - 1]);
    if (w > 0) pos += (size_t)w;
    for (int i = nchunks - 2; i >= 0 && pos < out_cap; --i) {
        w = snprintf(out + pos, out_cap - pos, "%09u", chunks[i]);
        if (w > 0) pos += (size_t)w;
    }
}

static int popcnt64(uint64_t x) {
    x = x - ((x >> 1) & 0x5555555555555555ULL);
    x = (x & 0x3333333333333333ULL) + ((x >> 2) & 0x3333333333333333ULL);
    x = (x + (x >> 4)) & 0x0F0F0F0F0F0F0F0FULL;
    return (int)((x * 0x0101010101010101ULL) >> 56);
}

static int ctz64(uint64_t x) {
    return popcnt64((x & (0ULL - x)) - 1ULL);
}

static char* read_all(const char* path, size_t max_bytes, size_t* out_len) {
    FILE* f = fopen(path, "rb");
    if (!f) { perror(path); return NULL; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    if (sz <= 0 || (unsigned long)sz > (unsigned long)max_bytes) {
        fclose(f);
        return NULL;
    }
    char* b = (char*)malloc((size_t)sz + 1U);
    if (!b) { fclose(f); return NULL; }
    if (fread(b, 1U, (size_t)sz, f) != (size_t)sz) {
        free(b);
        fclose(f);
        return NULL;
    }
    fclose(f);
    if (memchr(b, '\0', (size_t)sz) != NULL) {
        free(b);
        return NULL;
    }
    b[sz] = '\0';
    *out_len = (size_t)sz;
    return b;
}

typedef struct {
    const char* p;
    const char* end;
} JsonCur;

static void skip_ws(JsonCur* jc) {
    while (jc->p < jc->end) {
        char c = *jc->p;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') jc->p++;
        else break;
    }
}

static int hex_digit_any(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static int parse_u4(JsonCur* jc, uint32_t* out) {
    if (jc->end - jc->p < 4) return 0;
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) {
        int d = hex_digit_any(jc->p[i]);
        if (d < 0) return 0;
        v = (v << 4) | (uint32_t)d;
    }
    jc->p += 4;
    *out = v;
    return 1;
}

static int skip_json_string(JsonCur* jc) {
    if (jc->p >= jc->end || *jc->p != '"') return 0;
    jc->p++;
    while (jc->p < jc->end) {
        unsigned char c = (unsigned char)*jc->p++;
        if (c == '"') return 1;
        if (c < 0x20U) return 0;
        if (c == '\\') {
            if (jc->p >= jc->end) return 0;
            char e = *jc->p++;
            switch (e) {
                case '"': case '\\': case '/': case 'b':
                case 'f': case 'n':  case 'r': case 't':
                    break;
                case 'u': {
                    uint32_t u1 = 0;
                    if (!parse_u4(jc, &u1)) return 0;
                    if (u1 >= 0xD800U && u1 <= 0xDBFFU) {
                        if (jc->end - jc->p < 2 || jc->p[0] != '\\' || jc->p[1] != 'u') return 0;
                        jc->p += 2;
                        uint32_t u2 = 0;
                        if (!parse_u4(jc, &u2) || u2 < 0xDC00U || u2 > 0xDFFFU) return 0;
                    } else if (u1 >= 0xDC00U && u1 <= 0xDFFFU) {
                        return 0;
                    }
                    break;
                }
                default:
                    return 0;
            }
        }
    }
    return 0;
}

/* Parse short JSON key into out[out_cap]; returns 1 on success, sets *out_len. */
static int parse_json_key(JsonCur* jc, char* out, size_t out_cap, size_t* out_len) {
    if (jc->p >= jc->end || *jc->p != '"') return 0;
    jc->p++;
    size_t n = 0;
    while (jc->p < jc->end) {
        unsigned char c = (unsigned char)*jc->p++;
        if (c == '"') {
            if (n < out_cap) out[n] = '\0';
            *out_len = n;
            return 1;
        }
        if (c < 0x20U) return 0;
        if (c == '\\') {
            if (jc->p >= jc->end) return 0;
            char e = *jc->p++;
            char decoded = 0;
            switch (e) {
                case '"':  decoded = '"';  break;
                case '\\': decoded = '\\'; break;
                case '/':  decoded = '/';  break;
                case 'b':  decoded = '\b'; break;
                case 'f':  decoded = '\f'; break;
                case 'n':  decoded = '\n'; break;
                case 'r':  decoded = '\r'; break;
                case 't':  decoded = '\t'; break;
                case 'u': {
                    uint32_t u1 = 0;
                    if (!parse_u4(jc, &u1)) return 0;
                    if (u1 >= 0xD800U && u1 <= 0xDBFFU) {
                        if (jc->end - jc->p < 2 || jc->p[0] != '\\' || jc->p[1] != 'u') return 0;
                        jc->p += 2;
                        uint32_t u2 = 0;
                        if (!parse_u4(jc, &u2) || u2 < 0xDC00U || u2 > 0xDFFFU) return 0;
                        if (n + 1U < out_cap) out[n] = '?';
                        n++;
                        continue;
                    } else if (u1 >= 0xDC00U && u1 <= 0xDFFFU) {
                        return 0;
                    }
                    decoded = (u1 <= 0x7FU) ? (char)u1 : '?';
                    break;
                }
                default:
                    return 0;
            }
            if (n + 1U < out_cap) out[n] = decoded;
            n++;
        } else {
            if (n + 1U < out_cap) out[n] = (char)c;
            n++;
        }
    }
    return 0;
}

static int parse_json_int(JsonCur* jc, int* out) {
    if (jc->p >= jc->end) return 0;
    int neg = 0;
    if (*jc->p == '-') {
        neg = 1;
        jc->p++;
        if (jc->p >= jc->end) return 0;
    }
    uint64_t val = 0;
    if (*jc->p == '0') {
        jc->p++;
        if (jc->p < jc->end && *jc->p >= '0' && *jc->p <= '9') return 0;
    } else if (*jc->p >= '1' && *jc->p <= '9') {
        while (jc->p < jc->end && *jc->p >= '0' && *jc->p <= '9') {
            uint64_t d = (uint64_t)(*jc->p - '0');
            if (val > ((uint64_t)INT_MAX + 1ULL - d) / 10ULL) return 0;
            val = val * 10ULL + d;
            jc->p++;
        }
    } else {
        return 0;
    }
    if (jc->p < jc->end && (*jc->p == '.' || *jc->p == 'e' || *jc->p == 'E')) return 0;
    if (neg) {
        if (val > (uint64_t)INT_MAX + 1ULL) return 0;
        *out = (val == (uint64_t)INT_MAX + 1ULL) ? INT_MIN : -(int)val;
    } else {
        if (val > (uint64_t)INT_MAX) return 0;
        *out = (int)val;
    }
    return 1;
}

static int skip_json_number(JsonCur* jc) {
    if (jc->p >= jc->end) return 0;
    if (*jc->p == '-') jc->p++;
    if (jc->p >= jc->end) return 0;
    if (*jc->p == '0') {
        jc->p++;
    } else if (*jc->p >= '1' && *jc->p <= '9') {
        while (jc->p < jc->end && *jc->p >= '0' && *jc->p <= '9') jc->p++;
    } else {
        return 0;
    }
    if (jc->p < jc->end && *jc->p == '.') {
        jc->p++;
        if (jc->p >= jc->end || *jc->p < '0' || *jc->p > '9') return 0;
        while (jc->p < jc->end && *jc->p >= '0' && *jc->p <= '9') jc->p++;
    }
    if (jc->p < jc->end && (*jc->p == 'e' || *jc->p == 'E')) {
        jc->p++;
        if (jc->p < jc->end && (*jc->p == '+' || *jc->p == '-')) jc->p++;
        if (jc->p >= jc->end || *jc->p < '0' || *jc->p > '9') return 0;
        while (jc->p < jc->end && *jc->p >= '0' && *jc->p <= '9') jc->p++;
    }
    return 1;
}

static int skip_json_value(JsonCur* jc, int depth) {
    if (depth > 128) return 0;
    skip_ws(jc);
    if (jc->p >= jc->end) return 0;
    char c = *jc->p;
    if (c == '"') return skip_json_string(jc);
    if (c == '-' || (c >= '0' && c <= '9')) return skip_json_number(jc);
    if (c == 't') {
        if (jc->end - jc->p >= 4 && memcmp(jc->p, "true", 4) == 0) { jc->p += 4; return 1; }
        return 0;
    }
    if (c == 'f') {
        if (jc->end - jc->p >= 5 && memcmp(jc->p, "false", 5) == 0) { jc->p += 5; return 1; }
        return 0;
    }
    if (c == 'n') {
        if (jc->end - jc->p >= 4 && memcmp(jc->p, "null", 4) == 0) { jc->p += 4; return 1; }
        return 0;
    }
    if (c == '[') {
        jc->p++;
        skip_ws(jc);
        if (jc->p < jc->end && *jc->p == ']') { jc->p++; return 1; }
        for (;;) {
            if (!skip_json_value(jc, depth + 1)) return 0;
            skip_ws(jc);
            if (jc->p >= jc->end) return 0;
            if (*jc->p == ',') {
                jc->p++;
                skip_ws(jc);
                if (jc->p >= jc->end || *jc->p == ']') return 0;
            } else if (*jc->p == ']') {
                jc->p++;
                return 1;
            } else {
                return 0;
            }
        }
    }
    if (c == '{') {
        jc->p++;
        skip_ws(jc);
        if (jc->p < jc->end && *jc->p == '}') { jc->p++; return 1; }
        for (;;) {
            if (!skip_json_string(jc)) return 0;
            skip_ws(jc);
            if (jc->p >= jc->end || *jc->p != ':') return 0;
            jc->p++;
            if (!skip_json_value(jc, depth + 1)) return 0;
            skip_ws(jc);
            if (jc->p >= jc->end) return 0;
            if (*jc->p == ',') {
                jc->p++;
                skip_ws(jc);
                if (jc->p >= jc->end || *jc->p == '}') return 0;
            } else if (*jc->p == '}') {
                jc->p++;
                return 1;
            } else {
                return 0;
            }
        }
    }
    return 0;
}

typedef struct {
    int* data;
    size_t count;
    size_t cap;
} IntVec;

static void intvec_free(IntVec* v) {
    free(v->data);
    v->data = NULL;
    v->count = 0;
    v->cap = 0;
}

static int intvec_push(IntVec* v, int val) {
    if (v->count == v->cap) {
        size_t ncap = v->cap ? v->cap * 2U : 64U;
        int* nd = (int*)realloc(v->data, ncap * sizeof(int));
        if (!nd) return 0;
        v->data = nd;
        v->cap = ncap;
    }
    v->data[v->count++] = val;
    return 1;
}

static int parse_int_array(JsonCur* jc, IntVec* out) {
    if (jc->p >= jc->end || *jc->p != '[') return 0;
    jc->p++;
    skip_ws(jc);
    if (jc->p < jc->end && *jc->p == ']') {
        jc->p++;
        return 1;
    }
    for (;;) {
        int v = 0;
        if (!parse_json_int(jc, &v)) return 0;
        if (!intvec_push(out, v)) return 0;
        skip_ws(jc);
        if (jc->p >= jc->end) return 0;
        if (*jc->p == ',') {
            jc->p++;
            skip_ws(jc);
            if (jc->p >= jc->end || *jc->p == ']') return 0;
        } else if (*jc->p == ']') {
            jc->p++;
            return 1;
        } else {
            return 0;
        }
    }
}

typedef struct {
    int a;
    int b;
} Pair;

typedef struct {
    Pair* data;
    size_t count;
    size_t cap;
} PairVec;

static void pairvec_free(PairVec* v) {
    free(v->data);
    v->data = NULL;
    v->count = 0;
    v->cap = 0;
}

static int pairvec_push(PairVec* v, int a, int b) {
    if (v->count == v->cap) {
        size_t ncap = v->cap ? v->cap * 2U : 256U;
        Pair* nd = (Pair*)realloc(v->data, ncap * sizeof(Pair));
        if (!nd) return 0;
        v->data = nd;
        v->cap = ncap;
    }
    v->data[v->count].a = a;
    v->data[v->count].b = b;
    v->count++;
    return 1;
}

static int parse_pair_array(JsonCur* jc, PairVec* out) {
    if (jc->p >= jc->end || *jc->p != '[') return 0;
    jc->p++;
    skip_ws(jc);
    if (jc->p < jc->end && *jc->p == ']') {
        jc->p++;
        return 1;
    }
    for (;;) {
        if (jc->p >= jc->end || *jc->p != '[') return 0;
        jc->p++;
        skip_ws(jc);
        int a = 0, b = 0;
        if (!parse_json_int(jc, &a)) return 0;
        skip_ws(jc);
        if (jc->p >= jc->end || *jc->p != ',') return 0;
        jc->p++;
        skip_ws(jc);
        if (!parse_json_int(jc, &b)) return 0;
        skip_ws(jc);
        if (jc->p >= jc->end || *jc->p != ']') return 0;
        jc->p++;
        if (!pairvec_push(out, a, b)) return 0;
        skip_ws(jc);
        if (jc->p >= jc->end) return 0;
        if (*jc->p == ',') {
            jc->p++;
            skip_ws(jc);
            if (jc->p >= jc->end || *jc->p == ']') return 0;
        } else if (*jc->p == ']') {
            jc->p++;
            return 1;
        } else {
            return 0;
        }
    }
}

typedef struct {
    IntVec* rows;
    size_t count;
    size_t cap;
} IntMat;

static void intmat_free(IntMat* m) {
    for (size_t i = 0; i < m->count; ++i) intvec_free(&m->rows[i]);
    free(m->rows);
    m->rows = NULL;
    m->count = 0;
    m->cap = 0;
}

static int parse_int_matrix(JsonCur* jc, IntMat* out) {
    if (jc->p >= jc->end || *jc->p != '[') return 0;
    jc->p++;
    skip_ws(jc);
    if (jc->p < jc->end && *jc->p == ']') {
        jc->p++;
        return 1;
    }
    for (;;) {
        if (out->count == out->cap) {
            size_t ncap = out->cap ? out->cap * 2U : 256U;
            IntVec* nr = (IntVec*)realloc(out->rows, ncap * sizeof(IntVec));
            if (!nr) return 0;
            out->rows = nr;
            out->cap = ncap;
        }
        IntVec row = {0};
        if (!parse_int_array(jc, &row)) {
            intvec_free(&row);
            return 0;
        }
        out->rows[out->count++] = row;
        skip_ws(jc);
        if (jc->p >= jc->end) return 0;
        if (*jc->p == ',') {
            jc->p++;
            skip_ws(jc);
            if (jc->p >= jc->end || *jc->p == ']') return 0;
        } else if (*jc->p == ']') {
            jc->p++;
            return 1;
        } else {
            return 0;
        }
    }
}

static int key_eq(const char* k, size_t klen, const char* lit) {
    size_t l = strlen(lit);
    return klen == l && memcmp(k, lit, l) == 0;
}

static int verify_pair(const char* inst_path, const char* sol_path) {
    size_t ilen = 0, slen = 0;
    char* ibuf = read_all(inst_path, MAX_INST_BYTES, &ilen);
    char* sbuf = read_all(sol_path, MAX_SOL_BYTES, &slen);
    if (!ibuf || !sbuf) {
        fprintf(stderr, "[FAIL] cannot read %s or %s (empty, NUL byte, or exceeds size limit)\n",
                inst_path, sol_path);
        free(ibuf);
        free(sbuf);
        return 1;
    }

    /* Check strict structural limits on solution file */
    size_t n_containers = 0, n_quotes = 0, n_commas = 0;
    for (size_t i = 0; i < slen; ++i) {
        char c = sbuf[i];
        if (c == '[' || c == '{') n_containers++;
        else if (c == '"') n_quotes++;
        else if (c == ',') n_commas++;
    }
    if (n_containers > MAX_SOL_CONTAINERS) {
        fprintf(stderr, "[FAIL] %s: arrays+objects %zu > %u\n", sol_path, n_containers, MAX_SOL_CONTAINERS);
        free(ibuf); free(sbuf); return 1;
    }
    if (n_quotes > MAX_SOL_QUOTES) {
        fprintf(stderr, "[FAIL] %s: quotation marks %zu > %u\n", sol_path, n_quotes, MAX_SOL_QUOTES);
        free(ibuf); free(sbuf); return 1;
    }
    if (n_commas > MAX_SOL_COMMAS) {
        fprintf(stderr, "[FAIL] %s: commas %zu > %u\n", sol_path, n_commas, MAX_SOL_COMMAS);
        free(ibuf); free(sbuf); return 1;
    }

    /* Parse instance JSON */
    int cap_log2 = -1, n_bonds = -1, max_slices = 64;
    unsigned inst_seen = 0;
    IntMat tensors = {0};
    IntVec slices = {0};
    PairVec path = {0};
    uint64_t* init_bits = NULL;
    uint64_t* slice_mask = NULL;
    uint64_t* bits = NULL;
    int* bond_deg = NULL;
    int* rem_deg = NULL;
    int* alive = NULL;
    int* used = NULL;
    int rc = 1;

    {
        JsonCur ic = { ibuf, ibuf + ilen };
        skip_ws(&ic);
        if (ic.p >= ic.end || *ic.p != '{') {
            fprintf(stderr, "[FAIL] %s: instance root must be JSON object\n", inst_path);
            goto cleanup;
        }
        ic.p++;
        skip_ws(&ic);
        if (ic.p >= ic.end || *ic.p == '}') {
            fprintf(stderr, "[FAIL] %s: empty instance JSON\n", inst_path);
            goto cleanup;
        }
        for (;;) {
            char key[128];
            size_t klen = 0;
            if (!parse_json_key(&ic, key, sizeof(key), &klen)) {
                fprintf(stderr, "[FAIL] %s: invalid instance JSON key\n", inst_path);
                goto cleanup;
            }
            skip_ws(&ic);
            if (ic.p >= ic.end || *ic.p != ':') {
                fprintf(stderr, "[FAIL] %s: missing ':' in instance JSON\n", inst_path);
                goto cleanup;
            }
            ic.p++;
            skip_ws(&ic);

            if (key_eq(key, klen, "cap_log2")) {
                if (inst_seen & 1U) { fprintf(stderr, "[FAIL] %s: duplicate cap_log2\n", inst_path); goto cleanup; }
                if (!parse_json_int(&ic, &cap_log2)) { fprintf(stderr, "[FAIL] %s: bad cap_log2\n", inst_path); goto cleanup; }
                inst_seen |= 1U;
            } else if (key_eq(key, klen, "n_bonds")) {
                if (inst_seen & 2U) { fprintf(stderr, "[FAIL] %s: duplicate n_bonds\n", inst_path); goto cleanup; }
                if (!parse_json_int(&ic, &n_bonds)) { fprintf(stderr, "[FAIL] %s: bad n_bonds\n", inst_path); goto cleanup; }
                inst_seen |= 2U;
            } else if (key_eq(key, klen, "max_slices")) {
                if (inst_seen & 4U) { fprintf(stderr, "[FAIL] %s: duplicate max_slices\n", inst_path); goto cleanup; }
                if (!parse_json_int(&ic, &max_slices)) { fprintf(stderr, "[FAIL] %s: bad max_slices\n", inst_path); goto cleanup; }
                inst_seen |= 4U;
            } else if (key_eq(key, klen, "tensors")) {
                if (inst_seen & 8U) { fprintf(stderr, "[FAIL] %s: duplicate tensors\n", inst_path); goto cleanup; }
                if (!parse_int_matrix(&ic, &tensors)) { fprintf(stderr, "[FAIL] %s: bad tensors\n", inst_path); goto cleanup; }
                inst_seen |= 8U;
            } else {
                if (!skip_json_value(&ic, 0)) {
                    fprintf(stderr, "[FAIL] %s: malformed value in instance JSON\n", inst_path);
                    goto cleanup;
                }
            }

            skip_ws(&ic);
            if (ic.p >= ic.end) { fprintf(stderr, "[FAIL] %s: unexpected EOF\n", inst_path); goto cleanup; }
            if (*ic.p == ',') {
                ic.p++;
                skip_ws(&ic);
                if (ic.p >= ic.end || *ic.p == '}') { fprintf(stderr, "[FAIL] %s: trailing comma\n", inst_path); goto cleanup; }
            } else if (*ic.p == '}') {
                ic.p++;
                break;
            } else {
                fprintf(stderr, "[FAIL] %s: syntax error in instance JSON\n", inst_path);
                goto cleanup;
            }
        }
        skip_ws(&ic);
        if (ic.p != ic.end) {
            fprintf(stderr, "[FAIL] %s: trailing bytes in instance JSON\n", inst_path);
            goto cleanup;
        }
    }

    if ((inst_seen & 0xBU) != 0xBU || cap_log2 < 0 || cap_log2 >= BIG_BITS || n_bonds <= 0 || max_slices < 0 || tensors.count < 1U) {
        fprintf(stderr, "[FAIL] %s: missing or invalid required instance fields\n", inst_path);
        goto cleanup;
    }

    /* Parse solution JSON strictly: exact key set {"slices", "path"} */
    {
        JsonCur sc = { sbuf, sbuf + slen };
        unsigned sol_seen = 0;
        skip_ws(&sc);
        if (sc.p >= sc.end || *sc.p != '{') {
            fprintf(stderr, "[FAIL] %s: solution root must be JSON object\n", sol_path);
            goto cleanup;
        }
        sc.p++;
        skip_ws(&sc);
        if (sc.p >= sc.end || *sc.p == '}') {
            fprintf(stderr, "[FAIL] %s: empty solution JSON object\n", sol_path);
            goto cleanup;
        }
        for (;;) {
            char key[64];
            size_t klen = 0;
            if (!parse_json_key(&sc, key, sizeof(key), &klen)) {
                fprintf(stderr, "[FAIL] %s: invalid key in solution JSON\n", sol_path);
                goto cleanup;
            }
            skip_ws(&sc);
            if (sc.p >= sc.end || *sc.p != ':') {
                fprintf(stderr, "[FAIL] %s: expected ':' after key in solution JSON\n", sol_path);
                goto cleanup;
            }
            sc.p++;
            skip_ws(&sc);

            if (key_eq(key, klen, "slices")) {
                if (sol_seen & 1U) { fprintf(stderr, "[FAIL] %s: duplicate key \"slices\"\n", sol_path); goto cleanup; }
                if (!parse_int_array(&sc, &slices)) { fprintf(stderr, "[FAIL] %s: invalid \"slices\" array\n", sol_path); goto cleanup; }
                sol_seen |= 1U;
            } else if (key_eq(key, klen, "path")) {
                if (sol_seen & 2U) { fprintf(stderr, "[FAIL] %s: duplicate key \"path\"\n", sol_path); goto cleanup; }
                if (!parse_pair_array(&sc, &path)) { fprintf(stderr, "[FAIL] %s: invalid \"path\" pair array\n", sol_path); goto cleanup; }
                sol_seen |= 2U;
            } else {
                fprintf(stderr, "[FAIL] %s: unexpected extra key \"%.*s\"\n", sol_path, (int)(klen < sizeof(key) ? klen : sizeof(key) - 1U), key);
                goto cleanup;
            }

            skip_ws(&sc);
            if (sc.p >= sc.end) { fprintf(stderr, "[FAIL] %s: unexpected EOF in solution JSON\n", sol_path); goto cleanup; }
            if (*sc.p == ',') {
                sc.p++;
                skip_ws(&sc);
                if (sc.p >= sc.end || *sc.p == '}') { fprintf(stderr, "[FAIL] %s: trailing comma in solution JSON\n", sol_path); goto cleanup; }
            } else if (*sc.p == '}') {
                sc.p++;
                break;
            } else {
                fprintf(stderr, "[FAIL] %s: missing comma or '}' in solution JSON\n", sol_path);
                goto cleanup;
            }
        }
        skip_ws(&sc);
        if (sc.p != sc.end) {
            fprintf(stderr, "[FAIL] %s: trailing bytes after solution JSON object\n", sol_path);
            goto cleanup;
        }
        if (sol_seen != 3U) {
            fprintf(stderr, "[FAIL] %s: solution must contain exactly \"slices\" and \"path\"\n", sol_path);
            goto cleanup;
        }
    }

    int T = (int)tensors.count;
    int nwords = (n_bonds + 63) / 64;
    int n_slices = (int)slices.count;
    if (n_slices > max_slices) {
        fprintf(stderr, "[FAIL] %s: slice count %d > max_slices %d\n", sol_path, n_slices, max_slices);
        goto cleanup;
    }

    init_bits = (uint64_t*)calloc((size_t)T * (size_t)nwords, sizeof(uint64_t));
    bond_deg = (int*)calloc((size_t)n_bonds, sizeof(int));
    slice_mask = (uint64_t*)calloc((size_t)nwords, sizeof(uint64_t));
    int total_ids = 2 * T - 1;
    bits = (uint64_t*)calloc((size_t)total_ids * (size_t)nwords, sizeof(uint64_t));
    alive = (int*)calloc((size_t)total_ids, sizeof(int));
    used = (int*)calloc((size_t)total_ids, sizeof(int));
    rem_deg = (int*)malloc((size_t)n_bonds * sizeof(int));
    if (!init_bits || !bond_deg || !slice_mask || !bits || !alive || !used || !rem_deg) {
        fprintf(stderr, "[FAIL] %s: out of memory\n", sol_path);
        goto cleanup;
    }

    for (int t = 0; t < T; ++t) {
        uint64_t* tw = &init_bits[(size_t)t * (size_t)nwords];
        for (size_t i = 0; i < tensors.rows[t].count; ++i) {
            int b = tensors.rows[t].data[i];
            if (b < 0 || b >= n_bonds) {
                fprintf(stderr, "[FAIL] %s: instance tensor %d has bad bond %d\n", inst_path, t, b);
                goto cleanup;
            }
            if ((tw[b >> 6] >> (b & 63)) & 1ULL) {
                fprintf(stderr, "[FAIL] %s: instance tensor %d has duplicate bond %d\n", inst_path, t, b);
                goto cleanup;
            }
            tw[b >> 6] |= (1ULL << (b & 63));
            bond_deg[b]++;
        }
    }

    for (int i = 0; i < n_slices; ++i) {
        int b = slices.data[i];
        if (b < 0 || b >= n_bonds) {
            fprintf(stderr, "[FAIL] %s: slice bond %d out of range [0, %d)\n", sol_path, b, n_bonds);
            goto cleanup;
        }
        if (bond_deg[b] < 2) {
            fprintf(stderr, "[FAIL] %s: slice bond %d is open/unused (deg=%d)\n", sol_path, b, bond_deg[b]);
            goto cleanup;
        }
        if ((slice_mask[b >> 6] >> (b & 63)) & 1ULL) {
            fprintf(stderr, "[FAIL] %s: duplicate slice bond %d\n", sol_path, b);
            goto cleanup;
        }
        slice_mask[b >> 6] |= (1ULL << (b & 63));
    }

    memcpy(rem_deg, bond_deg, (size_t)n_bonds * sizeof(int));
    for (int b = 0; b < n_bonds; ++b) {
        if ((slice_mask[b >> 6] >> (b & 63)) & 1ULL) rem_deg[b] = 0;
    }

    BigUInt cur_mem, peak_mem, mults_per_slice;
    big_zero(&cur_mem);
    big_zero(&peak_mem);
    big_zero(&mults_per_slice);
    int max_rk = 0;

    for (int t = 0; t < T; ++t) {
        uint64_t* dst = &bits[(size_t)t * (size_t)nwords];
        int rk = 0;
        for (int w = 0; w < nwords; ++w) {
            dst[w] = init_bits[(size_t)t * (size_t)nwords + (size_t)w] & ~slice_mask[w];
            rk += popcnt64(dst[w]);
        }
        alive[t] = 1;
        if (!big_add_pow2(&cur_mem, rk)) {
            fprintf(stderr, "[FAIL] %s: memory overflow at initial tensor %d (rk=%d)\n", sol_path, t, rk);
            goto cleanup;
        }
        if (rk > max_rk) max_rk = rk;
    }
    peak_mem = cur_mem;

    if (path.count != (size_t)(T - 1)) {
        fprintf(stderr, "[FAIL] %s: path length %zu != T-1 (%d)\n", sol_path, path.count, T - 1);
        goto cleanup;
    }

    for (int steps = 0; steps < T - 1; ++steps) {
        int a = path.data[steps].a;
        int b = path.data[steps].b;
        int out_id = T + steps;
        if (a < 0 || a >= out_id || b < 0 || b >= out_id || a == b || !alive[a] || !alive[b]) {
            fprintf(stderr, "[FAIL] %s: invalid contraction step %d: (%d, %d)\n", sol_path, steps, a, b);
            goto cleanup;
        }
        const uint64_t* wa = &bits[(size_t)a * (size_t)nwords];
        const uint64_t* wb = &bits[(size_t)b * (size_t)nwords];
        uint64_t* wo = &bits[(size_t)out_id * (size_t)nwords];
        int rk_a = 0, rk_b = 0, rk_u = 0, rk_o = 0;
        for (int w = 0; w < nwords; ++w) {
            uint64_t u = wa[w] | wb[w];
            uint64_t inter = wa[w] & wb[w];
            rk_a += popcnt64(wa[w]);
            rk_b += popcnt64(wb[w]);
            rk_u += popcnt64(u);
            uint64_t res = u;
            uint64_t m = inter;
            while (m) {
                int bit = ctz64(m);
                int bid = (w << 6) + bit;
                rem_deg[bid]--;
                if (rem_deg[bid] <= 1) res &= ~(1ULL << bit);
                m &= m - 1ULL;
            }
            wo[w] = res;
            rk_o += popcnt64(res);
        }
        if (!big_add_pow2(&mults_per_slice, rk_u)) {
            fprintf(stderr, "[FAIL] %s: mults overflow at step %d (rk_u=%d)\n", sol_path, steps, rk_u);
            goto cleanup;
        }
        BigUInt peak_cand = cur_mem;
        if (!big_add_pow2(&peak_cand, rk_o)) {
            fprintf(stderr, "[FAIL] %s: peak_mem overflow at step %d (rk_o=%d)\n", sol_path, steps, rk_o);
            goto cleanup;
        }
        if (big_cmp(&peak_cand, &peak_mem) > 0) peak_mem = peak_cand;
        cur_mem = peak_cand;
        if (!big_sub_pow2(&cur_mem, rk_a) || !big_sub_pow2(&cur_mem, rk_b)) {
            fprintf(stderr, "[FAIL] %s: internal memory accounting underflow at step %d\n", sol_path, steps);
            goto cleanup;
        }
        if (rk_o > max_rk) max_rk = rk_o;
        alive[a] = 0;
        alive[b] = 0;
        alive[out_id] = 1;
        used[a] = 1;
        used[b] = 1;
    }

    for (int id = 0; id < 2 * T - 2; ++id) {
        if (!used[id]) {
            fprintf(stderr, "[FAIL] %s: tensor %d unused\n", sol_path, id);
            goto cleanup;
        }
    }

    BigUInt cap_elems;
    if (!big_set_pow2(&cap_elems, cap_log2)) {
        fprintf(stderr, "[FAIL] %s: cap_log2=%d out of range\n", sol_path, cap_log2);
        goto cleanup;
    }
    char peak_dec[200], cap_dec[200], mult_dec[200];
    big_to_dec(&peak_mem, peak_dec, sizeof(peak_dec));
    big_to_dec(&cap_elems, cap_dec, sizeof(cap_dec));
    if (big_cmp(&peak_mem, &cap_elems) > 0) {
        fprintf(stderr, "[FAIL] %s: peak=%s > cap=2^%d (%s)\n", sol_path, peak_dec, cap_log2, cap_dec);
        goto cleanup;
    }

    BigUInt total_mults = mults_per_slice;
    if (!big_shl(&total_mults, n_slices)) {
        fprintf(stderr, "[FAIL] %s: total multiplications overflow (n_slices=%d)\n", sol_path, n_slices);
        goto cleanup;
    }
    big_to_dec(&total_mults, mult_dec, sizeof(mult_dec));

    const char* base = strrchr(sol_path, '/');
    base = base ? base + 1 : sol_path;
    printf("[PASS] %-28s | T=%4d slices=%2d | mults=%s | peak=%s <= 2^%d (max_rk=%d)\n",
           base, T, n_slices, mult_dec, peak_dec, cap_log2, max_rk);
    rc = 0;

cleanup:
    free(slice_mask);
    free(bits);
    free(alive);
    free(used);
    free(rem_deg);
    free(init_bits);
    free(bond_deg);
    intmat_free(&tensors);
    intvec_free(&slices);
    pairvec_free(&path);
    free(ibuf);
    free(sbuf);
    return rc;
}

int main(int argc, char** argv) {
    if (argc < 3 || (argc % 2) != 1) {
        fprintf(stderr, "Usage: %s <inst1.json> <sol1.json> [<inst2.json> <sol2.json> ...]\n", argv[0]);
        return 1;
    }
    int fails = 0, n = (argc - 1) / 2;
    for (int i = 0; i < n; ++i) fails += verify_pair(argv[1 + 2 * i], argv[2 + 2 * i]);
    printf("SUMMARY: %d/%d PASS\n", n - fails, n);
    return fails ? 1 : 0;
}
