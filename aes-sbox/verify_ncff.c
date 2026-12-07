/*
 * Independent Zero-Dependency ISO C11 Verifier for NIST NCFF-0.1-2026 AES S-Box Circuits
 * Verifies:
 *   1. Exact FIPS-197 AES S-Box on all 256/256 inputs (NIST MSB-first: x0=bit7..x7=bit0, y0=bit7..y7=bit0)
 *   2. Strict 2-input {AND, XOR, XNOR} basis (0 NOT, 0 OR, 0 constants)
 *   3. Acyclic DAG (every input defined strictly before use, 0 self-ops, 0 duplicate outputs, 0 dead gates)
 *   4. Header consistency against measured values:
 *      - % Tally of variables, % Tally of gates, % Gate depth / AND depth
 *      - % Gates per gate level, % AND gates per AND level
 *      - Internal: a1:aN t1:tM exact ranges
 *      - Gate-level header order (1..GD) matching measured gate depths
 *      - AND-level headers and NIST (subset k of n) tags (no tag iff single header)
 *   5. Strict filename parsing & agreement with measured (A, AD, G, GD, XX, XNOR)
 *
 * Build & run:
 *   cc -O2 -std=c11 -pedantic-errors -Wall -Wextra -Werror verify_ncff.c -o verify_ncff
 *   ./verify_ncff data/slp/aes/aes-sbox/<file>.circ.txt
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define MAX_WIRES    1024
#define MAX_GATES    1024
#define MAX_GL       128
#define MAX_AL       64
#define MAX_AND_HDRS 256
#define NAME_LEN     24

typedef struct { int op; int a; int b; } Gate; /* 0=AND, 1=XOR, 2=XNOR */
typedef struct { int lvl; int has_subset; int sub_k; int sub_n; int gate_cnt; } AndHdr;

static uint8_t gf_mul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    for (int i = 0; i < 8; ++i) {
        if (b & 1u) p ^= a;
        uint8_t hi = a & 0x80u;
        a = (uint8_t)(a << 1);
        if (hi) a ^= 0x1bu;
        b >>= 1;
    }
    return p;
}
static uint8_t gf_inv(uint8_t x) {
    if (x == 0u) return 0u;
    uint8_t r = 1u, base = x;
    for (int e = 254; e > 0; e >>= 1) {
        if (e & 1) r = gf_mul(r, base);
        base = gf_mul(base, base);
    }
    return r;
}
static uint8_t fips197_sbox(uint8_t x) {
    uint8_t b = gf_inv(x);
    return (uint8_t)(b ^ ((b << 1) | (b >> 7))
                       ^ ((b << 2) | (b >> 6))
                       ^ ((b << 3) | (b >> 5))
                       ^ ((b << 4) | (b >> 4))
                       ^ 0x63u);
}

static int find_name(char names[][NAME_LEN], int cnt, const char* s) {
    for (int i = 0; i < cnt; ++i) if (strcmp(names[i], s) == 0) return i;
    return -1;
}

static int parse_int_seq(const char* p, int* out, int cap) {
    int n = 0;
    for (;;) {
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0' || *p == '\n' || *p == '\r') return n;
        char* end = NULL;
        long v = strtol(p, &end, 10);
        if (end == p || v < 0 || v > 1000000 || n >= cap) return -1;
        out[n++] = (int)v;
        p = end;
    }
}

static int verify_file(const char* path, const uint8_t sbox[256]) {
    FILE* f = fopen(path, "r");
    if (!f) { perror(path); return 1; }

    /* Strict filename check upfront */
    const char* base = strrchr(path, '/');
    base = base ? base + 1 : path;
    int fa = -1, fad = -1, fg = -1, fgd = -1, fxx = -1, fxnor = -1;
    int fn_chars = 0;
    if (sscanf(base, "aes-sbox-a%d-ad%d-g%d-gd%d-xx%d-%d.circ.txt%n",
               &fa, &fad, &fg, &fgd, &fxx, &fxnor, &fn_chars) != 6 ||
        base[fn_chars] != '\0') {
        fprintf(stderr, "[FAIL] %s: filename does not match aes-sbox-aA-adAD-gG-gdGD-xxX-Y.circ.txt\n", base);
        fclose(f);
        return 1;
    }

    char names[MAX_WIRES][NAME_LEN];
    int n_names = 0;
    char in_prefix = '\0', out_prefix = '\0';
    int in_slp = 0, saw_slp = 0, saw_end_slp = 0;

    /* Parsed header expectations */
    int has_tally_vars = 0, hdr_vars = 0, hdr_ins = 0, hdr_outs = 0, hdr_inter = 0;
    int has_tally_gates = 0, hdr_gates = 0, hdr_and = 0, hdr_xor = 0, hdr_xnor = 0;
    int has_depths = 0, hdr_gd = 0, hdr_ad = 0;
    int has_gl_seq = 0, hdr_gl[MAX_GL], hdr_gl_n = 0;
    int has_al_seq = 0, hdr_al[MAX_AL], hdr_al_n = 0;
    int has_internal = 0, hdr_int_a_lo = 0, hdr_int_a_hi = 0, hdr_int_t_lo = 0, hdr_int_t_hi = 0;

    Gate gates[MAX_GATES];
    int n_gates = 0;
    int n_and = 0, n_xor = 0, n_xnor = 0;
    int depth[MAX_WIRES];
    int adepth[MAX_WIRES];
    int used[MAX_WIRES];
    int meas_gl[MAX_GL];
    int meas_al[MAX_AL];
    memset(depth, 0, sizeof(depth));
    memset(adepth, 0, sizeof(adepth));
    memset(used, 0, sizeof(used));
    memset(meas_gl, 0, sizeof(meas_gl));
    memset(meas_al, 0, sizeof(meas_al));

    AndHdr and_hdrs[MAX_AND_HDRS];
    int n_and_hdrs = 0;

    char line[1024];
    int cur_gl = 0, cur_gl_gates = 0;
    int cur_and_hdr_idx = -1, last_al_in_gl = 0;

    while (fgets(line, sizeof(line), f)) {
        size_t llen = strlen(line);
        if (llen == sizeof(line) - 1 && line[llen - 1] != '\n') {
            fprintf(stderr, "[FAIL] %s: line exceeds buffer limit\n", base);
            fclose(f); return 1;
        }
        if (!saw_slp) {
            if (strncmp(line, "begin SLP", 9) == 0) {
                if (in_prefix == '\0' || out_prefix == '\0') {
                    fprintf(stderr, "[FAIL] %s: missing Inputs: or Outputs: declaration before SLP\n", base);
                    fclose(f); return 1;
                }
                for (int i = 0; i < 8; ++i) {
                    if (n_names >= MAX_WIRES) { fclose(f); return 1; }
                    snprintf(names[n_names++], NAME_LEN, "%c%d", in_prefix, i);
                }
                in_slp = 1;
                saw_slp = 1;
                continue;
            }
            const char* p = line;
            while (*p == ' ' || *p == '\t') p++;
            if (strncmp(p, "% Tally of variables (", 22) == 0) {
                if (sscanf(p, "%% Tally of variables (%d): %d inputs; %d outputs; %d intermediates",
                           &hdr_vars, &hdr_ins, &hdr_outs, &hdr_inter) != 4) {
                    fprintf(stderr, "[FAIL] %s: malformed Tally of variables line\n", base);
                    fclose(f); return 1;
                }
                has_tally_vars = 1;
            } else if (strncmp(p, "% Tally of gates (", 18) == 0) {
                if (sscanf(p, "%% Tally of gates (%d): %d AND; %d XOR; %d XNOR",
                           &hdr_gates, &hdr_and, &hdr_xor, &hdr_xnor) != 4) {
                    fprintf(stderr, "[FAIL] %s: malformed Tally of gates line\n", base);
                    fclose(f); return 1;
                }
                has_tally_gates = 1;
            } else if (strncmp(p, "% Gate depth ", 13) == 0) {
                if (sscanf(p, "%% Gate depth %d; AND depth %d", &hdr_gd, &hdr_ad) != 2) {
                    fprintf(stderr, "[FAIL] %s: malformed Gate depth / AND depth line\n", base);
                    fclose(f); return 1;
                }
                has_depths = 1;
            } else if (strncmp(p, "% Gates per gate level:", 23) == 0) {
                hdr_gl_n = parse_int_seq(p + 23, hdr_gl, MAX_GL);
                if (hdr_gl_n <= 0) {
                    fprintf(stderr, "[FAIL] %s: malformed Gates per gate level line\n", base);
                    fclose(f); return 1;
                }
                has_gl_seq = 1;
            } else if (strncmp(p, "% AND gates per AND level:", 26) == 0) {
                hdr_al_n = parse_int_seq(p + 26, hdr_al, MAX_AL);
                if (hdr_al_n <= 0) {
                    fprintf(stderr, "[FAIL] %s: malformed AND gates per AND level line\n", base);
                    fclose(f); return 1;
                }
                has_al_seq = 1;
            } else if (strncmp(line, "Inputs:", 7) == 0) {
                char c1 = 0, c2 = 0; int lo = -1, hi = -1;
                if (sscanf(line + 7, " %c%d:%c%d", &c1, &lo, &c2, &hi) != 4 || c1 != c2 || lo != 0 || hi != 7) {
                    fprintf(stderr, "[FAIL] %s: malformed Inputs line\n", base);
                    fclose(f); return 1;
                }
                in_prefix = c1;
            } else if (strncmp(line, "Outputs:", 8) == 0) {
                char c1 = 0, c2 = 0; int lo = -1, hi = -1;
                if (sscanf(line + 8, " %c%d:%c%d", &c1, &lo, &c2, &hi) != 4 || c1 != c2 || lo != 0 || hi != 7) {
                    fprintf(stderr, "[FAIL] %s: malformed Outputs line\n", base);
                    fclose(f); return 1;
                }
                out_prefix = c1;
            } else if (strncmp(line, "Internal:", 9) == 0) {
                if (sscanf(line + 9, " a%d:a%d t%d:t%d",
                           &hdr_int_a_lo, &hdr_int_a_hi, &hdr_int_t_lo, &hdr_int_t_hi) != 4 ||
                    hdr_int_a_lo != 1 || hdr_int_t_lo != 1 || hdr_int_a_hi < 0 || hdr_int_t_hi < 0) {
                    fprintf(stderr, "[FAIL] %s: malformed Internal line\n", base);
                    fclose(f); return 1;
                }
                has_internal = 1;
            }
            continue;
        }

        if (strncmp(line, "end SLP", 7) == 0) {
            if (cur_gl > 0 && cur_gl_gates == 0) {
                fprintf(stderr, "[FAIL] %s: empty Gate level %d\n", base, cur_gl);
                fclose(f); return 1;
            }
            in_slp = 0;
            saw_end_slp = 1;
            break;
        }
        if (!in_slp) continue;

        char* p = line;
        while (*p == ' ' || *p == '\t') ++p;
        if (*p == '\0' || *p == '\n' || *p == '\r') continue;

        /* Gate level / AND level headers inside SLP */
        if (*p == '%') {
            int pcts = 0;
            while (p[pcts] == '%') pcts++;
            if (pcts == 24 && strncmp(p + 24, " Gate level ", 12) == 0) {
                int gl = 0, nch = 0;
                if (sscanf(p + 36, "%d%n", &gl, &nch) != 1 || gl != cur_gl + 1 || gl >= MAX_GL) {
                    fprintf(stderr, "[FAIL] %s: out-of-order Gate level header (got %d, expected %d)\n",
                            base, gl, cur_gl + 1);
                    fclose(f); return 1;
                }
                const char* tail = p + 36 + nch;
                while (*tail == ' ' || *tail == '\t') tail++;
                if (*tail != '\n' && *tail != '\r' && *tail != '\0') {
                    fprintf(stderr, "[FAIL] %s: trailing garbage on Gate level header\n", base);
                    fclose(f); return 1;
                }
                if (cur_gl > 0 && cur_gl_gates == 0) {
                    fprintf(stderr, "[FAIL] %s: empty Gate level %d\n", base, cur_gl);
                    fclose(f); return 1;
                }
                cur_gl = gl;
                cur_gl_gates = 0;
                cur_and_hdr_idx = -1;
                last_al_in_gl = 0;
                continue;
            }
            if (pcts == 12 && strncmp(p + 12, " AND level ", 11) == 0) {
                if (cur_gl <= 0) {
                    fprintf(stderr, "[FAIL] %s: AND level header before Gate level 1\n", base);
                    fclose(f); return 1;
                }
                if (n_and_hdrs >= MAX_AND_HDRS) {
                    fprintf(stderr, "[FAIL] %s: too many AND level headers\n", base);
                    fclose(f); return 1;
                }
                int al = 0, nch = 0;
                if (sscanf(p + 23, "%d%n", &al, &nch) != 1 || al < 1 || al >= MAX_AL) {
                    fprintf(stderr, "[FAIL] %s: invalid AND level header\n", base);
                    fclose(f); return 1;
                }
                if (al <= last_al_in_gl) {
                    fprintf(stderr, "[FAIL] %s: non-increasing AND level %d inside Gate level %d\n", base, al, cur_gl);
                    fclose(f); return 1;
                }
                const char* tail = p + 23 + nch;
                int has_sub = 0, sk = 0, sn = 0, snch = 0;
                if (strncmp(tail, " (subset ", 9) == 0) {
                    if (sscanf(tail, " (subset %d of %d)%n", &sk, &sn, &snch) != 2 || sk < 1 || sn < 2 || sk > sn) {
                        fprintf(stderr, "[FAIL] %s: malformed AND level subset tag: %s", base, p);
                        fclose(f); return 1;
                    }
                    has_sub = 1;
                    tail += snch;
                }
                while (*tail == ' ' || *tail == '\t') tail++;
                if (*tail != '\n' && *tail != '\r' && *tail != '\0') {
                    fprintf(stderr, "[FAIL] %s: trailing text on AND level header: %s", base, p);
                    fclose(f); return 1;
                }
                cur_and_hdr_idx = n_and_hdrs++;
                and_hdrs[cur_and_hdr_idx].lvl = al;
                and_hdrs[cur_and_hdr_idx].has_subset = has_sub;
                and_hdrs[cur_and_hdr_idx].sub_k = sk;
                and_hdrs[cur_and_hdr_idx].sub_n = sn;
                and_hdrs[cur_and_hdr_idx].gate_cnt = 0;
                last_al_in_gl = al;
                continue;
            }
            fprintf(stderr, "[FAIL] %s: unrecognized comment inside SLP: %s", base, p);
            fclose(f); return 1;
        }

        if (cur_gl <= 0) {
            fprintf(stderr, "[FAIL] %s: gate before Gate level 1 header\n", base);
            fclose(f); return 1;
        }
        char op_s[32], out_s[NAME_LEN], a_s[NAME_LEN], b_s[NAME_LEN], extra[NAME_LEN];
        int nf = sscanf(p, "%31s %23s %23s %23s %23s", op_s, out_s, a_s, b_s, extra);
        if (nf != 4) {
            fprintf(stderr, "[FAIL] %s: invalid gate line (%d tokens): %s", base, nf, p);
            fclose(f); return 1;
        }
        int op = -1;
        if (strcmp(op_s, "AND") == 0) { op = 0; n_and++; }
        else if (strcmp(op_s, "XOR") == 0) { op = 1; n_xor++; }
        else if (strcmp(op_s, "XNOR") == 0) { op = 2; n_xnor++; }
        else {
            fprintf(stderr, "[FAIL] %s: disallowed gate op '%s'\n", base, op_s);
            fclose(f); return 1;
        }
        int ia = find_name(names, n_names, a_s);
        int ib = find_name(names, n_names, b_s);
        if (ia < 0 || ib < 0) {
            fprintf(stderr, "[FAIL] %s: undefined input wire (%s, %s) on gate %s\n", base, a_s, b_s, out_s);
            fclose(f); return 1;
        }
        if (ia == ib) {
            fprintf(stderr, "[FAIL] %s: self-op on wire %s\n", base, out_s);
            fclose(f); return 1;
        }
        if (find_name(names, n_names, out_s) >= 0) {
            fprintf(stderr, "[FAIL] %s: duplicate wire definition '%s'\n", base, out_s);
            fclose(f); return 1;
        }
        if (n_names >= MAX_WIRES || n_gates >= MAX_GATES) {
            fprintf(stderr, "[FAIL] %s: circuit exceeds static verifier limits (%d)\n", base, MAX_GATES);
            fclose(f); return 1;
        }

        int w = n_names;
        snprintf(names[n_names++], NAME_LEN, "%s", out_s);
        gates[n_gates].op = op;
        gates[n_gates].a = ia;
        gates[n_gates].b = ib;
        int da = depth[ia], db = depth[ib];
        int d_w = (da > db ? da : db) + 1;
        int aa = adepth[ia], ab = adepth[ib];
        int ad_w = (aa > ab ? aa : ab) + (op == 0 ? 1 : 0);
        if (d_w >= MAX_GL || ad_w >= MAX_AL) {
            fprintf(stderr, "[FAIL] %s: depth (%d) or AND-depth (%d) exceeds limits\n", base, d_w, ad_w);
            fclose(f); return 1;
        }
        if (d_w != cur_gl) {
            fprintf(stderr, "[FAIL] %s: gate %s has measured depth %d under Gate level %d\n", base, out_s, d_w, cur_gl);
            fclose(f); return 1;
        }
        if (op == 0) {
            if (cur_and_hdr_idx < 0 || and_hdrs[cur_and_hdr_idx].lvl != ad_w) {
                fprintf(stderr, "[FAIL] %s: AND gate %s has measured AND depth %d under wrong/missing AND level header\n",
                        base, out_s, ad_w);
                fclose(f); return 1;
            }
            and_hdrs[cur_and_hdr_idx].gate_cnt++;
            meas_al[ad_w]++;
        } else {
            if (cur_and_hdr_idx >= 0) {
                fprintf(stderr, "[FAIL] %s: linear gate %s placed after AND level header in Gate level %d\n",
                        base, out_s, cur_gl);
                fclose(f); return 1;
            }
        }
        depth[w] = d_w;
        adepth[w] = ad_w;
        meas_gl[d_w]++;
        cur_gl_gates++;
        n_gates++;
    }
    fclose(f);

    if (!saw_slp || !saw_end_slp) {
        fprintf(stderr, "[FAIL] %s: missing begin SLP / end SLP\n", base);
        return 1;
    }

    /* Check required header lines exist */
    if (!has_tally_vars || !has_tally_gates || !has_depths || !has_gl_seq || !has_al_seq || !has_internal) {
        fprintf(stderr, "[FAIL] %s: missing required NCFF header line(s)\n", base);
        return 1;
    }

    /* Output wires + dead gate check */
    int out_w[8];
    int max_gd = 0, max_ad = 0;
    for (int i = 0; i < 8; ++i) {
        char buf[NAME_LEN];
        snprintf(buf, NAME_LEN, "%c%d", out_prefix, i);
        out_w[i] = find_name(names, n_names, buf);
        if (out_w[i] < 0) {
            fprintf(stderr, "[FAIL] %s: missing output wire %s\n", base, buf);
            return 1;
        }
        if (depth[out_w[i]] > max_gd) max_gd = depth[out_w[i]];
        if (adepth[out_w[i]] > max_ad) max_ad = adepth[out_w[i]];
        used[out_w[i]] = 1;
    }
    for (int i = n_gates - 1; i >= 0; --i) {
        int w = 8 + i;
        if (used[w]) { used[gates[i].a] = 1; used[gates[i].b] = 1; }
    }
    for (int i = 0; i < n_gates; ++i) {
        if (!used[8 + i]) {
            fprintf(stderr, "[FAIL] %s: dead/unused gate %s\n", base, names[8 + i]);
            return 1;
        }
    }

    /* Check max gate/AND depth across all gates equals output depth and Gate level headers */
    if (cur_gl != max_gd) {
        fprintf(stderr, "[FAIL] %s: last Gate level header %d != measured GD %d\n", base, cur_gl, max_gd);
        return 1;
    }

    /* Verify Internal: a1:aN t1:tM ranges match actual defined non-output wires exactly */
    int seen_a[MAX_GATES + 1], seen_t[MAX_GATES + 1];
    memset(seen_a, 0, sizeof(seen_a));
    memset(seen_t, 0, sizeof(seen_t));
    int cnt_int_a = 0, cnt_int_t = 0;
    for (int i = 0; i < n_gates; ++i) {
        int w = 8 + i;
        const char* nm = names[w];
        int is_out = 0;
        for (int o = 0; o < 8; ++o) if (out_w[o] == w) { is_out = 1; break; }
        if (is_out) continue;
        int idx = 0, nch = 0;
        if (nm[0] == 'a' && sscanf(nm + 1, "%d%n", &idx, &nch) == 1 && nm[1 + nch] == '\0') {
            if (idx < 1 || idx > hdr_int_a_hi || idx > MAX_GATES || seen_a[idx]) {
                fprintf(stderr, "[FAIL] %s: internal wire %s outside Internal a1:a%d\n", base, nm, hdr_int_a_hi);
                return 1;
            }
            seen_a[idx] = 1; cnt_int_a++;
        } else if (nm[0] == 't' && sscanf(nm + 1, "%d%n", &idx, &nch) == 1 && nm[1 + nch] == '\0') {
            if (idx < 1 || idx > hdr_int_t_hi || idx > MAX_GATES || seen_t[idx]) {
                fprintf(stderr, "[FAIL] %s: internal wire %s outside Internal t1:t%d\n", base, nm, hdr_int_t_hi);
                return 1;
            }
            seen_t[idx] = 1; cnt_int_t++;
        } else {
            fprintf(stderr, "[FAIL] %s: unexpected internal wire name '%s'\n", base, nm);
            return 1;
        }
    }
    if (cnt_int_a != hdr_int_a_hi || cnt_int_t != hdr_int_t_hi) {
        fprintf(stderr, "[FAIL] %s: Internal counts (a=%d, t=%d) != declared (a1:a%d, t1:t%d)\n",
                base, cnt_int_a, cnt_int_t, hdr_int_a_hi, hdr_int_t_hi);
        return 1;
    }

    /* Verify all header tallies against measured values */
    if (hdr_vars != 8 + n_gates || hdr_ins != 8 || hdr_outs != 8 || hdr_inter != n_gates - 8) {
        fprintf(stderr, "[FAIL] %s: Tally of variables mismatch (hdr=%d/%d/%d/%d vs meas=%d/8/8/%d)\n",
                base, hdr_vars, hdr_ins, hdr_outs, hdr_inter, 8 + n_gates, n_gates - 8);
        return 1;
    }
    if (hdr_gates != n_gates || hdr_and != n_and || hdr_xor != n_xor || hdr_xnor != n_xnor) {
        fprintf(stderr, "[FAIL] %s: Tally of gates mismatch (hdr=%d:%d/%d/%d vs meas=%d:%d/%d/%d)\n",
                base, hdr_gates, hdr_and, hdr_xor, hdr_xnor, n_gates, n_and, n_xor, n_xnor);
        return 1;
    }
    if (hdr_gd != max_gd || hdr_ad != max_ad) {
        fprintf(stderr, "[FAIL] %s: Depth header mismatch (hdr GD=%d AD=%d vs meas GD=%d AD=%d)\n",
                base, hdr_gd, hdr_ad, max_gd, max_ad);
        return 1;
    }
    if (hdr_gl_n != max_gd) {
        fprintf(stderr, "[FAIL] %s: Gates per gate level length %d != GD %d\n", base, hdr_gl_n, max_gd);
        return 1;
    }
    for (int gl = 1; gl <= max_gd; ++gl) {
        if (hdr_gl[gl - 1] != meas_gl[gl]) {
            fprintf(stderr, "[FAIL] %s: Gates at level %d: header=%d vs measured=%d\n",
                    base, gl, hdr_gl[gl - 1], meas_gl[gl]);
            return 1;
        }
    }
    if (hdr_al_n != max_ad) {
        fprintf(stderr, "[FAIL] %s: AND gates per AND level length %d != AD %d\n", base, hdr_al_n, max_ad);
        return 1;
    }
    for (int al = 1; al <= max_ad; ++al) {
        if (hdr_al[al - 1] != meas_al[al]) {
            fprintf(stderr, "[FAIL] %s: AND gates at level %d: header=%d vs measured=%d\n",
                    base, al, hdr_al[al - 1], meas_al[al]);
            return 1;
        }
    }

    /* Verify AND-level headers & NIST (subset k of n) tags */
    int al_total_hdrs[MAX_AL];
    int al_seen_hdrs[MAX_AL];
    memset(al_total_hdrs, 0, sizeof(al_total_hdrs));
    memset(al_seen_hdrs, 0, sizeof(al_seen_hdrs));
    for (int i = 0; i < n_and_hdrs; ++i) {
        if (and_hdrs[i].gate_cnt <= 0) {
            fprintf(stderr, "[FAIL] %s: empty AND level %d header\n", base, and_hdrs[i].lvl);
            return 1;
        }
        al_total_hdrs[and_hdrs[i].lvl]++;
    }
    for (int i = 0; i < n_and_hdrs; ++i) {
        int al = and_hdrs[i].lvl;
        int tot = al_total_hdrs[al];
        int k = ++al_seen_hdrs[al];
        if (tot == 1) {
            if (and_hdrs[i].has_subset) {
                fprintf(stderr, "[FAIL] %s: single-header AND level %d must not have subset tag\n", base, al);
                return 1;
            }
        } else {
            if (!and_hdrs[i].has_subset || and_hdrs[i].sub_k != k || and_hdrs[i].sub_n != tot) {
                fprintf(stderr, "[FAIL] %s: AND level %d header %d missing/wrong (subset %d of %d)\n",
                        base, al, k, k, tot);
                return 1;
            }
        }
    }

    /* Verify filename parameters match measured values */
    if (fa != n_and || fad != max_ad || fg != n_gates || fgd != max_gd ||
        fxx != (n_xor + n_xnor) || fxnor != n_xnor) {
        fprintf(stderr, "[FAIL] %s: filename metrics mismatch measured (a%d-ad%d-g%d-gd%d-xx%d-%d)\n",
                base, n_and, max_ad, n_gates, max_gd, n_xor + n_xnor, n_xnor);
        return 1;
    }

    /* Exhaustive 256/256 FIPS-197 check under NIST MSB-first convention (x0=bit7..x7=bit0) */
    int pass_cnt = 0;
    for (int x = 0; x < 256; ++x) {
        uint8_t val[MAX_WIRES];
        for (int i = 0; i < 8; ++i) val[i] = (uint8_t)((x >> (7 - i)) & 1);
        for (int i = 0; i < n_gates; ++i) {
            uint8_t va = val[gates[i].a], vb = val[gates[i].b];
            val[8 + i] = (gates[i].op == 0) ? (uint8_t)(va & vb)
                       : (gates[i].op == 1) ? (uint8_t)(va ^ vb)
                                            : (uint8_t)((va ^ vb) ^ 1u);
        }
        uint8_t y = 0;
        for (int i = 0; i < 8; ++i) y |= (uint8_t)(val[out_w[i]] << (7 - i));
        if (y == sbox[x]) pass_cnt++;
    }
    if (pass_cnt != 256) {
        fprintf(stderr, "[FAIL] %s: FIPS-197 MSB-first match %d/256\n", base, pass_cnt);
        return 1;
    }

    printf("[PASS] %-44s | G=%3d (A=%2d XOR=%2d XNOR=%2d) | GD=%2d AD=%d | HDR+SUBSET=OK | FIPS197=256/256\n",
           base, n_gates, n_and, n_xor, n_xnor, max_gd, max_ad);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) { fprintf(stderr, "Usage: %s <aes-sbox-*.circ.txt>...\n", argv[0]); return 1; }
    uint8_t sbox[256];
    for (int x = 0; x < 256; ++x) sbox[x] = fips197_sbox((uint8_t)x);
    if (sbox[0x00] != 0x63u || sbox[0x01] != 0x7cu || sbox[0x53] != 0xedu || sbox[0xff] != 0x16u) {
        fprintf(stderr, "FIPS-197 self-test failed\n"); return 1;
    }
    int fails = 0;
    for (int i = 1; i < argc; ++i) fails += verify_file(argv[i], sbox);
    printf("SUMMARY: %d/%d PASS\n", (argc - 1) - fails, argc - 1);
    return fails ? 1 : 0;
}
