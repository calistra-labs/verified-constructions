#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

echo "=== [1/4] Checking SHA256SUMS ==="
(cd "$ROOT" && sha256sum -c SHA256SUMS --quiet)
echo "SHA256SUMS: ALL $(wc -l < "$ROOT/SHA256SUMS") FILES INTACT"

CFLAGS="-O2 -std=c11 -pedantic-errors -Wall -Wextra -Werror"

for CC in gcc clang; do
  if ! command -v "$CC" >/dev/null 2>&1; then
    echo "ERROR: required ISO C11 compiler not found: $CC" >&2
    exit 1
  fi

  echo "=== [2/4] AES S-Box NCFF-0.1-2026 ($CC) ==="
  "$CC" $CFLAGS "$ROOT/aes-sbox/verify_ncff.c" -o "$TMP/verify_ncff"
  "$TMP/verify_ncff" "$ROOT"/aes-sbox/data/slp/aes/aes-sbox/*.circ.txt

  sed 's/^XOR y3 /XNOR y3 /' "$ROOT/aes-sbox/data/slp/aes/aes-sbox/aes-sbox-a32-ad7-g102-gd27-xx70-8.circ.txt" \
    > "$TMP/aes-sbox-a32-ad7-g102-gd27-xx70-8.circ.txt"
  if "$TMP/verify_ncff" "$TMP/aes-sbox-a32-ad7-g102-gd27-xx70-8.circ.txt" >/dev/null 2>&1; then
    echo "ERROR: verify_ncff failed to reject tampered circuit ($CC)" >&2
    exit 1
  fi
  echo "[PASS] verify_ncff tamper rejection ($CC)"

  echo "=== [3/4] Exact Ternary Matrix Multiplication ($CC) ==="
  "$CC" $CFLAGS "$ROOT/matrix-multiplication/verify.c" -o "$TMP/verify_matmul"
  "$TMP/verify_matmul" "$ROOT/matrix-multiplication"

  echo "=== [4/4] NIST Binary-Field GF(2^m) Bilinear Multiplication ($CC) ==="
  "$CC" $CFLAGS "$ROOT/gf2m-multiplication/verify_gf2m.c" -o "$TMP/verify_gf2m"
  "$TMP/verify_gf2m" \
    "$ROOT/gf2m-multiplication/mult-163.json" \
    "$ROOT/gf2m-multiplication/mult-233.json" \
    "$ROOT/gf2m-multiplication/mult-283.json"
done

echo "=== ALL THREE RECORD FAMILIES VERIFIED PASS UNDER GCC + CLANG ==="
