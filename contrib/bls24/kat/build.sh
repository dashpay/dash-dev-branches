#!/usr/bin/env bash
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# Builds the known-answer harness of src/bls24 (kat.cpp) with the vendored RELIC for one host,
# outside the build system, so that it can be built with a cross compiler and run under an
# emulator on a host Dash Core is not built for here. For a big-endian one:
#
#   contrib/bls24/kat/build.sh powerpc64-linux-gnu- /tmp/kat-ppc64 && qemu-ppc64 /tmp/kat-ppc64/kat
#
# With an empty prefix it builds for the machine it runs on. Flags after the directory go to
# every compiler and linker call, which is how a 32-bit build is made with a multilib compiler:
#
#   contrib/bls24/kat/build.sh "" /tmp/kat-i686 -m32 && /tmp/kat-i686/kat
#   contrib/bls24/kat/build.sh arm-linux-gnueabihf- /tmp/kat-arm && qemu-arm /tmp/kat-arm/kat
#
# `kat --transcript` prints every result of a fixed run of the wrapper instead; two hosts agree
# if what they print is the same bytes.
export LC_ALL=C
set -e
PREFIX=$1
OUT=$2
if [ -z "$OUT" ]; then
  echo "usage: $0 <prefix of the compiler, or \"\"> <output directory> [compiler flags]" >&2
  exit 1
fi
shift 2
FLAGS=("$@")
SRC="$(cd "$(dirname "$0")/../../.." && pwd)/src"
HERE="$(cd "$(dirname "$0")" && pwd)"
RELIC="$SRC/relic"
mkdir -p "$OUT/config"
# sha256.cpp picks its implementation by what the configuration defines: here the plain one
echo "#define DISABLE_OPTIMIZED_SHA256 1" > "$OUT/config/bitcoin-config.h"
"$HERE/../reference.py" | "$HERE/gen_vectors.py" > "$OUT/vectors.inc"

SOURCES=("$RELIC/src/relic_conf.c" "$RELIC/src/relic_core.c" "$RELIC/src/relic_err.c" "$RELIC/src/relic_util.c"
         "$RELIC/src/arch/relic_arch_none.c" "$RELIC/src/rand/relic_rand_core.c" "$RELIC/src/rand/relic_rand_call.c")
for module in bn dv fp fpx ep epx pp pc md; do
  SOURCES+=("$RELIC/src/$module"/*.c)
done
for module in bn fp fpx; do
  SOURCES+=("$RELIC/src/low/easy/relic_${module}"_*.c)
done
INCLUDES=("-I$SRC/bls24/relic" "-I$RELIC/include" "-I$RELIC/include/low" "-I$RELIC/src/tmpl")
n=0
for source in "${SOURCES[@]}"; do
  n=$((n + 1))
  "${PREFIX}gcc" "${FLAGS[@]}" -std=gnu99 -O2 -w "${INCLUDES[@]}" -c "$source" -o "$OUT/relic_$n.o"
done
for source in bls24/bls24.cpp crypto/sha256.cpp support/cleanse.cpp; do
  "${PREFIX}g++" "${FLAGS[@]}" -std=c++20 -O2 -w -DHAVE_CONFIG_H -I"$OUT" -I"$SRC" "${INCLUDES[@]}" -c "$SRC/$source" -o "$OUT/$(basename "$source" .cpp).o"
done
"${PREFIX}g++" "${FLAGS[@]}" -std=c++20 -O2 -w -I"$OUT" -I"$SRC" "${INCLUDES[@]}" -c "$HERE/kat.cpp" -o "$OUT/kat.o"
"${PREFIX}g++" "${FLAGS[@]}" -static -o "$OUT/kat" "$OUT"/kat.o "$OUT"/bls24.o "$OUT"/sha256.o "$OUT"/cleanse.o "$OUT"/relic_*.o -lpthread
echo "built $OUT/kat"
