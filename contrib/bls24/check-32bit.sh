#!/usr/bin/env bash
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# Compiles, without generating code, the sources of BLS24-509 and of the dual-curve BLS objects
# for a host of 32 bits. No CI job builds for one, and the release set has arm-linux-gnueabihf.
#
#   contrib/bls24/check-32bit.sh <build directory> [compiler] [flags]
#
# The build directory is one that was configured (for its bitcoin-config.h and the prefix of
# depends next to it). The compiler defaults to g++ with -m32, which needs the multilib packages;
# for another target: contrib/bls24/check-32bit.sh build arm-linux-gnueabihf-g++
export LC_ALL=C
set -e
BUILD=$1
if [ -z "$BUILD" ] || [ ! -e "$BUILD/src/config/bitcoin-config.h" ]; then
  echo "usage: $0 <configured build directory> [compiler] [flags]" >&2
  exit 1
fi
shift
if [ $# -eq 0 ]; then
  COMPILER=(g++ -m32)
else
  COMPILER=("$@")
fi
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SRC="$ROOT/src"
INCLUDES=("-I$BUILD/src" "-I$SRC" "-I$SRC/univalue/include" "-I$SRC/blst/bindings" "-isystem" "$SRC/immer"
          "-I$SRC/bls24/relic" "-isystem" "$SRC/relic/include" "-isystem" "$SRC/relic/include/low" "-isystem" "$SRC/relic/src/tmpl")
for prefix in "$ROOT"/depends/*/include; do
  [ -d "$prefix/boost" ] && INCLUDES+=("-isystem" "$prefix")
done
if "${COMPILER[@]}" -dM -E -x c++ /dev/null | grep -q __SIZEOF_INT128__; then
  echo "$0: this compiler has an integer of 128 bits: it is not one for a host of 32 bits" >&2
  exit 1
fi
failed=0
for source in "$SRC"/bls24/*.cpp "$SRC"/bls/*.cpp "$SRC"/evo/bls24keytx.cpp; do
  if "${COMPILER[@]}" -std=c++20 -fsyntax-only -Wall -Werror -DHAVE_CONFIG_H "${INCLUDES[@]}" "$source"; then
    echo "ok      ${source#"$ROOT"/}"
  else
    echo "FAILED  ${source#"$ROOT"/}"
    failed=1
  fi
done
exit $failed
