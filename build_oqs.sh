#!/usr/bin/env bash
# Build liboqs (pinned release, static, no OpenSSL) and liboqs_speed.
# Needs: gcc, cmake, ninja (or make), git. Result: ./liboqs_speed
set -euo pipefail

LIBOQS_TAG="${LIBOQS_TAG:-0.17.0}"
ROOT="$(cd "$(dirname "$0")" && pwd)"
DEPS="$ROOT/build-liboqs"

if [ ! -d "$DEPS/src" ]; then
    git clone --depth 1 --branch "$LIBOQS_TAG" https://github.com/open-quantum-safe/liboqs "$DEPS/src"
fi

GEN=()
command -v ninja >/dev/null && GEN=(-GNinja)
cmake "${GEN[@]}" -S "$DEPS/src" -B "$DEPS/build" \
    -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF \
    -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF \
    -DCMAKE_INSTALL_PREFIX="$DEPS/install"
cmake --build "$DEPS/build" -j"$(nproc)"
cmake --install "$DEPS/build"

gcc -O2 -Wall -Wextra -I"$DEPS/install/include" "$ROOT/liboqs_speed.c" \
    "$DEPS/install/lib/liboqs.a" -lm -o "$ROOT/liboqs_speed"
echo "Built $ROOT/liboqs_speed (liboqs $LIBOQS_TAG)"
