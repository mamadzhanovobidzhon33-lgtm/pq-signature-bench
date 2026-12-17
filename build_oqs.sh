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

# libsecp256k1 (the library Bitcoin Core uses) for the classical baseline.
# Set SECP256K1_TAG=none to skip it and measure only the liboqs schemes.
SECP256K1_TAG="${SECP256K1_TAG:-v0.8.0}"
SECP_LIB=()
SECP_DEF=()
if [ "$SECP256K1_TAG" != "none" ]; then
    if [ ! -d "$DEPS/secp-src" ]; then
        git clone --depth 1 --branch "$SECP256K1_TAG" https://github.com/bitcoin-core/secp256k1 "$DEPS/secp-src"
    fi
    cmake "${GEN[@]}" -S "$DEPS/secp-src" -B "$DEPS/secp-build" \
        -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF \
        -DSECP256K1_ENABLE_MODULE_EXTRAKEYS=ON -DSECP256K1_ENABLE_MODULE_SCHNORRSIG=ON \
        -DSECP256K1_BUILD_TESTS=OFF -DSECP256K1_BUILD_EXHAUSTIVE_TESTS=OFF \
        -DSECP256K1_BUILD_BENCHMARK=OFF -DSECP256K1_BUILD_EXAMPLES=OFF \
        -DSECP256K1_BUILD_CTIME_TESTS=OFF \
        -DCMAKE_INSTALL_PREFIX="$DEPS/install"
    cmake --build "$DEPS/secp-build" -j"$(nproc)"
    cmake --install "$DEPS/secp-build"
    SECP_LIB=("$DEPS/install/lib/libsecp256k1.a")
    SECP_DEF=(-DHAVE_SECP256K1)
fi

INFO="libsecp256k1 $SECP256K1_TAG, $(gcc -dumpfullversion) -O2, liboqs Release static without OpenSSL"
gcc -O2 -Wall -Wextra -Werror "-DBUILD_INFO=\"$INFO\"" "${SECP_DEF[@]}" -I"$DEPS/install/include" "$ROOT/liboqs_speed.c" \
    "$DEPS/install/lib/liboqs.a" "${SECP_LIB[@]}" -lm -o "$ROOT/liboqs_speed"
echo "Built $ROOT/liboqs_speed (liboqs $LIBOQS_TAG, libsecp256k1 $SECP256K1_TAG)"
