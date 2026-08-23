#!/usr/bin/env bash
# 本地源码构建 libsodium（无 sudo 场景）。
# 系统已安装 libsodium-dev 时跳过；否则下载 stable tarball 构建并安装到 build/deps。
set -euo pipefail

LIBSODIUM_VERSION="${LIBSODIUM_VERSION:-1.0.20}"
TARBALL="libsodium-${LIBSODIUM_VERSION}-stable.tar.gz"
URL="https://download.libsodium.org/libsodium/releases/${TARBALL}"

cd "$(dirname "$0")/.."
DEPS_PREFIX="$(pwd)/build/deps"

# 系统已安装开发包（头文件 + 链接符号）时直接使用系统库
if pkg-config --exists libsodium 2>/dev/null; then
    echo "system libsodium found ($(pkg-config --modversion libsodium)), skipping local build"
    exit 0
fi
if [ -f /usr/include/sodium.h ]; then
    echo "system libsodium headers found, skipping local build"
    exit 0
fi

# 幂等：已构建过则直接返回
if [ -f "$DEPS_PREFIX/lib/libsodium.la" ]; then
    echo "local libsodium already installed at $DEPS_PREFIX"
    exit 0
fi

mkdir -p build
cd build
if [ ! -f "$TARBALL" ]; then
    curl -fSLO "$URL"
fi
rm -rf libsodium-stable "libsodium-${LIBSODIUM_VERSION}-stable"
tar -xzf "$TARBALL"
# stable tarball 解压目录为 libsodium-stable
cd libsodium-stable
./configure --prefix="$DEPS_PREFIX"
make -j"$(nproc)"
make install
echo "libsodium ${LIBSODIUM_VERSION} installed to $DEPS_PREFIX"
