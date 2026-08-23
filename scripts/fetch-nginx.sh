#!/usr/bin/env bash
set -euo pipefail
NGINX_VERSION="${NGINX_VERSION:-1.28.0}"
cd "$(dirname "$0")/.."
mkdir -p build
if [ ! -d "build/nginx-$NGINX_VERSION" ]; then
    curl -fsSL "https://nginx.org/download/nginx-$NGINX_VERSION.tar.gz" | tar -xz -C build/
fi
echo "build/nginx-$NGINX_VERSION"
