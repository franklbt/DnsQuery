#!/bin/bash
# Raspberry Pi OS Bookworm arm64. Run as an unprivileged user in a fresh directory.
# Requires curl, unzip, zstd, cmake, build-essential and libnuma-dev.
set -euo pipefail
test "$(uname -m)" = aarch64
mkdir native-build
cd native-build
curl -fsSL https://conda.anaconda.org/conda-forge/linux-aarch64/openssl-3.5.10-he6ad1d5_0.conda -o ssl.zip
curl -fsSL https://codeload.github.com/microsoft/msquic/tar.gz/refs/tags/v2.6.5 -o quic.tar.gz
sha256sum -c <<'EOF'
3777c7dcf266009fb0fec6577aac04d6bda0fe1a69d6daed712815aae7ac4e02  ssl.zip
9ebc4eeca8556cf2a4ea45584abaf6db4b776bb57572ed975cb7065e2f3635e3  quic.tar.gz
EOF
unzip -p ssl.zip 'pkg-*' | tar --zstd -xf - include lib/libssl.so lib/libcrypto.so lib/libssl.so.3 lib/libcrypto.so.3
tar xzf quic.tar.gz
# The upstream OpenSSL provider overrides SSL_CONF groups to work around test
# limitations. Require the hybrid group at that exact site and fail on error.
source_file=msquic-2.6.5/src/platform/tls_openssl.c
test "$(grep -Fc 'SSL_set1_groups_list(TlsContext->Ssl, "secp256r1:x25519");' "$source_file")" = 1
sed -i 's/SSL_set1_groups_list(TlsContext->Ssl, "secp256r1:x25519");/if (!SSL_set1_groups_list(TlsContext->Ssl, "X25519MLKEM768")) { Status = QUIC_STATUS_INTERNAL_ERROR; goto Exit; }/' "$source_file"
grep -Fq 'if (!SSL_set1_groups_list(TlsContext->Ssl, "X25519MLKEM768"))' "$source_file"
cmake -S msquic-2.6.5 -B build -DCMAKE_BUILD_TYPE=Release -DQUIC_TLS_LIB=openssl \
  -DQUIC_USE_EXTERNAL_OPENSSL=ON -DQUIC_OPENSSL_ROOT_DIR="$PWD" -DCMAKE_SKIP_RPATH=ON
cmake --build build -j2
cp -L build/bin/Release/libmsquic.so lib/libmsquic.so.2
LD_LIBRARY_PATH="$PWD/lib" ldd lib/libmsquic.so.2 | grep -F "$PWD/lib/libssl.so.3"
