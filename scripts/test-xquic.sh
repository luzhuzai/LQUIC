#!/usr/bin/env bash
# Run from any directory. Requires bash, Git, Go, CMake and a C/C++ toolchain.
# XQUIC_BIN=/absolute/path/to/build/tests reuses an existing peer build.
# Set CMAKE_BUILD_PARALLEL_LEVEL to tune build concurrency.
set -euo pipefail

cd "$(dirname "$0")/.."
readonly xquic_revision=f1528a8d91fc52ed662df147c2efab4e00a4e88c
readonly boringssl_revision=6544d4b8536be443aeacb3bc66bd53f75824d715
readonly libevent_revision=5df3037d10556bfcb675bc73e516978b75fc7bc7

fetch_revision() {
    local dir=$1 repo=$2 rev=$3
    git init --quiet "$dir"
    local url="https://github.com/$repo.git"
    # Some proxies interrupt the HTTP/2 transfer for the BoringSSL pack.
    # Retry once without changing the developer's Git configuration.
    git -C "$dir" fetch --no-tags --depth=1 "$url" "$rev" ||
        git -C "$dir" -c http.version=HTTP/1.1 fetch --no-tags --depth=1 "$url" "$rev"
    git -C "$dir" checkout --quiet --detach FETCH_HEAD
    test "$(git -C "$dir" rev-parse HEAD)" = "$rev"
}

if [[ -z ${XQUIC_BIN:-} ]]; then
    work=$(mktemp -d "${TMPDIR:-/tmp}/lquic-interop.XXXXXXXX")
    trap 'rm -rf -- "$work"' EXIT
    export CMAKE_BUILD_PARALLEL_LEVEL=${CMAKE_BUILD_PARALLEL_LEVEL:-4}

    fetch_revision "$work/boringssl" google/boringssl "$boringssl_revision"
    fetch_revision "$work/libevent" libevent/libevent "$libevent_revision"
    fetch_revision "$work/xquic" alibaba/xquic "$xquic_revision"

    cmake -S "$work/boringssl" -B "$work/boringssl/build" \
        -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
    cmake --build "$work/boringssl/build" --target ssl crypto

    cmake -S "$work/libevent" -B "$work/libevent/build" \
        -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX="$work/deps" -DEVENT__LIBRARY_TYPE=STATIC \
        -DEVENT__DISABLE_OPENSSL=ON -DEVENT__DISABLE_REGRESS=ON \
        -DEVENT__DISABLE_TESTS=ON -DEVENT__DISABLE_SAMPLES=ON
    cmake --build "$work/libevent/build" --target install

    linker_flags=
    if [[ $(uname -s) == Darwin ]]; then
        linker_flags=-lc++
    fi
    cmake -S "$work/xquic" -B "$work/xquic/build" \
        -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_EXE_LINKER_FLAGS="$linker_flags" \
        -DSSL_TYPE=boringssl -DSSL_PATH="$work/boringssl" \
        -DLIBEVENT_DIR="$work/deps" -DXQC_ENABLE_TESTING=1 -DXQC_ENABLE_RENO=1
    cmake --build "$work/xquic/build" --target test_client test_server
    XQUIC_BIN="$work/xquic/build/tests"
fi

export XQUIC_BIN
for peer in test_client test_server; do
    if [[ ! -x $XQUIC_BIN/$peer ]]; then
        echo "Missing executable: $XQUIC_BIN/$peer" >&2
        exit 1
    fi
done
go test -mod=readonly -count=1 -timeout=2m -v -run '^TestXQUIC' .
