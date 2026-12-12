#!/usr/bin/env bash

set -euo pipefail

usage() {
    cat <<'EOF'
Usage: build.sh [options]

Build the xcoin-crypto C library.

Options:
  --shared                 Build a shared library instead of a static library
  --debug                  Configure a Debug build
  --build-dir PATH         Set the CMake build directory
  --install-prefix PATH    Install the library after building
  -h, --help               Show this help
EOF
}

resolve_tool() {
    local name="$1"
    if command -v "$name" >/dev/null 2>&1; then
        command -v "$name"
        return 0
    fi

    local candidate
    for candidate in "/opt/homebrew/bin/$name" "/usr/local/bin/$name"; do
        if [[ -x "$candidate" ]]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done

    printf 'error: %s was not found in PATH\n' "$name" >&2
    exit 127
}

script_dir="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
library_root="$(CDPATH= cd -- "$script_dir/.." && pwd)"

build_dir="$library_root/build/xcoin-crypto"
build_type="Release"
shared="OFF"
install_prefix=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --shared)
            shared="ON"
            ;;
        --debug)
            build_type="Debug"
            ;;
        --build-dir)
            if [[ $# -lt 2 ]]; then
                printf 'error: --build-dir requires a path\n' >&2
                exit 2
            fi
            build_dir="$2"
            shift
            ;;
        --install-prefix)
            if [[ $# -lt 2 ]]; then
                printf 'error: --install-prefix requires a path\n' >&2
                exit 2
            fi
            install_prefix="$2"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'error: unknown option: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
    shift
done

cmake="$(resolve_tool cmake)"

args=(
    -S "$library_root"
    -B "$build_dir"
    -DBUILD_TESTING=ON
    -DBUILD_SHARED_LIBS="$shared"
    -DCMAKE_BUILD_TYPE="$build_type"
)

"$cmake" "${args[@]}"
"$cmake" --build "$build_dir" --parallel

if [[ -n "$install_prefix" ]]; then
    "$cmake" --install "$build_dir" --prefix "$install_prefix"
fi
