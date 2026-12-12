#!/usr/bin/env bash

set -euo pipefail

usage() {
    cat <<'EOF'
Usage: test.sh [options]

Build and test xcoin-crypto.

Options:
  --shared                 Test the shared-library configuration
  --debug                  Configure a Debug build
  --build-dir PATH         Set the CMake build directory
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
build_args=(--build-dir "$build_dir")

while [[ $# -gt 0 ]]; do
    case "$1" in
        --shared)
            build_args+=(--shared)
            ;;
        --debug)
            build_args+=(--debug)
            ;;
        --build-dir)
            if [[ $# -lt 2 ]]; then
                printf 'error: --build-dir requires a path\n' >&2
                exit 2
            fi
            build_dir="$2"
            build_args+=(--build-dir "$2")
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

"$script_dir/build.sh" "${build_args[@]}"

ctest="$(resolve_tool ctest)"
"$ctest" --test-dir "$build_dir" --output-on-failure
