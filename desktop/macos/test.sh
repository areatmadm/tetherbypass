#!/bin/bash
# Compile and run the pure-logic tests of the menu bar app (no UI, no admin).
set -euo pipefail
dir="$(cd "$(dirname "$0")" && pwd)"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
xcrun swiftc -parse-as-library -module-cache-path "$out/mc" \
    "$dir/Core.swift" "$dir/tests/CoreTests.swift" -o "$out/core-tests"
"$out/core-tests"
