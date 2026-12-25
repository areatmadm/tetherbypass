#!/usr/bin/env bash
# Compile only the platform-independent core and run it on this machine's JVM.
#   tools/run-core.sh [port]        (default 1080)
# Extra JVM flags can be passed through JAVA_OPTS, e.g. JAVA_OPTS=-Dtetherbypass.udpIdleMs=5000
set -euo pipefail
cd "$(dirname "$0")/.."
PORT="${1:-1080}"
OUT=build/core-classes
rm -rf "$OUT"
mkdir -p "$OUT"
javac -Xlint:all -Werror -d "$OUT" src/in/minori/haruka/tetherbypass/core/*.java
# shellcheck disable=SC2086
exec java ${JAVA_OPTS:-} -cp "$OUT" in.minori.haruka.tetherbypass.core.Main "$PORT"
