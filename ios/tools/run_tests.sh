#!/bin/sh
# End-to-end tests against a running TetherBypass proxy (simulator app or build/machost).
#   tools/run_tests.sh [proxy_host:port]        default 127.0.0.1:11080
# Needs curl, python3, shasum. Starts a throw-away HTTP server on 127.0.0.1:18089.
PROXY="${1:-127.0.0.1:11080}"
HERE="$(cd "$(dirname "$0")" && pwd)"
WEB=18089
TMP="$(mktemp -d)"
FAILS=0

pass() { echo "[PASS] $1"; }
fail() { echo "[FAIL] $1"; FAILS=$((FAILS + 1)); }
result() { if [ "$1" = 0 ]; then pass "$2"; else fail "$2"; fi; }

python3 "$HERE/local_http.py" "$WEB" >"$TMP/http.log" 2>&1 &
HTTP_PID=$!
trap 'kill $HTTP_PID 2>/dev/null; wait $HTTP_PID 2>/dev/null; rm -rf "$TMP"' EXIT
sleep 0.5

PROXY_PORT="${PROXY##*:}"
PROXY_PID="$(lsof -nP -t -iTCP:"$PROXY_PORT" -sTCP:LISTEN 2>/dev/null | head -1)"
rss_mb() { [ -n "$PROXY_PID" ] && ps -o rss= -p "$PROXY_PID" | awk '{printf "%d", $1/1024}'; }
echo "proxy $PROXY (pid ${PROXY_PID:-unknown}, RSS $(rss_mb) MB)"

echo "--- internet"
OUT=$(curl -sS -m 30 -o "$TMP/h.html" -w '%{http_code} %{size_download}' --socks5-hostname "$PROXY" https://example.com)
DIRECT=$(curl -sS -m 30 -o "$TMP/d.html" -w '%{http_code} %{size_download}' https://example.com)
[ "$OUT" = "$DIRECT" ] && cmp -s "$TMP/h.html" "$TMP/d.html"
result $? "curl --socks5-hostname https://example.com (domain ATYP): '$OUT' vs direct '$DIRECT', bodies identical"

OUT=$(curl -sS -m 30 -o "$TMP/i.html" -w '%{http_code} %{size_download}' --socks5 "$PROXY" https://example.com)
[ "$OUT" = "$DIRECT" ] && cmp -s "$TMP/i.html" "$TMP/d.html"
result $? "curl --socks5 https://example.com (IP ATYP, resolved locally): '$OUT'"

BIG="https://speed.cloudflare.com/__down?bytes=25000000"
RES=$(curl -sS -m 120 -o /dev/null -w '%{http_code} %{size_download} %{speed_download}' --socks5-hostname "$PROXY" "$BIG")
OUT="${RES% *}"
[ "$OUT" = "200 25000000" ]
result $? "25 MB internet download through proxy: '$OUT' (expected '200 25000000'), $(echo "${RES##* }" | awk '{printf "%.1f", $1*8/1000000}') Mbit/s"

echo "--- local server (deterministic content, checksums)"
SIZE=209715200
curl -sS -m 120 -o "$TMP/direct.bin" "http://127.0.0.1:$WEB/blob?size=$SIZE"
WANT=$(shasum -a 256 "$TMP/direct.bin" | cut -d' ' -f1)
SPEED=$(curl -sS -m 120 -o "$TMP/proxy.bin" -w '%{speed_download}' --socks5 "$PROXY" "http://127.0.0.1:$WEB/blob?size=$SIZE")
GOT=$(shasum -a 256 "$TMP/proxy.bin" | cut -d' ' -f1)
BYTES=$(wc -c <"$TMP/proxy.bin" | tr -d ' ')
[ "$GOT" = "$WANT" ] && [ "$BYTES" = "$SIZE" ]
result $? "200 MiB download: $BYTES bytes, sha256 ${GOT%????????????????????????????????????????????????} == direct, $(echo "$SPEED" | awk '{printf "%.0f", $1/1048576}') MiB/s, proxy RSS $(rss_mb) MB"

# Backpressure: a reader limited to 2 MiB/s against a server that can send GiB/s. Without
# backpressure the proxy would have to buffer what the reader has not taken yet.
BEFORE=$(rss_mb)
curl -sS -m 9 --limit-rate 2M -o /dev/null -w '%{size_download}' --socks5 "$PROXY" "http://127.0.0.1:$WEB/blob?size=1073741824" >"$TMP/slow.txt" 2>/dev/null &
CURL_PID=$!
PEAK=$BEFORE
for _ in 1 2 3 4 5 6 7 8; do
    sleep 1
    NOW=$(rss_mb)
    [ "${NOW:-0}" -gt "${PEAK:-0}" ] && PEAK=$NOW
done
wait $CURL_PID 2>/dev/null
if [ -z "$PROXY_PID" ]; then
    fail "slow reader: proxy pid not found, memory not measured"
else
    TAKEN=$(awk '{printf "%d", $1/1048576}' "$TMP/slow.txt")
    [ $((PEAK - BEFORE)) -lt 64 ] && [ "${TAKEN:-0}" -ge 10 ] && [ "${TAKEN:-0}" -le 40 ]
    result $? "slow reader (2 MiB/s of a 1 GiB response for 9 s): reader took $TAKEN MiB, proxy RSS $BEFORE → peak $PEAK MB (limit +64)"
fi

head -c 52428800 "$TMP/direct.bin" >"$TMP/upload.bin"
WANT=$(shasum -a 256 "$TMP/upload.bin" | cut -d' ' -f1)
OUT=$(curl -sS -m 120 --socks5 "$PROXY" -H 'Expect:' --data-binary "@$TMP/upload.bin" "http://127.0.0.1:$WEB/sha")
echo "$OUT" | grep -q "\"length\": 52428800" && echo "$OUT" | grep -q "$WANT"
result $? "50 MiB POST upload: server reports $OUT"

if curl -sS -m 20 -o /dev/null -d 'hello=tetherbypass' https://httpbin.org/post 2>/dev/null; then
    OUT=$(curl -sS -m 60 --socks5-hostname "$PROXY" -d 'hello=tetherbypass' https://httpbin.org/post 2>&1 | tr -d '\n ' | grep -o '"hello":"tetherbypass"')
    [ -n "$OUT" ]
    result $? "small HTTPS POST to httpbin.org echoed back: ${OUT:-no echo}"
else
    echo "[SKIP] small HTTPS POST to httpbin.org (not reachable directly either)"
fi

echo "--- failure"
CLOSED=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
ERR=$(curl -sS -m 15 -o /dev/null --socks5 "$PROXY" "http://127.0.0.1:$CLOSED/" 2>&1)
CODE=$?
echo "$ERR" | grep -q "(5)" && [ "$CODE" = 97 ]
result $? "closed port: curl exit $CODE, '$ERR'"

echo
if [ "$FAILS" = 0 ]; then echo "CURL: ALL PASSED"; else echo "CURL: $FAILS FAILED"; fi
exit "$FAILS"
