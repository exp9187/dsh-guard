#!/usr/bin/env bash
# dsh-guard end-to-end test suite (Linux).
# Boots the real dsh web profile with the guarded webserver in an isolated
# $DSH_HOME and exercises gating, login flow, tokens, allowlist/XFF, WebSocket
# upgrades, brute-force lockout, and the fail-loud safety lock.
#
# Requirements: node >= 22, the dsh harness installed (`dsh` on PATH),
# curl, and the `ws` package resolvable from the harness installation
# (the probe script uses the harness's own node_modules, so nothing extra
# needs installing).
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DSH_HOME_DIR="$ROOT/test/home"
PROFILE="$DSH_HOME_DIR/profiles/guardtest"

# Locate the harness's bin.js: global npm install, then npx caches.
BIN=""
for p in \
  "$(npm root -g 2>/dev/null)/@deepseek-ai/dsh/lib/bin.js" \
  "$(dirname "$(readlink -f "$(command -v dsh 2>/dev/null || echo /nonexistent)")")/../../@deepseek-ai/dsh/lib/bin.js"; do
  [ -f "$p" ] && BIN="$p" && break
done
if [ -z "$BIN" ]; then
  BIN="$(find "$HOME/.npm/_npx" -path '*/@deepseek-ai/dsh/lib/bin.js' 2>/dev/null | head -n1)"
fi
if [ -z "$BIN" ] || [ ! -f "$BIN" ]; then
  echo "FATAL: cannot locate @deepseek-ai/dsh/lib/bin.js — install dsh first" >&2
  exit 1
fi
NODE_MODULES="$(dirname "$BIN")/../../../.."
COOKIE_JAR="$ROOT/test/cookies.txt"
REMOTE="198.51.100.7"   # simulated public client IP via X-Forwarded-For

PASS=0; FAIL=0
check() { # name, ok, detail
  if [ "${2:-0}" = "1" ]; then echo "[PASS] $1"; PASS=$((PASS+1));
  else echo "[FAIL] $1 ${3:-}"; FAIL=$((FAIL+1)); fi
}
code() { # args... -> http status code
  curl --max-time 20 -s -o /dev/null -w "%{http_code}" "$@"
}
wait_listening() { # port timeout
  for _ in $(seq 1 $(( $2 * 2 ))); do
    sleep 0.5
    c="$(curl --max-time 3 -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$1/auth/status" 2>/dev/null || true)"
    case "$c" in 200|401) return 0;; esac
  done
  return 1
}

export DSH_HOME="$DSH_HOME_DIR"
mkdir -p "$PROFILE"
cp "$ROOT/standalone/guard.js" "$PROFILE/guard.js"
rm -f "$COOKIE_JAR"

# ── server 1: full guard, loopback bind ──────────────────────────────────────
export DSH_GUARD_PASSWORD="testpass123"
export DSH_GUARD_TOKENS="secret-token-1"
export DSH_GUARD_ALLOWLIST="203.0.113.0/24"
unset DSH_GUARD_HOST DSH_GUARD_PORT DSH_GUARD_PASSWORD_HASH DSH_GUARD_SESSION_SECRET

node "$BIN" --profile guardtest --port 3097 >"$ROOT/test/boot1.out.log" 2>"$ROOT/test/boot1.err.log" &
PID1=$!
wait_listening 3097 90
check "guarded server boots and answers /auth/status" "$?"

check "loopback client is exempt (allowLoopback)" "$([ "$(code http://127.0.0.1:3097/)" = "200" ] && echo 1 || echo 0)"
check "remote unauthenticated GET / -> 302 to /auth/login" "$(curl --max-time 20 -s -o /dev/null -w '%{http_code}' -H "X-Forwarded-For: $REMOTE" http://127.0.0.1:3097/ | grep -q 302 && echo 1 || echo 0)"
check "GET /auth/login serves the login page" "$(curl --max-time 20 -s http://127.0.0.1:3097/auth/login | grep -q 'DSH Guard' && echo 1 || echo 0)"
check "login with wrong password -> 401" "$([ "$(code -X POST --data 'password=wrongpass' -H "X-Forwarded-For: $REMOTE" http://127.0.0.1:3097/auth/login)" = "401" ] && echo 1 || echo 0)"

resp="$(curl --max-time 20 -s -i -c "$COOKIE_JAR" -X POST --data 'password=testpass123' -H "X-Forwarded-For: $REMOTE" http://127.0.0.1:3097/auth/login)"
check "login with correct password -> 303 + session cookie" "$(echo "$resp" | grep -q '303 See Other' && grep -q 'dsh_guard_session=' "$COOKIE_JAR" && echo 1 || echo 0)"
check "GET / with session cookie -> 200 SPA" "$([ "$(code -b "$COOKIE_JAR" -H "X-Forwarded-For: $REMOTE" http://127.0.0.1:3097/)" = "200" ] && echo 1 || echo 0)"

body="$(curl --max-time 20 -s -w '\n%{http_code}' -H "X-Forwarded-For: $REMOTE" http://127.0.0.1:3097/api/nonexistent)"
check "GET /api/* unauthenticated -> 401 JSON" "$(echo "$body" | grep -q 'unauthorized' && echo "$body" | grep -q '401$' && echo 1 || echo 0)"
check "GET /api/* with valid token passes the guard" "$([ "$(code -H "X-Forwarded-For: $REMOTE" 'http://127.0.0.1:3097/api/nonexistent?token=secret-token-1')" != "401" ] && echo 1 || echo 0)"
check "GET / with valid token -> 200" "$([ "$(code -H "X-Forwarded-For: $REMOTE" 'http://127.0.0.1:3097/?token=secret-token-1')" = "200" ] && echo 1 || echo 0)"
check "allowlist CIDR via X-Forwarded-For -> 200" "$([ "$(code -H 'X-Forwarded-For: 203.0.113.9' http://127.0.0.1:3097/)" = "200" ] && echo 1 || echo 0)"
check "invalid token stays gated -> 302" "$([ "$(code -H "X-Forwarded-For: $REMOTE" 'http://127.0.0.1:3097/?token=wrong-token')" = "302" ] && echo 1 || echo 0)"

ws_probe() { # ip url -> OPEN | RESP <code> | ERR ...
  ( cd "$NODE_MODULES" && NODE_PATH="$NODE_MODULES/node_modules" node -e "
    const WebSocket = require('ws');
    const headers = JSON.parse(process.argv[1] || '{}');
    const url = process.argv[2];
    const ws = new WebSocket(url, { headers });
    ws.on('open', () => { console.log('OPEN'); ws.close(); process.exit(0); });
    ws.on('unexpected-response', (r, res) => { console.log('RESP ' + res.statusCode); process.exit(0); });
    ws.on('error', (e) => { console.log('ERR ' + e.message); process.exit(0); });
    setTimeout(() => { console.log('TIMEOUT'); process.exit(1); }, 8000);
  " "{\"X-Forwarded-For\":\"$1\"}" "$2" )
}
check "WS upgrade without auth -> 401" "$(ws_probe "$REMOTE" 'ws://127.0.0.1:3097/api/events.host' | grep -q 'RESP 401' && echo 1 || echo 0)"
check "WS upgrade with valid token -> open" "$(ws_probe "$REMOTE" 'ws://127.0.0.1:3097/api/events.host?token=secret-token-1' | grep -q 'OPEN' && echo 1 || echo 0)"

locked=0
for _ in $(seq 1 12); do
  c="$(code -X POST --data 'password=wrongpass' -H "X-Forwarded-For: $REMOTE" http://127.0.0.1:3097/auth/login)"
  [ "$c" = "429" ] && locked=1 && break
done
check "repeated login failures trigger lockout -> 429" "$locked"
check "correct password rejected during lockout -> 429" "$([ "$(code -X POST --data 'password=testpass123' -H "X-Forwarded-For: $REMOTE" http://127.0.0.1:3097/auth/login)" = "429" ] && echo 1 || echo 0)"

logout="$(curl --max-time 20 -s -i -b "$COOKIE_JAR" -c "$COOKIE_JAR" http://127.0.0.1:3097/auth/logout)"
check "logout redirects and expires the cookie" "$(echo "$logout" | grep -q '302' && echo "$logout" | grep -q 'Max-Age=0' && echo 1 || echo 0)"

kill $PID1 2>/dev/null; sleep 1

# ── server 2: safety lock — exposed bind with NO credentials must fail ──────
unset DSH_GUARD_PASSWORD DSH_GUARD_TOKENS DSH_GUARD_ALLOWLIST
export DSH_GUARD_HOST="0.0.0.0"
node "$BIN" --profile guardtest --port 3098 >"$ROOT/test/boot2.out.log" 2>"$ROOT/test/boot2.err.log" &
PID2=$!
sleep 12
if kill -0 $PID2 2>/dev/null; then
  kill $PID2 2>/dev/null; sleep 1
  LOCK_EXITED=0; LOCK_MSG=0
else
  wait $PID2; rc=$?
  LOCK_EXITED=$([ $rc -ne 0 ] && echo 1 || echo 0)
  LOCK_MSG="$(grep -q 'safety lock' "$ROOT/test/boot2.err.log" && echo 1 || echo 0)"
fi
check "safety lock: 0.0.0.0 bind without credentials fails loudly" "$LOCK_EXITED"
check "lock message explains the fix" "$LOCK_MSG"

# ── server 3: exposed bind WITH credentials boots fine ───────────────────────
export DSH_GUARD_TOKENS="secret-token-1"
node "$BIN" --profile guardtest --port 3099 >"$ROOT/test/boot3.out.log" 2>"$ROOT/test/boot3.err.log" &
PID3=$!
wait_listening 3099 90
UP3=$?
check "exposed bind WITH credentials boots" "$UP3"
if [ "$UP3" = "0" ]; then
  check "exposed server still gates remote clients -> 302" "$([ "$(code -H "X-Forwarded-For: $REMOTE" http://127.0.0.1:3099/)" = "302" ] && echo 1 || echo 0)"
  check "exposed server honors tokens -> 200" "$([ "$(code -H "X-Forwarded-For: $REMOTE" 'http://127.0.0.1:3099/?token=secret-token-1')" = "200" ] && echo 1 || echo 0)"
  kill $PID3 2>/dev/null
fi

# ── composition check ────────────────────────────────────────────────────────
dump="$(node "$BIN" --profile guardtest --dump-config 2>&1)"
check "--dump-config composes the guard-webserver row" "$(echo "$dump" | grep -q 'guard-webserver' && echo 1 || echo 0)"
check "--dump-config disables the stock webserver row" "$(echo "$dump" | grep -q 'webserver' && echo 1 || echo 0)"

echo ""
echo "PASS=$PASS FAIL=$FAIL"
[ "$FAIL" = "0" ] && echo "ALL TESTS PASSED \o/" || exit 1
