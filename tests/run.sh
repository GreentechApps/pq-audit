#!/usr/bin/env bash
# Tests for pq-audit.sh. Needs OpenSSL 3.5+ (same as the tool).
#
#   tests/run.sh            # offline: local openssl s_server instances only
#   tests/run.sh --online   # also probe a few stable public endpoints
#
# Exits non-zero if any test fails.

set -u
cd "$(dirname "$0")/.." || exit 2
PQ=./pq-audit.sh
ONLINE=0; [ "${1:-}" = --online ] && ONLINE=1
TMP=$(mktemp -d); PIDS=()
cleanup(){ for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done; rm -rf "$TMP"; }
trap cleanup EXIT
export PQ_TIMEOUT=4

pass=0; fail=0
ok(){ pass=$((pass+1)); echo "ok   - $1"; }
bad(){ fail=$((fail+1)); echo "FAIL - $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | sed 's/^/       /'; }

# expect NAME EXIT-CODE REGEX-ON-STDOUT -- ARGS...
expect(){
  local name=$1 want=$2 re=$3; shift 4
  local out rc; out=$("$PQ" "$@" 2>"$TMP/err"); rc=$?
  if [ "$rc" != "$want" ]; then bad "$name (exit $rc, want $want)" "$out$(cat "$TMP/err")"; return; fi
  if [ -n "$re" ] && ! grep -qE "$re" <<<"$out"; then bad "$name (no match: $re)" "$out"; return; fi
  ok "$name"
}

# ---- usage / local checks ----------------------------------------------------
expect "no args prints usage, exit 2"     2 ''                --
expect "--version"                        0 '^pq-audit [0-9]' -- --version
expect "--help"                           0 'Usage'           -- --help
expect "unknown option, exit 2"           2 ''                -- --bogus
expect "--origin without value, exit 2"   2 ''                -- --origin
expect "-f unreadable, exit 2"            2 ''                -- -f "$TMP/nope"

# ---- local TLS servers -------------------------------------------------------
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj /CN=localhost -keyout "$TMP/k.pem" -out "$TMP/c.pem" >/dev/null 2>&1 \
  || { echo "cannot create test certificate"; exit 2; }

free_port(){ python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])' 2>/dev/null \
             || echo $((20000 + RANDOM % 20000)); }
serve(){ # args for s_server -> prints port
  local port; port=$(free_port)
  openssl s_server -quiet -accept "$port" -cert "$TMP/c.pem" -key "$TMP/k.pem" -www "$@" \
    >/dev/null 2>&1 </dev/null &
  PIDS+=($!)
  for _ in $(seq 1 50); do (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break; sleep 0.1; done
  echo "$port"
}

P_PQ=$(serve -groups X25519MLKEM768:X25519)
P_CL=$(serve -groups X25519:prime256v1)
P_12=$(serve -tls1_2 -groups X25519:prime256v1)
P_DEAD=$(free_port)

expect "PQ server -> PQ, exit 0"            0 "PQ +X25519MLKEM768"      -- --no-ssh "127.0.0.1:$P_PQ"
expect "classical TLS1.3 -> CLASSICAL"      1 "CLASSICAL +X25519 +TLSv1.3" -- --no-ssh "127.0.0.1:$P_CL"
expect "TLS1.2-only -> CLASSICAL, TLS1.2"   1 "CLASSICAL .*TLSv1.2 only" -- --no-ssh "127.0.0.1:$P_12"
expect "closed port -> UNREACHABLE refused" 0 "UNREACHABLE +refused"    -- --no-ssh "127.0.0.1:$P_DEAD"
expect "name=ip origin form + SNI label"    0 "localhost @ 127.0.0.1:$P_PQ +PQ" -- --no-ssh "localhost=127.0.0.1:$P_PQ"
expect "--origin flag"                      0 "PQ"                       -- --no-ssh --origin "localhost=127.0.0.1:$P_PQ"
expect "mixed: one classical fails run"     1 "PQ"                       -- --no-ssh "127.0.0.1:$P_PQ" "127.0.0.1:$P_CL"

printf '# comment\n  127.0.0.1:%s   # trailing\n\n127.0.0.1:%s\n' "$P_PQ" "$P_CL" > "$TMP/hosts.txt"
expect "-f list with comments/blank lines"  1 "127.0.0.1:$P_CL"          -- --no-ssh -f "$TMP/hosts.txt"
expect "--markdown table"                   1 '^\| TLS \| 127.0.0.1:[0-9]+ \| ✅ PQ' -- --no-ssh --markdown -f "$TMP/hosts.txt"

if (exec 3<>"/dev/tcp/::1/$P_DEAD") 2>&1 | grep -qi refused; then
  expect "IPv6 literal, bracketed port"     0 "UNREACHABLE +refused"     -- --no-ssh "[::1]:$P_DEAD"
else
  echo "skip - IPv6 loopback not available"
fi

out=$("$PQ" --no-ssh "127.0.0.1:$P_PQ" 2>&1 >/dev/null)
if grep -q 'gtaf.org/donate' <<<"$out"; then ok "footer on stderr only"; else bad "footer on stderr only" "$out"; fi

# ---- online (optional) -------------------------------------------------------
if [ $ONLINE = 1 ]; then
  expect "online: cloudflare.com PQ + CDN"  0 "PQ +X25519MLKEM768 +\\(Cloudflare edge\\)" -- --no-ssh cloudflare.com
  expect "online: badssl TLS1.2-only"       1 "CLASSICAL .*TLSv1.2 only" -- --no-ssh tls-v1-2.badssl.com:1012
  expect "online: TEST-NET times out"       0 "UNREACHABLE +timed out"   -- --no-ssh 192.0.2.1
  expect "online: bad DNS name"             0 "UNREACHABLE"              -- --no-ssh does-not-exist.invalid
  if command -v ssh >/dev/null; then
    expect "online: github.com SSH PQ"      1 "SSH +github.com:22 +PQ"   -- github.com
  fi
fi

echo; echo "$pass passed, $fail failed"
[ $fail = 0 ]
