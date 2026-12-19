#!/usr/bin/env bash
# pq-audit.sh — read-only post-quantum readiness check for TLS and SSH endpoints.
#
# It only opens handshakes. It never logs in, sends credentials, or changes anything.
# Only scan hosts you own or are authorised to test.
#
# Usage:
#   ./pq-audit.sh example.com                     # TLS on 443 + SSH on 22
#   ./pq-audit.sh example.com:8443 203.0.113.10
#   ./pq-audit.sh -f hosts.txt                    # one target per line, # comments allowed
#   ./pq-audit.sh --origin example.com=203.0.113.10   # test a CDN-hidden origin with the right SNI
#   ./pq-audit.sh --no-ssh example.com            # skip SSH
#   ./pq-audit.sh --markdown -f hosts.txt > report.md
#
# Target forms:  host | host:tlsport | name=ip (connect to ip, send SNI name)
#                IPv6: 2001:db8::1 or [2001:db8::1]:8443
#
# Environment:   PQ_TIMEOUT=seconds per handshake (default 8)
#
# Exit code: 0 = every reachable TLS/SSH endpoint negotiated PQ, 1 = at least one did not,
#            2 = usage or local-tool problem.

set -u
VERSION=1.0.0
TIMEOUT=${PQ_TIMEOUT:-8}
DO_SSH=1
MARKDOWN=0
TARGETS=()

die(){ echo "error: $*" >&2; exit 2; }

while [ $# -gt 0 ]; do
  case "$1" in
    -f|--file) [ -r "${2:-}" ] || die "cannot read file: ${2:-}"
               while IFS= read -r l; do l="${l%%#*}"; l="$(echo "$l" | xargs)"; [ -n "$l" ] && TARGETS+=("$l"); done < "$2"; shift 2;;
    --origin) [ -n "${2:-}" ] || die "--origin needs a name=ip target"; TARGETS+=("$2"); shift 2;;
    --no-ssh) DO_SSH=0; shift;;
    --markdown|--md) MARKDOWN=1; shift;;
    -h|--help) sed -n 2,23p "$0"; exit 0;;
    -V|--version) echo "pq-audit $VERSION"; exit 0;;
    -*) die "unknown option $1";;
    *) TARGETS+=("$1"); shift;;
  esac
done
[ ${#TARGETS[@]} -gt 0 ] || { sed -n 2,23p "$0"; exit 2; }

# ---- local tool checks -------------------------------------------------------
command -v openssl >/dev/null || die "openssl not found"
if command -v timeout >/dev/null; then TO="timeout"
elif command -v gtimeout >/dev/null; then TO="gtimeout"
else die "'timeout' not found (macOS: brew install coreutils, which provides gtimeout)"; fi
command -v curl >/dev/null || die "curl not found"
OSSL_VER=$(openssl version | awk '{print $2}')
case "$OSSL_VER" in
  3.[5-9]*|3.[1-9][0-9]*|[4-9].*) ;;
  *) die "OpenSSL $OSSL_VER cannot offer ML-KEM. Need OpenSSL 3.5+ (e.g. Ubuntu 26.04, Debian 13, macOS: brew install openssl@3 and put it first in PATH)." ;;
esac
SSH_KEX_PQ=""
if [ $DO_SSH = 1 ]; then
  if command -v ssh >/dev/null; then
    local_kex=$(ssh -Q kex 2>/dev/null)
    for k in mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com; do
      echo "$local_kex" | grep -qx "$k" && SSH_KEX_PQ="${SSH_KEX_PQ:+$SSH_KEX_PQ,}$k"
    done
    [ -n "$SSH_KEX_PQ" ] || { echo "warning: local OpenSSH has no PQ key exchange; SSH checks skipped (need OpenSSH 9.0+, 9.9+ for ML-KEM)" >&2; DO_SSH=0; }
  else
    echo "warning: ssh not found; SSH checks skipped" >&2; DO_SSH=0
  fi
fi

# ---- probes ------------------------------------------------------------------
tls_probe(){ # $1 connect-host $2 port $3 sni  -> prints: status|group|detail
  local out rc grp c cg proto why h="$1"
  [[ "$h" == *:* ]] && set -- "[$h]" "$2" "$3"   # IPv6 literal
  out=$("$TO" "$TIMEOUT" openssl s_client -connect "$1:$2" -servername "$3" \
        -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 </dev/null 2>&1); rc=$?
  grp=$(echo "$out" | sed -n 's/^Negotiated TLS1.3 group: //p' | grep -v '<NULL>' | head -1)
  if [[ "$grp" == *MLKEM* ]]; then echo "PQ|$grp|"; return; fi
  # Anything else that got a TCP connection is a TLS server that did not do PQ:
  # it may have refused our PQ-only key shares, or (TLS 1.2-only servers) completed
  # a handshake without them, e.g. with RSA key exchange.
  if echo "$out" | grep -q '^CONNECTED('; then
    # learn what the server picks with the client's default (classical) groups
    c=$("$TO" "$TIMEOUT" openssl s_client -connect "$1:$2" -servername "$3" </dev/null 2>&1)
    cg=$(echo "$c" | sed -n 's/^Negotiated TLS1.3 group: //p;s/^Server Temp Key: //p;s/^Peer Temp Key: ECDH, \([^,]*\).*/\1/p;s/^Peer Temp Key: \([^,]*\).*/\1/p' | grep -v '<NULL>' | head -1)
    proto=$(echo "$c" | sed -n 's/^ *Protocol *: //p' | head -1)
    if echo "$c" | grep -qE '^New, .*Cipher is [^(]'; then
      [ "$proto" = TLSv1.3 ] || proto="${proto:-pre-TLS1.3} only; PQ needs TLS 1.3"
      if [ -z "$cg" ]; then cg="no ECDHE"; proto="$proto; RSA key exchange, no forward secrecy"; fi
      echo "CLASSICAL|$cg|$proto"; return
    fi
    why=$(echo "$c" | grep -m1 -oE 'alert [a-z ]+|wrong version number|unsupported protocol|no protocols available')
    echo "CLASSICAL|?|TLS handshake failed${why:+: $why} (server may only support TLS < 1.2)"; return
  fi
  why=$(echo "$out" | grep -m1 -oiE 'refused|timed out|no route|Name or service not known|nodename nor servname|errno=[0-9]+')
  [ -z "$why" ] && [ $rc = 124 ] && why="timed out after ${TIMEOUT}s"
  echo "UNREACHABLE||$why"
}

cdn_hint(){ # $1 sni $2 connect-host $3 port
  local h
  local c="$2" u="$1"; [[ "$c" == *:* ]] && c="[$c]"; [[ "$u" == *:* ]] && u="[$u]"
  h=$("$TO" "$TIMEOUT" curl -skI --max-time "$TIMEOUT" --connect-to "$u:$3:$c:$3" "https://$u:$3/" 2>/dev/null | tr -d '\r')
  echo "$h" | grep -qi '^cf-ray:' && { echo "Cloudflare edge"; return; }
  echo "$h" | grep -qiE '^x-amz-cf-id:|^via:.*cloudfront' && { echo "CloudFront edge"; return; }
  echo "$h" | grep -qiE '^x-served-by:.*cache|^x-fastly' && { echo "Fastly edge"; return; }
  echo "$h" | grep -qi '^x-akamai' && { echo "Akamai edge"; return; }
  echo ""
}

ssh_probe(){ # $1 host -> status|kex|version
  local out ver kex
  out=$("$TO" $((TIMEOUT+4)) ssh -vv -o BatchMode=yes -o PreferredAuthentications=none \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout="$TIMEOUT" \
        -o KexAlgorithms="$SSH_KEX_PQ" pq-audit-probe@"$1" true 2>&1 | tr -d '\r')
  ver=$(echo "$out" | sed -n 's/.*remote software version //p' | head -1)
  kex=$(echo "$out" | sed -n 's/.*kex: algorithm: //p' | head -1)
  if [ -n "$kex" ] && [ "$kex" != "(no match)" ]; then echo "PQ|$kex|$ver"; return; fi
  if [ -n "$ver" ]; then
    local weak=""; echo "$out" | grep -qE 'Their offer:.*(group1-sha1|group14-sha1|exchange-sha1)' && weak=" + legacy SHA-1 kex enabled"
    echo "CLASSICAL|server offers no PQ kex|$ver$weak"; return; fi
  echo "UNREACHABLE||$(echo "$out" | grep -m1 -oiE 'refused|timed out|no route')"
}

# ---- run ---------------------------------------------------------------------
FAIL=0
rows=()
for t in "${TARGETS[@]}"; do
  sni="$t"; host="$t"
  if [[ "$t" == *=* ]]; then sni="${t%%=*}"; host="${t#*=}"; fi
  port=443
  for v in sni host; do   # host:port, [v6]:port, [v6]; a bare v6 literal has no port
    x="${!v}"
    if [[ "$x" =~ ^\[([0-9A-Fa-f:.]+)\](:([0-9]+))?$ ]]; then x="${BASH_REMATCH[1]}"; [ -n "${BASH_REMATCH[3]}" ] && port="${BASH_REMATCH[3]}"
    elif [[ "$x" != *:*:* && "$x" =~ ^(.+):([0-9]+)$ ]]; then x="${BASH_REMATCH[1]}"; port="${BASH_REMATCH[2]}"; fi
    printf -v "$v" '%s' "$x"
  done

  IFS='|' read -r ts tg td <<<"$(tls_probe "$host" "$port" "$sni")"
  edge=""; [ "$ts" != UNREACHABLE ] && edge=$(cdn_hint "$sni" "$host" "$port")
  [ "$ts" = CLASSICAL ] && FAIL=1
  label="$sni"; [ "$host" != "$sni" ] && label="$sni @ $host"
  rows+=("TLS|$label:$port|$ts|$tg|${td:+$td }${edge:+($edge)}")

  if [ $DO_SSH = 1 ]; then
    IFS='|' read -r ss sk sv <<<"$(ssh_probe "$host")"
    [ "$ss" = CLASSICAL ] && FAIL=1
    rows+=("SSH|$host:22|$ss|$sk|$sv")
  fi
done

if [ $MARKDOWN = 1 ]; then
  echo "# Post-quantum audit — $(date -u +%Y-%m-%dT%H:%MZ)"
  echo; echo "Local client: OpenSSL $OSSL_VER${SSH_KEX_PQ:+, SSH PQ kex offered: $SSH_KEX_PQ}"; echo
  echo "| Proto | Endpoint | Result | Negotiated | Notes |"; echo "|---|---|---|---|---|"
  for r in "${rows[@]}"; do IFS='|' read -r a b c d e <<<"$r"
    case $c in PQ) c="✅ PQ";; CLASSICAL) c="❌ classical";; *) c="⚪ unreachable";; esac
    echo "| $a | $b | $c | $d | $e |"; done
else
  printf '%-4s %-45s %-12s %-28s %s\n' PROTO ENDPOINT RESULT NEGOTIATED NOTES
  for r in "${rows[@]}"; do IFS='|' read -r a b c d e <<<"$r"
    printf '%-4s %-45s %-12s %-28s %s\n' "$a" "$b" "$c" "$d" "$e"; done
fi
cat >&2 <<'EOF'

Notes:
- A CDN edge result covers only visitor -> CDN. Test the origin too with name=origin-ip.
- SSH CLASSICAL usually means OpenSSH < 8.5 on the server (upgrade the OS/OpenSSH).
- TLS CLASSICAL usually means the server's TLS library is too old (OpenSSL < 3.5,
  Go < 1.24, Caddy < 2.10). See README "Fixing what you find".

pq-audit is free and open source, made by the Greentech Apps Foundation R&D team.
If it helped you, please support our work:
https://gtaf.org/donate/?utm_source=pq-audit&utm_medium=cli&utm_campaign=open-source_pq-audit
EOF
exit $FAIL
