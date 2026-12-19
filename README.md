# pq-audit

[![test](https://github.com/GreentechApps/pq-audit/actions/workflows/test.yml/badge.svg)](https://github.com/GreentechApps/pq-audit/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Is your server ready for quantum computers?** `pq-audit` is a small, read-only script that
checks whether your websites, APIs and SSH servers use **post-quantum key exchange**, and
tells you how to fix the ones that don't. It also ships a
[Claude Code](https://claude.com/claude-code) skill that runs the check, explains the
results, and finds what to change in your own repo.

Made and shared freely by the R&D team at [Greentech Apps Foundation](https://gtaf.org),
a UK charity. If it helps you, please consider [supporting our work](https://gtaf.org/donate/?utm_source=github&utm_medium=readme&utm_campaign=open-source_pq-audit&utm_content=header).

```console
$ ./pq-audit.sh cloudflare.com www.baidu.com
PROTO ENDPOINT                                      RESULT       NEGOTIATED                   NOTES
TLS   cloudflare.com:443                            PQ           X25519MLKEM768               (Cloudflare edge)
SSH   cloudflare.com:22                             UNREACHABLE                               timed out
TLS   www.baidu.com:443                             CLASSICAL    prime256v1                   TLSv1.2 only; PQ needs TLS 1.3
SSH   www.baidu.com:22                              UNREACHABLE                               timed out
```

---

## Why this matters now

Cyber attacks keep growing, and one of them is quiet: **harvest now, decrypt later.**
An attacker records encrypted traffic today and stores it. Once a large enough quantum
computer exists, the key exchange that protected that traffic can be broken and the
recordings read. That includes passwords, personal data and private messages. Data that
must stay private for years is already at risk.

The fix is **hybrid post-quantum key exchange** (for example `X25519MLKEM768`, built on
NIST's ML-KEM standard). Browsers already support it, and for most servers it's just a
version upgrade. In December 2026, major technology companies publicly backed the US
government's call to move to NIST's post-quantum algorithms as soon as possible.

`pq-audit` tells you in seconds which of your endpoints are already protected and which
are not.

## What it checks

| | Counts as post-quantum when… |
|---|---|
| **TLS** (HTTPS, any TLS port) | the server negotiates a hybrid ML-KEM group: `X25519MLKEM768`, `SecP256r1MLKEM768` or `SecP384r1MLKEM1024` |
| **SSH** (port 22) | the server accepts `mlkem768x25519-sha256` or `sntrup761x25519-sha512` |

It also detects common CDNs (Cloudflare, CloudFront, Fastly, Akamai). A CDN result only
covers the *visitor → CDN* leg, so test your origin server separately (see below).

**It is read-only.** It opens TLS and SSH handshakes and stops there: no logins, no
credentials, no port scans, no changes. **Only test hosts you own or are authorised to test.**

## Install

You need `bash`, `curl`, `timeout`, **OpenSSL 3.5 or newer**, and (for the SSH check)
**OpenSSH 9.0 or newer** on the machine you run it from. Older OpenSSL can't offer ML-KEM;
the script checks this and tells you.

```bash
git clone https://github.com/GreentechApps/pq-audit.git
cd pq-audit
openssl version        # needs 3.5+
./pq-audit.sh --version
```

**Debian 13, Ubuntu 26.04, Fedora 43 or newer:** the system OpenSSL is new enough.
Nothing else to install.

**macOS:** the built-in `openssl` is LibreSSL and won't work. Install Homebrew's OpenSSL
and coreutils (for `timeout`), and run the script with Homebrew's OpenSSL first in `PATH`:
```bash
brew install openssl@3 coreutils
PATH="$(brew --prefix openssl@3)/bin:$PATH" ./pq-audit.sh example.com
```

**Ubuntu 24.04 / Debian 12 and older** (OpenSSL 3.0): run it in a Debian 13 container:
```bash
docker run --rm -it -v "$PWD:/w" -w /w debian:trixie bash -c \
  'apt-get update -qq && apt-get install -y -qq openssl curl openssh-client >/dev/null && ./pq-audit.sh example.com'
```

**Windows:** use WSL with a Debian 13 or Ubuntu 26.04 image, or the container above.

## Usage

```bash
./pq-audit.sh example.com                     # HTTPS on 443 + SSH on 22
./pq-audit.sh example.com:8443 --no-ssh       # another TLS port, skip SSH
./pq-audit.sh www.example.com=203.0.113.10    # an origin behind a CDN, with the right SNI
./pq-audit.sh 2001:db8::1 '[2001:db8::1]:8443'  # IPv6
./pq-audit.sh -f hosts.txt                    # a list of targets
./pq-audit.sh -f hosts.txt --markdown > report.md
```

### Targets

| Form | Meaning |
|---|---|
| `host` | TLS on 443 and SSH on 22 |
| `host:8443` | TLS on port 8443 (SSH still on 22) |
| `name=ip` or `name=ip:port` | connect to `ip` but present `name` as the TLS server name (SNI). Use it to test an origin server hidden behind a CDN. |
| `2001:db8::1`, `[2001:db8::1]:8443` | IPv6 literals |

A hosts file has one target per line; blank lines and `#` comments are ignored. Start from
[`hosts.example.txt`](hosts.example.txt). `hosts.txt` is git-ignored so your inventory
stays private.

### Options

| Option | |
|---|---|
| `-f FILE`, `--file FILE` | read targets from a file |
| `--origin name=ip` | same as giving `name=ip` as a target |
| `--no-ssh` | skip the SSH check |
| `--markdown`, `--md` | print a Markdown table (good for tickets and reports) |
| `-V`, `--version` | print the version |
| `-h`, `--help` | print usage |
| `PQ_TIMEOUT=N` (env) | seconds to wait per handshake (default 8) |

### Reading the results

| Result | Meaning | What to do |
|---|---|---|
| **PQ** | Post-quantum key exchange was negotiated. | Nothing. If it says `(… edge)`, also test the origin with `name=origin-ip`. |
| **CLASSICAL** | The server works, but its key exchange is not post-quantum. Recorded traffic is exposed to *harvest now, decrypt later*. | See [Fixing what you find](#fixing-what-you-find). |
| CLASSICAL + `TLSv1.2 only` | The server doesn't support TLS 1.3, which PQ requires. | Enable TLS 1.3 on an up-to-date TLS library. |
| CLASSICAL + `no forward secrecy` / `handshake failed` | Outdated TLS setup. This is a weakness today, not just against future quantum computers. | Treat it as urgent. |
| **UNREACHABLE** | No connection: firewalled, stopped, wrong address, DNS failure or timeout. The reason is in NOTES. | Check the address, or run it from a network that can reach the host. |

### Exit codes and automation

| Code | Meaning |
|---|---|
| `0` | every reachable endpoint is post-quantum |
| `1` | at least one endpoint is classical |
| `2` | usage error, or a local tool is missing or too old |

UNREACHABLE endpoints don't fail the run, so a firewalled SSH port doesn't break CI.
Notes and hints go to stderr, so `--markdown > report.md` gives a clean file.
To use it in CI or cron, run it on a schedule and alert on a non-zero exit:

```yaml
# .github/workflows/pq-audit.yml
on: { schedule: [{ cron: "0 6 * * 1" }], workflow_dispatch: {} }
jobs:
  pq:
    runs-on: ubuntu-latest
    container: debian:trixie
    steps:
      - run: apt-get update -qq && apt-get install -y -qq git openssl curl ca-certificates
      - run: git clone --depth 1 https://github.com/GreentechApps/pq-audit.git
      - run: pq-audit/pq-audit.sh --no-ssh www.example.com api.example.com
```

## Using it with Claude Code

The [`skills/pq-audit`](skills/pq-audit/SKILL.md) skill lets
[Claude Code](https://claude.com/claude-code) do the whole job: run the probe, work out
what terminates TLS in your repo or on your server (nginx, Caddy, a load balancer, your app
runtime), and propose the smallest fix.

```bash
mkdir -p ~/.claude/skills
ln -s "$PWD/skills/pq-audit" ~/.claude/skills/pq-audit
```

Then, from your project, ask Claude *"Are our servers post-quantum ready?"* or run
`/pq-audit`. Claude will confirm which hosts are in scope before probing, and it won't
change anything unless you ask.

## Fixing what you find

These are minimum versions as of late 2026. Always re-run the probe after a change.

| What terminates TLS / SSH | Fix |
|---|---|
| **Caddy** | 2.10+ enables `X25519MLKEM768` by default. Upgrade the image or binary. |
| **nginx** | Must be linked against **OpenSSL 3.5+**. Check with `nginx -V`. Then set `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`. Distro nginx built on older OpenSSL (e.g. Ubuntu 24.04 → 3.0) can't do it; use a newer image or distro build. |
| **Apache httpd** | OpenSSL 3.5+, then `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1` |
| **HAProxy** | Built with OpenSSL 3.5+ (or AWS-LC), then set `curves X25519MLKEM768:X25519` on the bind line |
| **Go services** | Go 1.24+: on by default in `crypto/tls` |
| **Node.js / Python / others** | Depends on the OpenSSL they're linked to: check `node -p process.versions.openssl` / `python3 -c "import ssl;print(ssl.OPENSSL_VERSION)"` |
| **Cloudflare** | Visitor → edge is PQ automatically. Edge → origin is PQ only if your origin supports it, so fix the origin. |
| **AWS / GCP / Azure load balancers** | Look for a post-quantum TLS security policy, select it, and verify with the probe. |
| **OpenSSH server** | 8.5+ uses `sntrup761x25519` by default, 9.9+ adds `mlkem768x25519`, 10.0+ makes it the default. Usually this means an OS upgrade (Ubuntu 22.04+ / Debian 12+). |

Good to know:
- **An OS upgrade alone does not fix TLS.** What counts is the TLS library inside the
  process that terminates TLS (proxy container, load balancer, app runtime).
- **Login doesn't replace this.** OAuth or SSO controls who gets in, not how the session is
  encrypted.
- **Certificates:** post-quantum certificates and signatures are still rolling out.
  Classical certificates are fine for now. Key exchange is what protects recorded traffic.

## Limitations

- It tests what your machine negotiates with the server, on the path you're on. It can't
  see inside a server, behind a CDN (unless you give the origin IP), or on internal networks
  you can't reach.
- It checks key exchange only, not certificates, ciphers or other TLS hygiene.
- SSH is checked on port 22 only.

## Development and tests

```bash
tests/run.sh            # offline: starts local OpenSSL test servers (PQ, classical, TLS 1.2-only)
tests/run.sh --online   # also probes a few stable public endpoints
shellcheck pq-audit.sh tests/run.sh
```

CI runs both on every push ([`.github/workflows/test.yml`](.github/workflows/test.yml)).
Issues and pull requests are welcome. Please don't include real hostnames, IPs or results
from systems you don't own. To report a security problem in the tool itself, see
[SECURITY.md](SECURITY.md).

## About Greentech Apps Foundation

[Greentech Apps Foundation](https://gtaf.org) (GTAF) is a UK-based charity
(No. 1178251) that helps Muslims live a mission-driven life for the sake of Allah. For over
ten years we have built free Islamic apps, including Al Quran, Hadith Collection, Dua &
Zikr, Sadiq, Seerah and [SearchDeen](https://searchdeen.com), used by millions of people in
dozens of languages.

The **Greentech R&D team** does research and development across the foundation. The
security threats facing every organisation keep changing, and post-quantum cryptography is
one of the newest. R&D built this tool to help Greentech's web team, who look after our
server infrastructure, find and close the post-quantum gaps in our own servers. With cyber
attacks increasing everywhere, we're sharing it in the hope that it helps other charities,
small teams and developers worldwide protect their users too.

We share it as **sadaqah jariyah**, a continuing charity: something whose benefit carries
on as long as people use it. If `pq-audit` has helped you, please remember us in your
duas, and consider supporting our work at **[gtaf.org/donate](https://gtaf.org/donate/?utm_source=github&utm_medium=readme&utm_campaign=open-source_pq-audit&utm_content=about)**.

## License

MIT © Greentech Apps Foundation. See [LICENSE](LICENSE).
