# Security policy

`pq-audit` is read-only: it opens TLS and SSH handshakes and never logs in or changes
anything. If you find a way it could do harm, leak data, or give a wrong "post-quantum"
result, please tell us privately rather than opening a public issue.

**Report it** through GitHub's private vulnerability reporting: the **Security** tab of
this repository → **Report a vulnerability**.

Please include the command you ran, your `openssl version` / `ssh -V`, and what you expected.
Don't include hostnames or IPs of systems that aren't yours. We aim to reply within a week.
