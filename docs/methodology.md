# What the probes establish

Research and local capability checks: 2026-12-05. Results describe a client, destination, identity and instant. Load balancing, local policy and address selection can change subsequent observations. Each restricted probe is a new connection.

## Native capabilities

OpenSSL 3.5 distinguishes `openssl list -all-tls-groups -tls1_3` (implemented names and aliases) from `openssl list -tls-groups -tls1_3` (configured list). Provider KEM listings alone cannot establish that TLS can offer the group. Older clients may lack both list commands. In that case pqcheck can still inspect a default handshake and try conventional candidate names. It cannot exhaustively enumerate third-party provider groups. Debian trixie ships the 3.5 series; distribution patch levels vary. A package version alone cannot establish a negotiated result. [OpenSSL list](https://docs.openssl.org/3.5/man1/openssl-list/) · [OpenSSL group configuration](https://docs.openssl.org/3.6/man3/SSL_CTX_set1_curves/) · [Debian packages](https://packages.debian.org/trixie/openssl)

OpenSSH uses `ssh -V`, `ssh -Q kex`, `ssh -Q key` and `ssh -Q sig` for local support. `ssh -G -F none localhost` expands isolated client defaults without connecting. `-Q` output can include algorithms disabled by default. Local key types and signature algorithms describe different things. Remote SSH user authentication is never tested. [ssh manual](https://man.openbsd.org/ssh) · [client configuration](https://man.openbsd.org/ssh_config)

## Algorithm evidence

| Identifier | Interpretation |
|---|---|
| X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | RFC 10024 TLS 1.3 hybrids, IANA groups 4588, 4587 and 4589 respectively. |
| MLKEM512, MLKEM768, MLKEM1024 | Pure ML-KEM TLS groups in the IANA registry, distinct from hybrid groups. |
| X25519Kyber768Draft00 | Historical pre-standard Kyber construction. Labeled obsolete, excluded from offers and default KEX policy acceptance. |
| mlkem768x25519-sha256 | OpenSSH hybrid introduced in 9.9, preferred since 10.0. |
| sntrup761x25519-sha512, sntrup761x25519-sha512@openssh.com | Hybrid SNTRUP/X25519 KEX. Record the negotiated spelling. |
| ssh-mldsa44-ed25519, ssh-mldsa44-ed25519-cert | Composite SSH signature and certificate formats. OpenSSH 10.6 enabled the current signature identifier. |
| ssh-mldsa44-ed25519@openssh.com and its experimental certificate form | Historical implementation. OpenSSH explicitly warns that the experimental keys require replacement for 10.6. |
| ML-DSA-44/65/87 | PQ signatures. X.509 certificate key OIDs, issuer signatures and TLS handshake signatures are recorded separately. |

FIPS 203 specifies ML-KEM, 204 specifies ML-DSA, and 205 specifies SLH-DSA. Standardization of a primitive, allocation of a protocol identifier, implementation and default negotiation are distinct events. Registry matches are exact apart from documented display aliases and TLS case folding. Unknown identifiers remain visible. [NIST standards](https://csrc.nist.gov/News/2024/postquantum-cryptography-fips-approved/) · [IANA TLS registry](https://www.iana.org/assignments/tls-parameters/) · [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) · [OpenSSH PQ guidance](https://www.openssh.org/pq.html) · [OpenSSH 10.6 announcement](https://www.openssh.org/txt/release-10.6) · [SSH composite signature draft](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/)

## TLS and mail sequence

1. Run `openssl s_client -connect address:port -servername name -verify_hostname name -state -showcerts -no_ign_eof` with closed stdin. Initial versions and groups follow client policy. IP identities use `-verify_ip`; IP-only requests disable SNI. An origin override changes only the destination. STARTTLS adds `-starttls smtp|imap|pop3` and delegates the greeting and upgrade to OpenSSL.
2. Require evidence of both Finished directions and a real protocol/cipher summary. A cipher name or a final verification code can occur in failed transcripts. The parser also recognizes a completed brief diagnostic layout. Prefer the explicit TLS 1.3 group, then the temporary key field. ECDH curves and DH parameters have different display layouts. Missing group evidence stays unknown, even when the cipher is known.
3. Parse the peer signature, digest and OpenSSL verification result. Leave verification nonfatal to retain transport evidence. Extract at most eight presented certificates and inspect their public metadata using `openssl x509 -noout -text -subject -issuer -enddate -nameopt RFC2253` through stdin. The reported chain is what the peer supplied. The server may omit the root. The verified chain can differ. The trust store is the one used by this OpenSSL build, including configured trust overrides.
4. If the default was conventional, test an explicit locally supported PQ list. If the default was hybrid, test a conventional TLS 1.3 offer. Each uses `-tls1_3 -groups group:group`. Deep mode tries additional groups separately and tries TLS 1.2 with `-tls1_2`. Successful default evidence avoids redundant tests.
5. For TLS, a generic alert alone leaves the reason inconclusive. To classify a tested classical rejection, require a default PQ TLS 1.3 success, a received fatal handshake-failure alert before ServerHello for the classical offer, and a successful adjacent TLS 1.3 control restricted to the original PQ group. Even then the conclusion covers that **offer** at this endpoint. A generic timeout, reset, protocol-version difference or post-ServerHello failure cannot demonstrate group policy.

OpenSSL 1.1.x and 3.x expose different field names. Full mode provides certificate PEMs and handshake evidence in one connection. The runner drains into bounded memory and never serializes the transcript. Output cap or client-specific formatting may leave metadata incomplete. A completed handshake can survive later socket timeout. OpenSSL-compatible executables such as LibreSSL can reject options; pqcheck reports the limitation. Mail capability advertisements are not independently enumerated. A completed upgraded handshake establishes STARTTLS on that connection. [s_client](https://docs.openssl.org/3.5/man1/openssl-s_client/) · [OpenSSL diagnostic implementation](https://github.com/openssl/openssl/blob/master/apps/lib/s_cb.c)

## SSH sequence and trust

The client runs `ssh -F none -vv -N -T -n` with explicit protective options, port, synthetic username and validated host. Use `--debug` to see the complete argv. Identity files and agent are disabled. Password, keyboard-interactive, GSSAPI, public-key and host-based authentication are disabled. Forwarding, multiplexing and proxy commands are disabled. Both host databases point to the null device and host-key updates are disabled. A successful exchange confirms possession of a host key for that handshake. Independent host identity remains unverified.

Accept negotiated KEX and host-key evidence only after incoming NEWKEYS. The anticipated authentication denial does not invalidate this evidence. A host-key algorithm mismatch differs from a KEX mismatch. If emitted, server-sig-algs is a server extension about signature support; it does not identify any user's keys. Deep mode can restrict HostKeyAlgorithms separately. PQ-only and conventional offers use the same isolated client with explicit KexAlgorithms. The baseline uses its isolated defaults, which may differ from a user's ssh_config.

## Boundaries and interpretation

Argument arrays, validated IDNA/DNS/IP endpoints, bounded subprocess lifetime, a 256 KiB capture cap per command and a maximum of 32 parallel endpoints constrain each run. There is no remote discovery. Certificates and diagnostics stay in memory; session material is excluded from all output. Finite tests leave other versions, offers, nodes and future configurations open. The policy flags describe the observed default session and do not imply end-to-end migration or compliance.

Cloudflare edge and origin settings are independent. Caddy can have different downstream and upstream TLS policies. A client-side probe cannot identify another connection's group from its own handshake. [Cloudflare deployment guidance](https://developers.cloudflare.com/ssl/post-quantum-cryptography/) · [Caddy upstream TLS configuration](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)

Distribution package references: [Alpine client](https://pkgs.alpinelinux.org/package/v3.22/main/x86/openssh-client-default), [openSUSE client package](https://software.opensuse.org/package/openssh-clients). Distribution-specific integration and distro-wide defaults must be checked on the actual deployment.

