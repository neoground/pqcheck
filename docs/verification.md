# Maintainer verification record

Prepared on 2026-12-05 for version 1.0.0.

| Check | Local evidence |
|---|---|
| Interpreter | CPython 3.12.16 on Windows AMD64 |
| Native TLS client | OpenSSL 3.5.9. Both TLS group queries ran; all three RFC 10024 groups were listed. A generated public certificate was inspected with the native x509 executable. |
| Native SSH client | OpenSSH_for_Windows_9.5p2 / LibreSSL 3.8.2. The KEX list contained classical groups only. The actual probe arguments were expanded with ssh -G, confirming isolation of identity files, agent and authentication methods. |
| TLS integration without sockets | A newly generated local certificate authenticated a full TLS 1.3 client/server exchange over memory BIOs. This checks certificate generation, parsing and handshake completion independently of the s_client network backend. |
| Standard-library test suite | 26 test methods, 22 passed, 4 skipped. Includes success after SSH authentication denial, incomplete Finished data, conditional classical rejection, input validation, isolated SSH configuration, certificate parsing, bounded subprocesses, output and policy aggregation. |
| Network integration | The host denied TCP connections even on loopback. Three TLS network cases (classical, hybrid, SMTP upgrade) skipped. Ephemeral sshd requires a Unix server and skipped here. No public endpoint was scanned. |
| Distribution | Built wheel with setuptools; standalone zipapp version and local JSON smoke tests; source ZIP integrity, checksum and identical repeat builds. |

Linux live HTTPS/SSH/STARTTLS results remain unverified in this environment. The included GitHub workflow defines Python 3.10, 3.12 and 3.14 jobs plus a Debian trixie job with a PQ-capable TLS client. No hosted CI job ran during preparation. Native IMAP and POP3 STARTTLS mappings and implicit mail modes have command-construction coverage. Only SMTP has a live upgrade integration case. Local results do not establish Windows as a supported release platform.

## Local review before publication

Run these commands on a Linux host with OpenSSL 3.5 or later, OpenSSH client/server and working loopback networking. If using a Debian container, install the packages and create /run/sshd first. Read the skip reasons. A skipped loopback test does not verify its backend.

```sh
python3 -m unittest discover -v
python3 scripts/build.py
(cd dist && sha256sum -c SHA256SUMS)
./dist/pqcheck --local --verbose
./dist/pqcheck --local --json | python3 -m json.tool
```

The maintainer can distribute dist/pqcheck, dist/SHA256SUMS and the source ZIP after review. The manifest checks the executable against this package. It does not authenticate the publisher. No remote repository, tag or release was created.

