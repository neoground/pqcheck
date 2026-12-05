# pqcheck

**Post-quantum readiness, straight from your terminal.**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](#requirements)
[![Linux](https://img.shields.io/badge/platform-Linux-FCC624?logo=linux&logoColor=black)](#requirements)
[![MIT license](https://img.shields.io/badge/license-MIT-2ea44f)](LICENSE)

*No cloud. No external Python dependencies. No mysterious security scores.*

Modern SSH and TLS implementations can negotiate post-quantum cryptography. But does your infrastructure actually use it?

**pqcheck** inspects HTTPS, SSH and mail infrastructure using the native OpenSSL and OpenSSH clients on your machine. It observes real handshakes, tests restricted algorithm offers where useful, and reports what was negotiated, what is supported and what remains uncertain.

A hybrid key exchange can coexist with a classical signature, a failed certificate check and a working classical fallback. Each gets its own result.

<p align="center">
  <img src="docs/terminal.png" alt="pqcheck terminal preview: hybrid ML-KEM key exchange on a public HTTPS endpoint" width="880">
</p>

[Quick start](#quick-start) · [Examples](#examples) · [Interpret the results](#read-the-report) · [Automation](#automation) · [Methodology](docs/methodology.md)

## Why pqcheck?

- **Actual negotiation, not version guessing.** Inspect the key exchange and server signature used by a real connection.
- **Separate security properties.** Distinguish hybrid confidentiality, authentication, classical fallback and identity verification.
- **Web, SSH and mail.** Check public endpoints, known CDN origins, custom ports, IPv6 and infrastructure inventories.
- **Built for the terminal.** Semantic colors, Unicode or ASCII icons, optional Nerd Font icons, progress feedback and contextual recommendations.
- **Built for automation.** Parallel endpoint inspection, versioned JSON output and explicit cryptographic policy checks.
- **Small by design.** Python standard library, native cryptographic clients and a single executable zipapp. No hosted scanner or telemetry.

## Quick start

Download the release assets from the [GitHub Releases page](../../releases/latest).

If the release includes the standalone executable and its checksum manifest, download both into the same directory, then run:

```sh
sha256sum -c SHA256SUMS
chmod +x pqcheck
./pqcheck --local
./pqcheck example.org
```

Alternatively, unpack the release's source ZIP and enter its top-level directory. The executable is included:

```sh
(cd dist && sha256sum -c SHA256SUMS)
chmod +x dist/pqcheck
./dist/pqcheck --local
./dist/pqcheck example.org
install -Dm755 dist/pqcheck ~/.local/bin/pqcheck
```

To install a separately downloaded executable into your user PATH:

```sh
install -Dm755 pqcheck ~/.local/bin/pqcheck
```

Ensure `~/.local/bin` is on your `PATH`. All subsequent examples assume `pqcheck` is available there or elsewhere on your `PATH`.

The executable is a Python **zipapp**, not a bundled Python interpreter or a statically linked cryptographic client. No pip installation, virtual environment or package downloads are needed to run it once the prerequisites below are installed.

## Requirements

Python **3.10+**, plus the native client appropriate to the service being inspected: `openssl` for TLS and `ssh` for SSH.

| Platform | Install prerequisites |
|---|---|
| Debian / Ubuntu | `sudo apt install python3 openssl openssh-client` |
| Fedora / RHEL | `sudo dnf install python3 openssl openssh-clients` |
| Arch | `sudo pacman -S --needed python openssl openssh` |
| openSUSE Tumbleweed | `sudo zypper install python3 openssl openssh-clients` |
| Alpine | `apk add python3 openssl openssh-client-default` |

Check that the Python interpreter is at least 3.10. OS release, distribution patches and OpenSSL provider configuration affect availability. On older releases, use a current distribution in a separate testing environment to obtain a second vantage point. Linux is the target. macOS, BSD and WSL depend on their installed clients. See the [verification record](docs/verification.md) for what was exercised for this build.

## Examples

### The everyday commands

```sh
pqcheck example.org                        # HTTPS
pqcheck example.org --ssh                  # SSH
pqcheck mail.example.org --mail             # Standard mail endpoints
pqcheck --local                            # Local client capabilities
pqcheck example.org --quick                # Default negotiation only
```

### Infrastructure inspection

```sh
# Caddy or another HTTPS listener, then SSH on the same host
pqcheck example.org --https --ssh

# Cloudflare or another CDN: public termination, then your known origin
pqcheck https://www.example.org
pqcheck https://www.example.org --connect 192.0.2.10

# IP destination with a specific certificate identity
pqcheck https://192.0.2.10 --servername www.example.org

pqcheck ssh://admin.example.org:2222 'ssh://[2001:db8::10]:2222'
pqcheck tls://gateway.example.org:9443
pqcheck mail.example.org --mail
pqcheck submission://mail.example.org imaps://mail.example.org --deep
pqcheck --targets examples/infrastructure.txt --jobs 4 --json > report.json
pqcheck example.org --quick --require-pq-kex
```

Use hosts you own or have permission to inspect. Inventory files accept one target per line, blank lines and `#` comments. Bare hosts default to HTTPS. Explicit selectors replace that default. A URI specifies one service. Repeated normalized endpoints are checked once.

### Supported protocols

| Transport | Services and default ports |
|---|---|
| Direct TLS | HTTPS 443, SMTPS 465, IMAPS 993, POP3S 995, generic `tls://host:port` |
| STARTTLS | SMTP 25, submission 587, IMAP 143, POP3 110 |
| SSHv2 | SSH 22 |

`--mail` uses the supplied hostname without MX discovery. SMTP results describe this hop. Delivery policies, other relays and end-to-end message encryption require separate evidence. For a CDN, public and direct-origin checks describe two connections from your machine. Neither reproduces the CDN's own origin connection.

## Read the report

| Field | What it establishes |
|---|---|
| Default KEX | The group this client negotiated using its normal algorithm preferences. A hybrid combines a conventional and a post-quantum component. |
| PQ support | At least one completed handshake selected a recognized PQ or hybrid group. The observations identify which offer succeeded. |
| Classical fallback | A completed conventional handshake, or a peer rejection of the specific tested offer under documented controls. |
| Server signature | The algorithm observed authenticating this session. Ed25519 and RSA are classical even when KEX is hybrid. |
| Identity | TLS certificate path and DNS/IP validation against this OpenSSL configuration. Anonymous SSH probes leave host identity unverified. |

Use `--verbose` for actual offers, durations and presented certificate metadata. `--debug` also includes the argument arrays used for remote handshakes. The [local transcript](examples/local.txt) is actual output from the verification host. The [example endpoint report](examples/example-report.json) is generated from a labeled synthetic parser fixture.

`--quick` runs the default connection only. Normal mode tests missing PQ support and classical acceptance when suitable offers exist. `--deep` additionally tries individual PQ groups, TLS 1.2 and locally available hybrid SSH host keys. Configuration changes should account for all clients needing the service. Classical fallback may be intentional on a public endpoint. A controlled internal fleet may have different compatibility requirements.

SSH uses isolated configuration, a synthetic username, disabled credential mechanisms and nonpersistent host key handling. A protocol-level “none” authentication request may appear in server logs. User authentication is untested. The tool does not read identities, issue remote commands or make SSH trust decisions.

## Output and automation

```sh
pqcheck example.org --icons nerd            # Optional Nerd Font glyphs
pqcheck example.org --format plain          # Undecorated output
pqcheck example.org --verbose               # Probe and certificate details
pqcheck --targets hosts.txt --json > report.json
pqcheck --targets hosts.txt --quick --require-pq-kex
```


`--json` writes one UTF-8-compatible JSON document, also on operational failure. Observations stay in input order. The [schema](docs/report-v1.schema.json) describes the fields. `--format plain` disables decoration. Human mode supports `--color auto|always|never`, `--icons auto|unicode|ascii|nerd|none`, `--no-progress`, `NO_COLOR` and redirected output. Run `pqcheck --help` for all options.

| Requirement | Evidence needed for every applicable endpoint |
|---|---|
| `--require-pq-kex` | Recognized current PQ or hybrid KEX in the default handshake |
| `--require-pq-auth` | PQ or hybrid signature in the default handshake. Trust, chain migration and user signatures are separate. |
| `--require-pq-only` | Default PQ KEX, tested classical offer rejected and, for TLS, a TLS 1.2 protocol-version rejection. Enables deep testing. |

Exit codes: **0** completed, **1** a requirement failed or lacked evidence, **2** invalid input, **3** incomplete inspection, **130** interrupted. Policy failure takes precedence over operational errors. A failed certificate check is a reported finding. Even a successful KEX policy check can accompany failed identity verification. Use the JSON trust field for a trust gate. A refused listener selected only through `--mail` is listed and excluded from exit aggregation if the host has another inspected listener. Specifically requested listeners count. A host with all listeners refused cannot yield a successful run.

## Build and review

From the source checkout, use the standard-library build script to create the standalone release artifact. Conventional Python package installation is also available with `python3 -m pip install .`. The source invocation is `python3 -m pqcheck` when the package is importable (for example, after installation).


```sh
python3 -m unittest discover -v
python3 scripts/build.py
(cd dist && sha256sum -c SHA256SUMS && ./pqcheck --version)
```

The build produces the executable zipapp, its SHA-256 manifest and a versioned source ZIP containing both. The build prints the ZIP digest separately. No signing key or publication credentials are needed. See [methodology](docs/methodology.md), [architecture](docs/architecture.md), [contributing](CONTRIBUTING.md) and [security reporting](SECURITY.md).

## Background and further reading

The December 2026 [NSA advisory on National Security Systems](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) prompted this project. At Neoground, we wanted to investigate the cryptographic properties of our own infrastructure rather than rely on software versions or vendor assurances alone.

The question is not whether a system can be declared universally quantum-safe. It is what its connections demonstrably negotiate today, which alternatives remain available, and where the next migration steps lie.

### Companion articles

<!-- PUBLICATION TODO: replace the two homepage destinations below with the canonical article URLs. Titles are editorial working titles. -->

| Article | Focus |
|---|---|
| [When Cryptographic Assumptions Meet Accelerating Intelligence](https://sarah-robin.com) | Sarah Robin — mathematical discovery, technological acceleration and digital trust. |
| [Post-Quantum Security: What Your Infrastructure Needs Now](https://neoground.com) | Neoground — practical migration guidance, infrastructure measurements and the story behind pqcheck. |

### Technical resources

- [NIST Post-Quantum Cryptography project](https://csrc.nist.gov/projects/post-quantum-cryptography) — standards and migration context.
- [FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) and [FIPS 205: SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final) — standardized algorithms.
- [OpenSSH post-quantum guidance](https://www.openssh.org/pq.html) and [release notes](https://www.openssh.org/releasenotes.html) — SSH capabilities and migration.
- [OpenSSL documentation](https://docs.openssl.org/) and [IANA TLS parameters](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml) — TLS groups and implementation details.
- [Cloudflare post-quantum cryptography documentation](https://developers.cloudflare.com/ssl/post-quantum-cryptography/) and [Project Quantum Leap](https://blog.cloudflare.com/project-quantum-leap/) — CDN and origin migration.
- [Caddy TLS documentation](https://caddyserver.com/docs/caddyfile/directives/tls) and [Postfix configuration reference](https://www.postfix.org/postconf.5.html) — practical infrastructure configuration.
- [Rosenpass](https://rosenpass.eu/) and [WireGuard protocol](https://www.wireguard.com/protocol/) — further reading on VPNs, which are outside pqcheck's current scope.

For details specific to the implementation, consult the [methodology](docs/methodology.md) and [verification record](docs/verification.md).

## Contributing

New algorithm identifiers, reproducible parser fixtures and compatibility reports are welcome. Please include the native client version and sanitized evidence when reporting unexpected behavior. See [CONTRIBUTING.md](CONTRIBUTING.md), [architecture](docs/architecture.md) and [SECURITY.md](SECURITY.md).

pqcheck is a focused diagnostic utility, not a vulnerability scanner, compliance certification or guarantee of end-to-end post-quantum security.

---

Designed and developed by [Sarah Robin](https://sarah-robin.com) at [Neoground](https://neoground.com).

**MIT licensed.** See [LICENSE](LICENSE).

*Because cryptographic assumptions have an expiration date.*
