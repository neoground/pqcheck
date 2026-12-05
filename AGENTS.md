# pqcheck — Agent Instructions & Project Specification

## 1. Mission

Build **pqcheck**, a lightweight, open-source command-line utility for inspecting the post-quantum cryptographic readiness of modern network infrastructure.

The project is initiated by Sarah Robin, founder of Neoground GmbH, in response to the December 2, 2026 NSA advisory recommending accelerated migration to post-quantum cryptography.

The objective is to provide system administrators, developers, infrastructure engineers and security-conscious technical users with a practical way to investigate their existing infrastructure.

The tool should answer:

- Does this endpoint support post-quantum key exchange?
- Is post-quantum cryptography actually negotiated by default?
- Does the endpoint still accept conventional key exchange?
- Which authentication algorithms are being used?
- Which capabilities are available in my local cryptographic software?
- What actionable steps could improve this configuration?

Do not build another generic vulnerability scanner. Build a focused, technically rigorous cryptographic inspection utility with excellent usability.

### Project identity

- Name: `pqcheck`
- Author: Sarah Robin
- Organization: Neoground GmbH
- License: MIT
- Initial version: `1.0.0`
- Language: English
- Primary platform: Linux
- Implementation: Python 3, standard library only
- Project website: https://neoground.com
- Author website: https://sarah-robin.com
- Repository: Public GitHub repository under the Neoground organization

Suggested tagline:

**Inspect your infrastructure's post-quantum readiness. No cloud. No security theater.**

Alternative secondary tagline:

**Because cryptographic assumptions have an expiration date.**

The project should feel professional, elegant, slightly nerdy and distinctly authored by experienced infrastructure engineers. Avoid excessive corporate branding, generic marketing language and unnecessary complexity.

---

## 2. Context and motivation

On December 2, 2026, the NSA published an advisory urging operators of US National Security Systems to accelerate their transition to post-quantum cryptography.

Primary reference:

https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/

Related joint statement:

https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/

The announcements reference recent advances in cryptographic research by frontier AI companies, alongside established concerns about quantum computing.

This project must not claim that existing public-key cryptography has already been broken, that a cryptographically relevant quantum computer exists, or that migration to any particular algorithm guarantees absolute security.

The motivation is pragmatic:

Modern software already implements several post-quantum and hybrid cryptographic mechanisms. Many operators may benefit from them without realizing it. Others may believe they are protected when their actual negotiated connections remain classical.

pqcheck should make these properties visible.

The project accompanies two independently published articles:

- Sarah Robin: strategic analysis of cryptographic uncertainty and technological acceleration.
- Neoground: practical guidance on post-quantum infrastructure security.

Reserve an unobtrusive section in the README for both articles. Use clearly marked placeholders until their final URLs are available. Do not invent article URLs.

The repository itself must provide standalone value without requiring either article.

---

## 3. Engineering philosophy

Apply the following principles throughout the implementation:

1. Correctness over comprehensiveness.
2. Actual negotiation over version-based assumptions.
3. Explicit uncertainty over misleading conclusions.
4. Simple dependencies and straightforward deployment.
5. Clean, maintainable and extensible architecture.
6. Beautiful but functional terminal presentation.
7. No unnecessary network activity.
8. No telemetry, accounts, API services or cloud infrastructure.
9. No custom cryptographic implementations.
10. No security scores or misleading percentages.

Use native, established cryptographic clients to perform protocol negotiations. Python is responsible for orchestration, interpretation, reporting and usability.

The tool should remain small enough that an experienced developer can understand the entire codebase without extensive onboarding.

Avoid speculative abstractions, unnecessary design patterns, dependency injection frameworks, plugin-loading mechanisms and configuration frameworks.

Design for extensibility, but implement only what is needed.

---

## 4. Research requirements

Before implementing protocol probes, research and verify the current state of relevant cryptographic software as of December 2026.

Use authoritative primary sources, including:

- OpenSSH documentation: https://www.openssh.org/
- OpenSSH PQ guidance: https://www.openssh.org/pq.html
- OpenSSH release notes: https://www.openssh.org/releasenotes.html
- OpenSSH manual pages: https://man.openbsd.org/ssh
- OpenSSL documentation: https://docs.openssl.org/
- OpenSSL source and documentation: https://github.com/openssl/openssl
- IETF RFCs and current Internet-Drafts: https://datatracker.ietf.org/
- IANA TLS parameter registries: https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml
- NIST FIPS 203, 204 and 205
- Caddy documentation: https://caddyserver.com/docs/
- Cloudflare PQ documentation: https://developers.cloudflare.com/ssl/post-quantum-cryptography/

Research the following specifically:

- Current and historical hybrid TLS group identifiers.
- Current and historical OpenSSH post-quantum KEX identifiers.
- ML-KEM algorithm support and group naming.
- ML-DSA and hybrid signature support.
- OpenSSH host key and user key algorithm distinctions.
- OpenSSL `s_client` output differences across releases.
- OpenSSL `list` capability discovery and its availability across versions.
- STARTTLS protocol support in OpenSSL.
- Distribution package availability and version differences.
- Known output parsing complications.
- Differences between compiled-in support, configured availability and actual negotiation.

Verify commands against actual installed binaries where possible.

Do not blindly assume commands copied from online documentation work across all supported versions.

Record important findings in `docs/methodology.md`, including the sources and the date of verification.

The final implementation should use runtime capability detection wherever feasible, rather than hardcoded minimum versions alone.

---

## 5. Scope of version 1

### Required protocols

| Service | Protocol | Default port |
|---|---|---:|
| HTTPS | Direct TLS | 443 |
| SSH | SSHv2 | 22 |
| SMTP | STARTTLS | 25 |
| Submission | STARTTLS | 587 |
| Submissions / SMTPS | Implicit TLS | 465 |
| IMAP | STARTTLS | 143 |
| IMAPS | Implicit TLS | 993 |
| POP3 | STARTTLS | 110 |
| POP3S | Implicit TLS | 995 |
| Generic TLS | Direct TLS | User specified |

HTTPS and SSH are the primary focus. Email infrastructure is a first-class use case, not an afterthought.

Additional STARTTLS protocols such as LDAP, PostgreSQL, MySQL, XMPP, NNTP, FTP and Sieve may be supported through a generic interface when the local OpenSSL client supports them.

These additional protocols must not delay the core release.

### Local inspection

Provide a local mode that inspects:

- Operating system and architecture.
- Python version.
- OpenSSL executable and version.
- OpenSSH client executable and version.
- Supported TLS groups where discoverable.
- Supported SSH key exchange algorithms.
- Supported SSH key and signature algorithms where discoverable.
- Availability of relevant post-quantum capabilities.
- Missing dependencies and actionable installation guidance.

Do not require a locally running SSH server.

Do not inspect private keys, SSH agents, environment secrets or other sensitive material.

### Explicitly out of scope

- Hosted web scanner.
- Graphical user interface.
- Interactive full-screen TUI.
- General vulnerability assessment.
- Password cracking or authentication testing.
- Network range scanning.
- Automatic server configuration.
- Automatic key generation or rotation.
- TLS certificate issuance.
- Cryptographic benchmarking.
- Regulatory compliance certification.
- VPN or WireGuard assessment.
- Blockchain and cryptocurrency wallet scanning.
- Remote package inventory.
- Persistent databases.
- User accounts.
- Telemetry.
- Automatic software updates.
- Native Debian/RPM packages for v1.

---

## 6. User experience and CLI interface

The executable is called `pqcheck`.

Use Python's standard-library `argparse` or an equally lightweight standard-library approach.

The common use cases should be obvious and require minimal typing.

### Basic usage

```bash
# Check HTTPS
pqcheck example.com

# Explicit HTTPS endpoint
pqcheck https://example.com

# Check an SSH server
pqcheck example.com --ssh

# SSH URI with a custom port
pqcheck ssh://example.com:2222

# Check SSH directly by IP
pqcheck ssh://192.0.2.10:2222

# IPv6 endpoint
pqcheck 'ssh://[2001:db8::10]:2222'

# Check HTTPS and SSH
pqcheck example.com --https --ssh

# Check mail services
pqcheck mail.example.com --mail

# Inspect the local machine
pqcheck --local

# Inspect local capabilities and a remote server
pqcheck example.com --local
```

A bare hostname or IP defaults to HTTPS unless explicit service selectors are provided.

For URI targets, the scheme determines the service.

Explicit selectors replace the default HTTPS service rather than silently adding to it.

### Mail inspection

```bash
pqcheck mail.example.com --smtp
pqcheck mail.example.com --submission
pqcheck mail.example.com --smtps
pqcheck mail.example.com --imap
pqcheck mail.example.com --imaps
pqcheck mail.example.com --pop3
pqcheck mail.example.com --pop3s
pqcheck mail.example.com --mail

pqcheck smtp://mail.example.com:25
pqcheck submission://mail.example.com:587
pqcheck smtps://mail.example.com:465
pqcheck imap://mail.example.com:143
pqcheck imaps://mail.example.com:993
```

The `--mail` option checks the seven standard mail endpoints listed in the protocol table.

Do not assume that a website hostname is also a mail server.

For the initial release, inspect the explicitly specified mail hostname rather than implementing automatic MX discovery.

Explain this clearly in the help text and README.

### Custom ports and origin servers

```bash
pqcheck https://example.com:8443
pqcheck ssh://example.com:2222
pqcheck tls://example.com:9443

# Connect directly to an origin while retaining TLS identity
pqcheck https://example.com --connect 192.0.2.10

# Connect by IP with an explicitly supplied TLS identity
pqcheck https://192.0.2.10 --servername example.com
```

Support a convenient `--port` option for single-service invocations if it does not introduce ambiguity.

Reject ambiguous port overrides when multiple different services are selected.

The connection address, SNI value and certificate verification identity must be represented separately internally.

For HTTPS origin checks, retain the logical hostname for SNI and certificate verification while connecting to the supplied address.

Do not automatically discover or bypass CDN origin addresses.

### Multiple targets

```bash
pqcheck https://example.com ssh://server.example.com:2222

pqcheck --targets infrastructure.txt
```

The target file should contain one target per line, with blank lines and `#` comments supported.

Example:

```text
# Public websites
https://neoground.com
https://sarah-robin.com

# Infrastructure
ssh://server.example.com:2222
https://internal.example.com:8443

# Mail
submission://mail.example.com
imaps://mail.example.com
```

No YAML or third-party configuration parser is needed.

Allow repeated or combined positional targets and target files.

Deduplicate identical normalized endpoint definitions.

### Recommended options

```text
--local                 Inspect local cryptographic capabilities
--https                 Check HTTPS
--ssh                   Check SSH
--mail                  Check common mail endpoints
--smtp                  Check SMTP STARTTLS
--submission            Check message submission STARTTLS
--smtps                 Check implicit SMTP TLS
--imap                  Check IMAP STARTTLS
--imaps                 Check implicit IMAP TLS
--pop3                  Check POP3 STARTTLS
--pop3s                 Check implicit POP3 TLS

--port PORT             Override the port for a single service
--connect ADDRESS       Override the connection destination
--servername NAME       Override TLS SNI and verification identity
--targets FILE          Read additional targets from a file

--timeout SECONDS       Timeout per individual probe
--jobs N                Maximum concurrent probes
--quick                 Only inspect default negotiation
--deep                  Perform additional capability checks

--format human          Human-readable report (default)
--format plain          Plain text report
--format json           Structured JSON report
--json                  Alias for --format json

--color auto|always|never
--icons auto|unicode|ascii|nerd|none
--no-color
--no-icons
--no-progress

--verbose               Additional technical detail
--debug                 Sanitized probe commands and diagnostics

--require-pq-kex        Exit unsuccessfully if PQ KEX is not verified
--require-pq-auth       Require observed PQ server authentication
--require-pq-only       Require PQ KEX and tested classical rejection

--version
--help
```

These are interface requirements and recommendations, not an obligation to retain redundant flags that complicate the implementation.

Keep the final interface consistent and document all supported options.

The default mode should perform a meaningful readiness assessment, not an excessively deep algorithm enumeration.

`--quick` is useful for CI, quick inspections and large target lists.

`--deep` may perform additional individual algorithm, signature or protocol checks.

Do not make any option misleading about the guarantees it provides.

---

## 7. Cryptographic assessment model

This is the most important part of the project.

Separate the following properties:

### A. Transport confidentiality

Which key exchange mechanism established the session?

Examples:

- Classical ECDHE
- Classical finite-field Diffie-Hellman
- Hybrid ML-KEM and X25519
- Hybrid SNTRUP761 and X25519
- Other recognized post-quantum mechanisms
- Unknown or unrecognized algorithm

### B. Server authentication

Which algorithm authenticated the server during the handshake?

Examples:

- RSA
- ECDSA
- Ed25519
- ML-DSA
- Hybrid ML-DSA and Ed25519
- Unknown

For TLS, separately report:

- Negotiated handshake signature algorithm, where reliably observable.
- Leaf certificate public key algorithm.
- Leaf certificate issuer signature algorithm.
- Presented chain algorithms, where available.
- Certificate verification result.

These properties are related but not interchangeable.

A certificate with an ML-DSA public key does not necessarily establish a completely quantum-resistant trust chain.

For SSH, separately report:

- Negotiated host key algorithm.
- Observed host authentication algorithm.
- Host key trust or verification status.
- Server-advertised authentication capabilities, if available without credential authentication.

SSH user authentication must be reported as untested in remote anonymous scans.

### C. Algorithm availability

Distinguish:

- Default negotiation.
- Successful PQ-only negotiation.
- Successful classical-only negotiation.
- Explicitly rejected test algorithms.
- Local client limitations.
- Inconclusive probes.

### D. Cryptographic policy

Determine whether an endpoint:

- Negotiates PQ cryptography by default.
- Supports PQ cryptography when explicitly requested.
- Accepts tested classical algorithms.
- Rejects tested classical algorithms.
- Cannot be conclusively assessed.

Do not report universal policy enforcement from a finite set of handshake tests.

Use wording such as:

`Tested classical key exchange rejected`

rather than:

`All classical cryptography disabled`

unless the tool has sufficient evidence for that stronger claim.

### E. Trust and identity

Cryptographic negotiation and identity verification are separate properties.

A successful hybrid key exchange does not imply that the endpoint's identity is trustworthy.

Make this distinction visible in the output.

---

## 8. Result classifications

Define independent, machine-readable result states rather than a single security grade.

### Default key exchange

```text
hybrid_pq
pq
classical
unknown
not_tested
```

### PQ support

```text
supported
not_observed
local_unsupported
inconclusive
not_tested
```

### Classical fallback

```text
accepted
rejected_tested
inconclusive
not_tested
```

### Server authentication

```text
hybrid_pq
pq
classical
unknown
not_tested
```

### Trust

```text
verified
unverified
verification_failed
unknown
not_applicable
```

### Endpoint status

```text
success
partial
connection_refused
unreachable
dns_error
timeout
protocol_error
handshake_failed
missing_dependency
local_unsupported
not_tested
error
```

The exact internal enum names may be adjusted for clarity, but retain these semantic distinctions.

Unknown must never silently become classical.

A failed PQ handshake alone is insufficient evidence that a remote endpoint does not support PQ cryptography.

An unsuccessful classical handshake alone is insufficient evidence that the remote endpoint requires PQ cryptography.

Never confuse a network failure with algorithm rejection.

---

## 9. Algorithm registry

Create a centralized algorithm registry rather than distributing string comparisons throughout the codebase.

The registry should contain:

- Protocol.
- Algorithm identifier.
- Known aliases.
- Classification.
- Standardization status.
- Human-readable name.
- Relevant source references.

Initial SSH KEX candidates to verify:

```text
mlkem768x25519-sha256
sntrup761x25519-sha512
sntrup761x25519-sha512@openssh.com
```

Initial SSH hybrid signature candidates to verify:

```text
ssh-mldsa44-ed25519
ssh-mldsa44-ed25519@openssh.com
```

Treat historical experimental algorithms as distinct from standardized or production-supported identifiers.

Verify current aliases, certificate variants and signature behavior against OpenSSH documentation.

Initial TLS group candidates to investigate:

```text
X25519MLKEM768
SecP256r1MLKEM768
SecP384r1MLKEM1024
X25519Kyber768Draft00
MLKEM512
MLKEM768
MLKEM1024
```

These are research candidates, not an assertion that every group is standardized, implemented or available in every OpenSSL release.

Classify obsolete draft algorithms separately from current standardized mechanisms.

Report recognized but obsolete experimental mechanisms as such.

Do not use simplistic substring heuristics such as treating any algorithm containing `kem` as quantum-resistant.

Unrecognized algorithms must be displayed verbatim and classified as unknown.

Adding a new algorithm should require a localized registry change rather than modifying every probe.

---

## 10. TLS probing

Use the native `openssl` executable.

Do not use Python's built-in `ssl` module as the primary mechanism, because it may not expose sufficient information about available and negotiated PQ groups.

The OpenSSL backend should support:

- HTTPS.
- Generic direct TLS.
- Implicit mail TLS.
- STARTTLS protocols.
- SNI.
- IPv4 and IPv6.
- Custom ports.
- Explicit connection addresses.
- Local certificate inspection.

### Default negotiation

Perform a normal TLS handshake using the local OpenSSL client's default supported protocol versions and groups.

Illustrative command:

```bash
openssl s_client \
    -connect example.com:443 \
    -servername example.com \
    -brief
```

The exact invocation must be tested and adapted to ensure complete diagnostics and reliable termination.

Inspect:

- Negotiated TLS version.
- Cipher suite.
- Negotiated key exchange group.
- Peer signature type.
- Peer signing digest, when relevant.
- Certificate verification information.
- Presented certificates, when requested.

Do not force TLS 1.3 for the default probe. Otherwise the tool may misrepresent the actual default behavior.

### PQ-only capability probe

When supported by the local client, attempt TLS 1.3 with a restricted set of recognized PQ or hybrid groups.

Illustrative example:

```bash
openssl s_client \
    -connect example.com:443 \
    -servername example.com \
    -tls1_3 \
    -groups X25519MLKEM768
```

Build the offered group list from locally supported and recognized algorithms.

Where useful, try individual groups in deep mode.

A successful negotiation establishes support for the observed group.

### Classical-only capability probe

Perform a controlled TLS 1.3 handshake with recognized classical groups supported by the local client.

For example:

```text
X25519
P-256
P-384
```

Offer an appropriate verified list rather than just one group.

Classify successful negotiation as classical fallback accepted.

Only classify tested classical rejection when protocol-level evidence supports it.

A timeout, unexpected disconnect or certificate verification error must not be interpreted as algorithm enforcement.

In deep mode, separately test TLS 1.2 compatibility where supported. Acceptance of TLS 1.2 must not be overlooked when discussing PQ-only transport policy.

### TLS version reporting

Report the negotiated TLS version.

In deep mode, explicitly test relevant TLS versions supported by the local client.

Do not initiate SSLv2, SSLv3 or obsolete insecure protocols by default.

This is a PQ readiness tool, not a legacy cipher enumeration scanner.

### Certificate inspection

Use `openssl x509` and other native inspection facilities to extract relevant public certificate metadata.

Report:

- Subject or common name.
- Relevant SANs where practical.
- Leaf public key algorithm.
- Key size where meaningful.
- Issuer signature algorithm.
- Issuer.
- Expiration date.
- Verification status.

Never confuse the TLS cipher suite with the key exchange algorithm.

TLS 1.3 cipher suite names generally describe symmetric encryption and hashing, not the negotiated KEX group.

Do not classify `TLS_AES_256_GCM_SHA384` as proof of PQ confidentiality.

Do not persist downloaded certificates unless the user explicitly requests an export in a future version.

### Certificate trust

Use platform trust facilities where available.

Use hostname or IP verification as appropriate.

Allow inspection of cryptographic negotiation even when certificate validation fails, but display the failed verification clearly.

A failed certificate verification must not hide an otherwise useful negotiation result.

Do not silently treat an unverified endpoint as secure.

### Compatibility

Investigate differences between OpenSSL versions, including:

- `Server Temp Key` output.
- `Peer Temp Key` output.
- `Negotiated TLS1.3 group` output.
- Brief versus full diagnostic modes.
- Provider-dependent algorithm availability.
- Different error strings.
- LibreSSL or other compatible executable behavior.

If an installed TLS client cannot expose the negotiated group reliably, report the limitation.

Do not fabricate a result.

---

## 11. SSH probing

Use the native OpenSSH client.

### Local capabilities

Investigate and use appropriate queries:

```bash
ssh -V
ssh -Q kex
ssh -Q key
ssh -Q sig
```

Distinguish compiled-in support from effective defaults.

Where relevant, inspect effective client configuration using `ssh -G` with controlled options.

Do not load the user's actual SSH configuration when it could trigger unexpected connections or commands.

### Remote negotiation

Perform an SSH connection sufficient to observe:

- Remote SSH protocol or software banner, where available.
- Negotiated KEX algorithm.
- Negotiated host key algorithm.
- Relevant symmetric algorithms, optionally.
- Advertised server algorithm lists, where reliably available.

Stop at or before authentication wherever feasible with standard OpenSSH.

The expected failure of an unauthenticated connection is not a failed cryptographic probe when the necessary handshake evidence has already been collected.

Use verbose SSH diagnostics and structured parsing.

### Mandatory SSH safety

The probe must never attempt authentication with the user's actual credentials.

Do not:

- Load private keys.
- Use an SSH agent.
- Request passwords.
- Attempt keyboard-interactive authentication.
- Use GSSAPI credentials.
- Forward credentials.
- Execute remote commands.
- Open interactive shells.
- Modify persistent `known_hosts` files.
- Modify SSH configuration.
- Follow unexpected ProxyJump or ProxyCommand instructions.

Disable relevant authentication mechanisms explicitly.

Use a neutral synthetic username when necessary.

A protocol-level `none` authentication request may be unavoidable with the native SSH client. Document this accurately.

Such probes may produce ordinary SSH server log entries. Mention this in the README.

Use isolated SSH configuration and temporary or nonpersistent host key handling.

Where host trust is not independently established, report the observed host authentication algorithm but mark the server identity unverified.

Prevent accidental connections through user-defined SSH aliases, proxy commands, multiplexed connections or agent integrations.

Research and test the exact safe invocation rather than assuming a short list of flags is sufficient.

### PQ-only and classical-only SSH probes

Use explicit `KexAlgorithms` restrictions derived from the local algorithm registry and capabilities.

Illustrative PQ list:

```text
mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com
```

Use supported modern classical algorithms for the corresponding fallback probe.

Do not enable deprecated or weak algorithms simply to obtain a result.

Differentiate:

- Successful negotiation followed by expected authentication failure.
- No matching key exchange algorithm.
- No matching host key algorithm.
- Connection timeout.
- Host key verification failure.
- Other protocol failures.

### SSH host authentication

Inspect the actually negotiated host key algorithm.

In deep mode, where appropriate, test recognized PQ host key algorithm support independently from KEX support.

Do not assume that supporting hybrid KEX implies support for PQ host keys.

Do not infer user authentication readiness from the server's host key.

In the report, explain that Ed25519 remains a conventional signature algorithm even when the session uses quantum-resistant hybrid key exchange.

### Custom endpoints

Support:

- DNS hostnames.
- IPv4 addresses.
- IPv6 addresses.
- Custom ports.
- Standard SSH URI syntax.

No username should be required from the user.

Do not support remote command arguments.

---

## 12. Mail and STARTTLS

Mail infrastructure deserves useful, protocol-specific diagnostics.

Support the distinction between:

- SMTP server-to-server transport on port 25.
- Client message submission on port 587.
- Implicit TLS submission on port 465.
- IMAP STARTTLS on port 143.
- Implicit IMAP TLS on port 993.
- POP3 STARTTLS on port 110.
- Implicit POP3 TLS on port 995.

Use OpenSSL's native `-starttls` functionality where appropriate.

Examples:

```bash
openssl s_client \
    -connect mail.example.com:25 \
    -servername mail.example.com \
    -starttls smtp
```

```bash
openssl s_client \
    -connect mail.example.com:993 \
    -servername mail.example.com
```

Investigate reliable ways to determine whether STARTTLS is advertised and accepted.

Where useful and maintainable, collect minimal pre-TLS capability information:

- SMTP EHLO capabilities.
- IMAP CAPABILITY.
- POP3 CAPA.

Never authenticate.

Never submit email.

Never issue commands that modify mailboxes.

If additional raw socket capability checks are implemented, enforce strict read limits, timeouts and protocol-specific state handling.

The cryptographic handshake remains the primary result.

Report closed ports and services that are not enabled without treating them as cryptographic vulnerabilities.

Distinguish:

- Service unavailable.
- TLS or STARTTLS unavailable.
- TLS available but conventional KEX.
- TLS with hybrid PQ KEX.
- Certificate or trust problems.
- Local probing limitations.

Do not imply that checking one mail server establishes end-to-end post-quantum confidentiality for email delivery.

SMTP transport encryption is hop-by-hop, and remote mail systems may use different policies.

MTA-STS, DANE, DNSSEC, message encryption and broader mail security are outside the core assessment.

Mention these limitations in context.

---

## 13. Terminal design

The CLI should be visually excellent.

Aim for the polished usability of modern Linux tools, not an enterprise reporting dashboard.

Design for:

- Fast readability.
- Clear hierarchy.
- Aligned columns.
- Useful whitespace.
- Semantic colors.
- Compact results for multiple endpoints.
- Detailed results when requested.
- Responsive progress feedback.
- Copyable diagnostics.

Do not implement an interactive full-screen TUI.

Do not depend on Rich, Textual, Click, Typer, Colorama or other external Python packages.

Standard-library implementation with a small internal ANSI formatting helper is sufficient.

### Header

Use a restrained header such as:

```text
pqcheck v1.0.0
Post-Quantum Infrastructure Readiness
by Sarah Robin / Neoground
```

A tasteful ASCII wordmark is optional, but avoid banners consuming half the terminal.

The default experience should feel like a practical engineering tool.

### Color semantics

Use colors consistently:

- Green: positively verified property.
- Amber/yellow: classical algorithms, caveats, incomplete coverage.
- Red: actual errors, failed verification or failed explicit requirements.
- Cyan/blue: informational headings, endpoints and progress.
- Dim/gray: metadata and secondary details.

Do not color every piece of text.

Never communicate critical information through color alone.

Support terminals with dark and light backgrounds.

Avoid hardcoded background colors.

### Icons

Support:

```text
--icons auto
--icons unicode
--icons ascii
--icons nerd
--icons none
```

Default to broadly compatible Unicode icons on suitable UTF-8 terminals.

Examples:

```text
✓ Verified
! Attention
? Unknown
× Failed
→ Recommendation
```

Provide ASCII fallbacks:

```text
[OK]
[!]
[?]
[FAIL]
->
```

Nerd Font support is an optional presentation enhancement.

Use a small, centralized icon mapping.

Do not assume a Nerd Font is installed based merely on the terminal environment.

Explicit `--icons nerd` should enable it.

Avoid emojis whose rendered widths vary widely between terminal emulators.

### Terminal width

Use `shutil.get_terminal_size()` with sensible fallbacks.

Support:

- Narrow terminals around 60 columns.
- Typical 80-column terminals.
- Wide developer terminals.
- Redirected output.

When space is limited, switch to stacked key-value output instead of truncating critical algorithm identifiers.

Account for ANSI escape sequences when calculating widths.

Use conservative Unicode width handling and test Nerd Font alignment.

No external `wcwidth` dependency is required.

### Progress

Provide useful progress feedback while probes run:

```text
Inspecting 4 endpoints · 12 probes

✓ HTTPS       example.com:443
⠋ SSH         example.com:22
✓ Submission  mail.example.com:587
· IMAPS       mail.example.com:993

[████████████░░░░░░░░] 8/12 probes
```

This is illustrative, not a required exact design.

Prefer a single-line progress indicator or a small number of transient status lines.

Do not emit continuous noisy log messages.

Use deterministic final output ordered by the original target list, regardless of parallel completion order.

Disable animation when stdout or stderr is not an appropriate TTY.

Progress must never contaminate JSON output.

Handle Ctrl+C gracefully, restore terminal state and terminate outstanding child processes.

### Human-readable output

Illustrative report:

```text
pqcheck v1.0.0
Post-Quantum Infrastructure Readiness

Local environment
  OpenSSL       3.5.x
  OpenSSH       10.6
  PQ TLS        Supported
  PQ SSH        Supported

HTTPS ─ example.com:443

  Transport       TLS 1.3
  Key exchange    X25519MLKEM768
  Confidentiality Hybrid post-quantum
  PQ support      Supported
  Classical KEX   Accepted
  Authentication  ECDSA P-256
  Certificate     Verified

  ✓ Hybrid PQ key exchange negotiated by default.
  ! Conventional server authentication remains in use.
  → Retain hybrid KEX. Plan future certificate migration.

SSH ─ server.example.com:2222

  Key exchange    mlkem768x25519-sha256
  Confidentiality Hybrid post-quantum
  PQ support      Supported
  Classical KEX   Rejected (tested algorithms)
  Host key        ssh-ed25519
  Host identity   Unverified
  User auth       Not tested

  ✓ Hybrid PQ key exchange negotiated.
  ! Host authentication remains classical.
  → Consider hybrid host and user keys when supported.

Summary

  Endpoints inspected          2
  Default PQ key exchange      2
  PQ server authentication     0
  Classical fallback accepted  1
  Inconclusive endpoints       0

Transport confidentiality and authentication are
independent security properties.
```

Use a compact overview for large inventories and provide expanded details through normal or verbose output.

Avoid security scores, letter grades and progress bars suggesting a percentage of overall quantum safety.

The summary should count observed properties.

### Output conventions

Respect:

- `NO_COLOR`.
- `TERM=dumb`.
- Non-TTY streams.
- Explicit color and icon overrides.
- Machine-readable modes.

JSON must contain no ANSI escapes, decorative symbols, headers or progress output.

Diagnostic messages and progress should use stderr where appropriate.

---

## 14. Contextual recommendations

Provide a small rule-based recommendation system.

The recommendations must derive from observed evidence rather than generic security advice appended to every endpoint.

Centralize recommendation rules so that they can be independently tested.

Example findings and recommendations:

| Finding | Recommendation |
|---|---|
| Local OpenSSL lacks PQ groups | Upgrade the local probing environment before drawing conclusions about the server |
| TLS 1.3 negotiates conventional KEX, but explicit PQ probe succeeds | Review server and client group preferences |
| Hybrid PQ KEX is negotiated normally | No immediate KEX configuration change indicated by this probe |
| PQ KEX supported, classical fallback accepted | Consider restricting fallback for controlled internal services; retain compatibility for public services where necessary |
| SSH hybrid KEX with Ed25519 host authentication | Plan a separate host authentication migration |
| SSH lacks hybrid KEX despite local support | Review server version and configured KexAlgorithms |
| PQ SSH signature support unavailable locally | Upgrade the client before assessing server signature capabilities |
| Classical certificate used with hybrid TLS KEX | Transport confidentiality benefits from hybrid KEX; certificate authentication remains a separate migration concern |
| Certificate verification fails | Resolve trust or hostname problems independently of PQ support |
| SMTP port 25 lacks STARTTLS | Investigate transport TLS availability and relevant mail policy |
| Mail service port is closed | Report service unavailable; do not assume misconfiguration |
| Direct CDN endpoint negotiated PQ | Remember that CDN-to-origin transport is a separate connection |
| Unknown group | Update algorithm registry or investigate the unrecognized identifier |

Provide software-specific recommendations only when the relevant software is actually known or the advice is explicitly conditional.

For example:

- OpenSSH guidance may mention `KexAlgorithms`, `HostKeyAlgorithms` and host key migration.
- TLS guidance may reference current OpenSSL, Go, Caddy or Nginx capabilities.
- Mail guidance may recommend checking the TLS library used by Postfix, Dovecot or the installed mail server.

Do not assume the server runs Caddy, Nginx, Postfix or Dovecot.

Do not recommend blindly disabling all conventional authentication.

Do not suggest configuration commands that could lock users out without explaining compatibility testing.

Keep recommendations concise. Deduplicate repeated advice across multiple endpoints.

---

## 15. Internal architecture

Use a conventional Python package layout.

Suggested structure:

```text
pqcheck/
├── AGENTS.md
├── README.md
├── LICENSE
├── CHANGELOG.md
├── CONTRIBUTING.md
├── SECURITY.md
├── pyproject.toml
├── .gitignore
├── src/
│   └── pqcheck/
│       ├── __init__.py
│       ├── __main__.py
│       ├── cli.py
│       ├── models.py
│       ├── targets.py
│       ├── algorithms.py
│       ├── capabilities.py
│       ├── runner.py
│       ├── engine.py
│       ├── assessment.py
│       ├── recommendations.py
│       ├── probes/
│       │   ├── __init__.py
│       │   ├── tls.py
│       │   ├── ssh.py
│       │   └── mail.py
│       └── output/
│           ├── __init__.py
│           ├── terminal.py
│           ├── plain.py
│           └── json_report.py
├── tests/
│   ├── fixtures/
│   ├── test_targets.py
│   ├── test_algorithms.py
│   ├── test_tls.py
│   ├── test_ssh.py
│   ├── test_assessment.py
│   ├── test_recommendations.py
│   ├── test_runner.py
│   └── test_output.py
├── docs/
│   ├── methodology.md
│   └── architecture.md
├── examples/
│   ├── infrastructure.txt
│   └── example-report.json
├── scripts/
│   └── build.py
└── .github/
    └── workflows/
        └── ci.yml
```

This layout is a suggested starting point.

Combine modules where separation would create unnecessary files containing only trivial code.

The important separation is between:

1. Target normalization.
2. Local capability detection.
3. Safe subprocess execution.
4. Protocol-specific probing.
5. Algorithm classification.
6. Assessment and recommendations.
7. Output rendering.
8. CLI orchestration.

The core data flow should be:

```text
CLI arguments
    |
Normalized targets
    |
Local capability discovery
    |
Probe execution
    |
Structured observations
    |
Cryptographic assessment
    |
Contextual recommendations
    |
Human / plain / JSON output
```

Probe modules must not print directly to the terminal.

Output modules must not perform network operations.

Assessment functions should be independently testable and preferably pure.

Use dataclasses, enums and type annotations where useful.

Prefer composition and straightforward functions over deep class hierarchies.

No global mutable configuration state.

---

## 16. Data models

Define explicit structured types.

Suggested models:

```text
Target
    service
    hostname
    address_override
    port
    tls_servername
    verification_identity

LocalCapabilities
    python_version
    openssl_version
    openssh_version
    openssl_path
    openssh_path
    tls_groups
    ssh_kex_algorithms
    ssh_signature_algorithms
    limitations

ProbeResult
    target
    probe_type
    status
    elapsed_ms
    protocol_version
    negotiated_kex
    negotiated_signature
    certificate_metadata
    verification_result
    diagnostic_reason

EndpointAssessment
    target
    default_kex_classification
    pq_support
    classical_fallback
    server_authentication
    identity_verification
    observations
    recommendations
    limitations

Report
    schema_version
    tool_version
    timestamp
    local_capabilities
    endpoints
    summary
```

These are conceptual models, not mandatory field-for-field definitions.

Use explicit null values or enumerated states rather than empty strings to represent unavailable observations.

Ensure serialization does not leak internal subprocess objects or raw logs.

Maintain a versioned JSON schema.

Store timestamps in UTC using an unambiguous ISO 8601 representation.

Include measured durations where useful.

---

## 17. JSON output and automation

JSON output is a first-class feature.

It should be suitable for:

- Ansible tasks.
- CI pipelines.
- Infrastructure inventory.
- Monitoring integrations.
- Custom reporting.
- Comparison of infrastructure changes.

Example structure:

```json
{
  "schema_version": 1,
  "tool_version": "1.0.0",
  "generated_at": "2026-12-03T19:00:00Z",
  "local": {
    "openssl_version": "3.5.x",
    "openssh_version": "10.6"
  },
  "endpoints": [
    {
      "service": "https",
      "host": "example.com",
      "port": 443,
      "status": "success",
      "transport": {
        "protocol": "TLSv1.3",
        "kex_algorithm": "X25519MLKEM768",
        "kex_classification": "hybrid_pq",
        "pq_support": "supported",
        "classical_fallback": "accepted"
      },
      "authentication": {
        "classification": "classical",
        "algorithm": "ECDSA",
        "verification": "verified"
      },
      "recommendations": [
        {
          "code": "CLASSICAL_AUTHENTICATION",
          "message": "Plan a separate authentication migration."
        }
      ]
    }
  ],
  "summary": {
    "endpoints": 1,
    "default_pq_kex": 1,
    "pq_server_authentication": 0,
    "classical_fallback_accepted": 1,
    "inconclusive": 0
  }
}
```

The example is illustrative.

Document the actual schema in the repository.

Use stable identifiers for findings and recommendations.

Ensure `--json` produces valid JSON even when some targets fail or local dependencies are missing.

Do not output raw OpenSSL transcripts, session tickets or SSH diagnostics in JSON by default.

### Exit codes

Use predictable exit codes, for example:

```text
0    Inspection completed; requested requirements satisfied
1    Explicit cryptographic requirement not satisfied
2    Invalid invocation or configuration
3    Inspection incomplete due to operational errors
130  Interrupted by user
```

A classical result alone should not cause an unsuccessful exit unless an explicit requirement was specified.

Document how multiple endpoint results are aggregated.

Define how unavailable services in a `--mail` group affect the result, distinguishing optional service absence from failure to inspect explicitly requested endpoints.

Unknown or inconclusive results must not satisfy `--require-pq-kex`.

`--require-pq-auth` must be documented as a requirement for observed server authentication, not a guarantee of complete PQ identity trust or user authentication.

`--require-pq-only` must specify the finite tested policy, not imply exhaustive enforcement.

---

## 18. Subprocess execution and security

All native commands must be invoked using argument arrays.

Never use:

```python
shell=True
```

Do not construct shell command strings from target input.

Use controlled subprocess environments where appropriate.

Set a deterministic locale such as `LC_ALL=C` for parsing command output.

Validate:

- Hostnames.
- IP addresses.
- Ports.
- URI schemes.
- SNI values.
- Numeric options.
- Target-file contents.

Reject control characters, unexpected credentials, malformed input and option-injection attempts.

Support internationalized domain names through appropriate IDNA normalization.

Correctly format IPv6 connection arguments.

Protect against subprocesses interpreting a hostname beginning with `-` as an option.

Do not pass arbitrary user-provided arguments directly to OpenSSL or OpenSSH.

### Timeouts and output limits

Every subprocess must have a bounded lifetime.

Suggested default timeout: 8 seconds per probe, configurable.

Use a practical default concurrency limit, such as 4 workers.

Cap excessively high concurrency settings.

Bound captured diagnostic output and raw socket reads.

Terminate and reap timed-out child processes.

Ensure SSH and OpenSSL do not wait indefinitely for input.

Explicitly test behavior when subprocess stdin is closed, including OpenSSL modes that otherwise remain active after handshake completion.

Do not discard handshake evidence merely because the client did not exit immediately.

### Diagnostic hygiene

OpenSSL diagnostics may contain sensitive session material.

Do not persist or casually display:

- Session secrets.
- Resumption PSKs.
- Session tickets.
- Private keys.
- Authentication material.
- Credential-bearing URIs.
- Sensitive environment variables.

Prefer brief diagnostic modes and extract only the necessary fields.

Apply redaction before any verbose or debug output.

Remote banners and certificate fields are untrusted data.

Strip or escape ANSI sequences and control characters from remote-supplied content before rendering.

This includes certificate subjects, SSH banners and protocol greetings.

### Operational boundaries

Only inspect user-supplied targets.

No automatic network discovery.

No CIDR range scanning.

No brute-force probing.

No authentication attempts using real credentials.

No persistent filesystem modifications outside ordinary application execution.

No telemetry or third-party reporting.

The README should ask users to inspect systems they own or are authorized to assess.

---

## 19. Concurrency and performance

Use `concurrent.futures.ThreadPoolExecutor` or a similarly straightforward approach.

The workload is predominantly waiting for network connections and native subprocesses.

Do not introduce a complex asynchronous framework without a demonstrated need.

Perform local capability discovery once per invocation.

Reuse its results for all endpoints.

Avoid redundant handshakes when a previous observation is sufficient for the required assessment.

Recommended default probe sequence:

1. Establish normal endpoint negotiation.
2. Inspect relevant default algorithms.
3. Test PQ support if needed and locally possible.
4. Test conventional fallback where meaningful.
5. Collect or parse authentication information.
6. Evaluate findings.

If the endpoint is unreachable, do not blindly repeat every possible handshake variant.

Deep mode may add further probes, but remain bounded and transparent.

Maintain progress counters based on scheduled or completed work.

Do not invent progress percentages for indeterminate operations.

The normal inspection of a healthy HTTPS or SSH endpoint should complete quickly under typical network conditions.

Do not claim benchmark numbers unless measured.

---

## 20. Compatibility and dependencies

### Python

Target Python 3.10 or newer unless research establishes a compelling reason for a higher minimum.

Keep runtime dependencies limited to the Python standard library.

No mandatory virtual environment.

No mandatory pip installation.

### Native executables

- `openssl` for TLS inspection.
- `ssh` for SSH inspection.

Dependencies should be protocol-specific.

An HTTPS-only invocation must still work when OpenSSH is unavailable.

An SSH-only invocation must still work when OpenSSL is unavailable.

Local mode should report whichever capabilities are available.

Older native clients should provide useful partial results where possible.

### Distribution support

Document commands for:

**Debian / Ubuntu**

```bash
sudo apt install python3 openssl openssh-client
```

**Fedora / RHEL-compatible distributions**

```bash
sudo dnf install python3 openssl openssh-clients
```

**Arch Linux**

```bash
sudo pacman -S --needed python openssl openssh
```

**openSUSE**

Research and verify the appropriate package names.

**Alpine Linux**

Research and verify the appropriate package names and compatibility limitations.

The package installation commands do not guarantee that the distribution supplies the latest PQ-capable clients.

Explain this explicitly.

Document expected limitations on older stable distributions.

Do not recommend adding untrusted package repositories or replacing system OpenSSL libraries.

### Additional platforms

macOS, WSL and BSD systems may work if suitable native clients are available.

Treat these as best-effort compatibility unless tested.

Do not claim official Windows-native support for v1.

---

## 21. Distribution and build system

The tool must be easy to use without installing a Python development environment.

Provide:

1. Normal source repository execution.
2. A conventional Python package with a console-script entry point.
3. A standalone executable release artifact containing the project modules.

Use `pyproject.toml` for package metadata and entry-point configuration.

Example entry point:

```toml
[project.scripts]
pqcheck = "pqcheck.cli:main"
```

For the standalone executable, prefer Python's standard-library `zipapp` mechanism if suitable.

The artifact should be executable on a modern Linux machine with Python installed.

Example:

```bash
chmod +x pqcheck
./pqcheck --local
```

Provide a deterministic build script using the standard library where possible.

Suggested output:

```text
dist/
├── pqcheck
├── pqcheck-1.0.0.tar.gz
└── SHA256SUMS
```

A source tarball is optional if GitHub's automatic source archives are sufficient.

The standalone artifact is the primary v1 deliverable.

Do not claim that it bundles OpenSSL, OpenSSH or Python itself.

Document prerequisites clearly.

### Future packaging

Structure the project so that later releases can add:

- `.deb` packages.
- `.rpm` packages.
- Arch package definitions.
- PyPI distribution.
- Distribution package repositories.
- Forgejo CI builds.
- Additional release signing.

Do not implement those packaging systems in v1.

Avoid filesystem assumptions that would complicate distribution packaging.

Use a single authoritative version source or an explicitly verified synchronization mechanism.

---

## 22. Testing strategy

Tests are essential because parsing native cryptographic client output is inherently fragile.

Use the standard-library `unittest` framework unless another approach is clearly justified.

No mandatory external test dependencies.

### Unit tests

Cover:

- Bare hostname parsing.
- IPv4 and IPv6 targets.
- Bracketed IPv6 URIs.
- Custom ports.
- Explicit service schemes.
- Target-list files.
- SNI and connection overrides.
- Invalid input.
- Option injection attempts.
- Duplicate targets.
- Algorithm aliases.
- Unknown algorithms.
- Experimental algorithms.
- Classification logic.
- Recommendation generation.
- JSON serialization.
- Exit-code decisions.
- ANSI and control-character sanitization.
- Narrow terminal output.

### Parser fixtures

Maintain realistic fixtures for multiple OpenSSL and OpenSSH versions.

Include:

- TLS 1.3 hybrid PQ handshake.
- TLS 1.3 classical handshake.
- TLS 1.2 handshake.
- PQ group unsupported locally.
- No shared TLS group.
- Certificate verification failure.
- Missing negotiated-group information.
- Truncated OpenSSL output.
- STARTTLS unavailable.
- Connection refused.
- SSH ML-KEM hybrid negotiation.
- SSH SNTRUP hybrid negotiation.
- Conventional SSH key exchange.
- Hybrid SSH host authentication.
- Conventional SSH host authentication.
- SSH authentication denied after successful negotiation.
- SSH no matching KEX.
- SSH no matching host key algorithm.
- SSH timeout.
- Unrecognized algorithm identifiers.

Sanitize fixtures to remove session secrets and sensitive certificate or infrastructure information.

Clearly distinguish fixtures derived from actual command output from synthetic test fixtures.

### Integration tests

Where feasible, test against locally controlled endpoints:

- OpenSSL TLS test server.
- Temporary self-signed certificate.
- Classical-only TLS group configuration.
- Hybrid PQ TLS configuration when supported.
- Ephemeral SSH test server when available.
- Controlled mock STARTTLS endpoint.

Skip integration tests cleanly when required capabilities or binaries are unavailable.

Tests must not depend on arbitrary public servers being reachable.

Do not scan third-party infrastructure as part of CI.

Use temporary directories and unprivileged ports.

Ensure cleanup after every test.

### Critical acceptance scenarios

Explicitly verify that:

1. A successful SSH negotiation followed by authentication denial is interpreted correctly.
2. A local client without ML-KEM support does not cause a remote server to be labeled insecure.
3. A hybrid KEX with a classical certificate is reported as hybrid confidentiality and classical authentication.
4. Certificate verification failure does not become a key exchange failure.
5. A timeout does not become proof of PQ enforcement.
6. JSON output remains parseable with failed probes.
7. The tool does not read or offer existing SSH identities.
8. The tool does not modify the user's known_hosts file.
9. A custom origin address retains the intended SNI and verification identity.
10. Unrecognized algorithms remain unknown.

---

## 23. Continuous integration

Provide a minimal GitHub Actions workflow.

Suggested matrix:

- Multiple supported Python versions.
- Ubuntu-based runners.
- Standard-library unit tests.
- Package or standalone artifact build.
- Standalone executable smoke test.
- JSON output validation.

Where useful, add containerized checks against:

- Debian Stable.
- Ubuntu LTS.
- Fedora.
- Arch Linux.

Do not make the CI pipeline unnecessarily expensive or complicated.

Test native client variations where practical.

Keep build and test commands usable outside GitHub Actions, so that later Forgejo integration remains straightforward.

The CI workflow should call documented repository commands rather than embedding all implementation details in YAML.

---

## 24. README requirements

The README is a primary product deliverable.

It should be visually appealing, concise and technically credible.

Suggested structure:

1. Project title and tagline.
2. Small set of useful badges.
3. Terminal screenshot or representative output.
4. Brief explanation of the problem.
5. Installation and requirements.
6. Quick start.
7. Common examples.
8. Supported protocols.
9. How to interpret the results.
10. Local client limitations.
11. Automation and JSON usage.
12. Technical methodology.
13. Building from source.
14. Project motivation and related articles.
15. Contributing.
16. License.

### Opening copy

Suggested tone:

> Post-quantum cryptography is no longer merely a research topic. Modern SSH and TLS implementations already support hybrid cryptographic mechanisms, but knowing that your software supports them is not the same as knowing that your connections actually use them.
>
> pqcheck makes those properties visible.
>
> Inspect your web servers, SSH endpoints and mail infrastructure directly from your terminal. No cloud services, no Python runtime dependencies beyond the standard library, and no mysterious security scores.

Rewrite naturally if necessary.

Avoid generic AI-generated README language.

### Badges

Use a restrained selection:

- License.
- Python compatibility.
- CI status.
- Release version, if meaningful.

Do not use excessive decorative badges.

### Screenshots

Create a representative terminal screenshot or an accurate captured terminal transcript.

Prefer actual output from the implemented tool.

If producing screenshots from demonstration fixtures, label them as examples.

Do not fabricate successful production scans.

An optional SVG terminal preview is acceptable if generated from genuine program output.

Do not spend excessive development time on artwork.

### Installation

Provide a simple release-based workflow:

```bash
# Download the executable from the GitHub Releases page
chmod +x pqcheck
./pqcheck --local
./pqcheck example.com
```

Once the actual repository and asset URLs are known, provide verified download commands.

Do not invent URLs.

Avoid recommending unverified `curl | sh` installation.

Include optional installation to `~/.local/bin`.

### Technical explanation

The README must explain:

- Key exchange versus authentication.
- Hybrid cryptography.
- Default negotiation versus explicit capability probes.
- Classical fallback testing.
- Local client limitations.
- Certificate trust.
- Why this is not a complete security audit.
- Why public-facing compatibility and controlled internal enforcement differ.

### Examples

Include practical scenarios:

- Checking a Caddy web server.
- Checking a Cloudflare-proxied website.
- Checking a known origin separately.
- Checking SSH on a custom port.
- Checking an SSH endpoint by IP.
- Checking a mail server.
- Running a CI requirement.
- Checking an infrastructure inventory.

Keep all examples accurate.

Use reserved documentation addresses where appropriate.

---

## 25. Documentation and maintainability

### `docs/methodology.md`

Document:

- Probe sequence.
- Native command invocations.
- Algorithm identifiers and references.
- Classification logic.
- Authentication limitations.
- Certificate trust limitations.
- Local client dependency.
- Known parsing constraints.
- Difference between tested rejection and exhaustive policy enforcement.
- Known protocol-specific limitations.

Include source URLs and verification dates.

### `docs/architecture.md`

Provide a concise explanation of:

- Package structure.
- Core data flow.
- How to add a new protocol probe.
- How to add an algorithm.
- How to add a recommendation.
- How to add an output format.

A new contributor should be able to identify the relevant extension points quickly.

### `CONTRIBUTING.md`

Document:

- Running tests.
- Formatting conventions.
- Adding parser fixtures.
- Algorithm registry changes.
- Expectations for cryptographic claims.
- Contribution process.

### `SECURITY.md`

Describe a responsible vulnerability reporting process.

Do not invent a security email address.

Use a verified project contact or the repository's private vulnerability reporting facility, if enabled.

Clearly state that this is a diagnostic tool, not a cryptographic implementation.

### Code quality

Use:

- Meaningful names.
- Type hints.
- Small focused functions.
- Clear error handling.
- Helpful docstrings for public interfaces.
- Comments explaining non-obvious protocol behavior.
- Consistent formatting.

Avoid comments that merely repeat what the code does.

Prioritize readable code over clever implementation tricks.

---

## 26. Release acceptance criteria

Version 1 is ready when:

- The standalone executable builds successfully.
- It runs on a typical modern Linux host with documented dependencies.
- HTTPS inspection works.
- SSH inspection works, including IP addresses and custom ports.
- SMTP, IMAP and POP3 TLS variants are supported.
- Local capability inspection works.
- Default negotiation is distinguished from explicit PQ capability.
- Classical fallback is assessed without overstating enforcement.
- Authentication is distinguished from confidentiality.
- Certificate or host trust is reported separately.
- Local software limitations are handled correctly.
- Timeout and unreachable endpoint handling is reliable.
- Parallel execution is bounded.
- Terminal presentation is polished.
- Plain and JSON output work correctly.
- CI requirements and exit codes are documented.
- No credentials are used.
- No persistent SSH state is modified.
- Tests cover critical parsing and classification behavior.
- README is complete.
- Methodology is documented with sources.
- Release artifacts and checksums are generated.
- Known limitations are disclosed.

Do not declare success simply because the happy-path demo works.

---

## 27. Agent execution plan

Work autonomously within the provided repository.

### Phase 1 — Research

Verify current protocol and software capabilities.

Inspect the available local Python, OpenSSL and OpenSSH versions.

Determine reliable command invocations and parsing strategies.

Record research findings.

### Phase 2 — Foundation

Implement:

- Package structure.
- Target parsing.
- Structured models.
- Algorithm registry.
- Local capability discovery.
- Safe subprocess runner.

### Phase 3 — Probes

Implement and verify:

- TLS probing.
- SSH probing.
- Mail and STARTTLS support.
- Default versus restricted negotiations.
- Authentication observations.
- Trust and verification reporting.

### Phase 4 — Assessment

Implement:

- Classification logic.
- Contextual recommendations.
- Result aggregation.
- CI policy checks.

### Phase 5 — Presentation

Implement:

- Polished terminal output.
- Semantic colors.
- Unicode and ASCII icons.
- Optional Nerd Font mode.
- Progress indicators.
- Plain output.
- JSON output.

### Phase 6 — Quality assurance

Implement and run unit tests.

Run local integration tests where possible.

Verify representative native client variations.

Review security boundaries and error handling.

Fix discovered problems.

### Phase 7 — Documentation and release

Complete README, methodology and contribution documentation.

Create the standalone release artifact.

Add CI configuration.

Generate checksums.

Capture representative output.

---

## 28. Final handover

At the end of the task, provide:

1. A concise summary of the implemented project.
2. The final repository structure.
3. Supported protocols and options.
4. Verified compatibility information.
5. Test results.
6. Example terminal output.
7. Build and release artifact locations.
8. Known limitations.
9. Any deviations from this specification.
10. Suggested release commands.

Do not claim tests were performed when they were not.

Do not publish releases, push commits to remote repositories or perform external publication without authorization.

Prepare everything needed for the maintainer to review and publish promptly.

If the environment prevents testing a specific modern cryptographic capability, retain appropriate fixture-based coverage and explicitly document the limitation.

The project should be release-ready, not over-engineered.

---

## 29. Final guiding principle

pqcheck should make a complex topic approachable without sacrificing technical accuracy.

It is not a tool that tells people whether they are safe.

It is a tool that tells people what their infrastructure actually negotiated, what it demonstrably supports, what remains conventional, and what they should investigate next.

Build something small enough to trust, useful enough to keep, and polished enough to share.
