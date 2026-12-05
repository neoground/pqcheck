"""Native handshakes and allowlisted diagnostics."""
import os
import re
from dataclasses import dataclass, field

from .runner import clean
from .targets import UPGRADE, is_ip


@dataclass
class Observation:
    test: str
    status: str
    elapsed_ms: int
    offered: list = field(default_factory=list)
    protocol: str | None = None
    cipher: str | None = None
    group: str | None = None
    signature: str | None = None
    digest: str | None = None
    trust: str = "unknown"
    reason: str | None = None
    certificates: list = field(default_factory=list)
    banner: str | None = None
    server_sig_algs: list = field(default_factory=list)
    limitations: list = field(default_factory=list)
    command: list = field(default_factory=list)


def match(pattern, data):
    value = re.search(pattern, data, re.M)
    return clean(value.group(1).strip()) if value else None


def failure(run):
    if run.timed_out:
        return "timeout", "Probe deadline expired"
    if run.code == 127:
        return "missing_dependency", "Client could not be started"
    text = run.output.lower()
    if "errno=10013" in text or re.search(r"^ssh: connect to host .*: permission denied", text, re.M):
        return "unreachable", "Connection denied by local network policy"
    if re.search(r"^unable to negotiate with [^\r\n]+: no matching key exchange method found\.", text, re.M):
        return "kex_rejected", "No matching SSH key exchange"
    for tokens, status, reason in (
        (("connection refused", "errno=111", "errno=10061"), "connection_refused", "Connection refused"),
        (("name or service not known", "getaddrinfo", "could not resolve", "unknown host",
          "nodename nor servname", "temporary failure in name resolution"), "dns_error", "Name resolution failed"),
        (("network is unreachable", "no route to host"), "unreachable", "Destination unreachable"),
        (("timed out",), "timeout", "Connection timed out"),
        (("no matching host key type found",), "handshake_failed", "No matching SSH host key"),
        (("bad ssh2 kexalgorithms", "unknown option", "unrecognized flag", "cannot be set",
          "call to ssl_conf_cmd", "bad configuration option"), "local_unsupported", "Local client rejected an option"),
        (("didn't find starttls", "starttls not supported", "didn't find starttls in server response",
          "starttls command failed"), "protocol_error", "STARTTLS unavailable"),
        (("alert protocol version",), "version_rejected", "Peer rejected the protocol version"),
        (("alert handshake failure",), "handshake_failed", "Peer handshake alert; cause unspecified"),
        (("host key verification failed",), "handshake_failed", "Host key verification failed"),
    ):
        if any(token in text for token in tokens):
            return status, reason
    return "handshake_failed", "No completed handshake observed"


SSH_OPTIONS = (
    "BatchMode=yes", "PreferredAuthentications=none", "PubkeyAuthentication=no",
    "PasswordAuthentication=no", "KbdInteractiveAuthentication=no", "GSSAPIAuthentication=no",
    "HostbasedAuthentication=no", "IdentityAgent=none", "IdentityFile=none", "IdentitiesOnly=yes",
    "ForwardAgent=no", "ForwardX11=no", "ClearAllForwardings=yes", "ControlMaster=no",
    "ControlPath=none", "ProxyCommand=none", "StrictHostKeyChecking=no",
    "UpdateHostKeys=no", "VerifyHostKeyDNS=no", "NumberOfPasswordPrompts=0",
    "PermitLocalCommand=no", "CanonicalizeHostname=no", "ConnectionAttempts=1",
)


def ssh_args(path, t, groups, hostkeys):
    options = [*SSH_OPTIONS, f"UserKnownHostsFile={os.devnull}", f"GlobalKnownHostsFile={os.devnull}"]
    if groups:
        options.append("KexAlgorithms=" + ",".join(groups))
    if hostkeys:
        options.append("HostKeyAlgorithms=" + ",".join(hostkeys))
    return [path, "-F", "none", "-vv", "-N", "-T", "-n",
            *(part for option in options for part in ("-o", option)),
            "-l", "pqcheck", "-p", str(t.port), t.address]


def parse_ssh(run, obs):
    # Negotiation selections precede signature verification. Require incoming NEWKEYS.
    data, marker, tail = run.output.partition("debug1: SSH2_MSG_NEWKEYS received")
    if marker and re.search(r"^debug1: SSH2_MSG_NEWKEYS received\s*$", run.output, re.M):
        obs.status, obs.protocol, obs.trust = "success", "SSHv2", "unverified"
        obs.group = match(r"^debug1: kex: algorithm: (\S+)\s*$", data)
        obs.signature = match(r"^debug1: kex: host key algorithm: (\S+)\s*$", data)
        obs.banner = match(r"^debug1: Remote protocol version [\d.]+, remote software version ([^\r\n]+)", data)
        algs = match(r"^debug1: .*?server-sig-algs=<([\w.@,+-]+)>", tail)
        obs.server_sig_algs = algs.split(",") if algs else []
    else:
        obs.status, obs.reason = failure(run)
    return obs


def tls_args(path, t, groups, test):
    args = [path, "s_client", "-connect", t.destination, "-no_ign_eof", "-showcerts"]
    if t.sni:
        args += ["-servername", t.sni]
    else:
        args += ["-noservername"]
    args += ["-verify_ip" if is_ip(t.identity) else "-verify_hostname", t.identity]
    if t.service in UPGRADE:
        args += ["-starttls", UPGRADE[t.service]]
    if groups:
        args += ["-tls1_3", "-groups", ":".join(groups)]
    if test == "tls12":
        args += ["-tls1_2"]
    return args


def parse_tls(run, obs):
    data = run.output
    session = re.search(r"^(?:New|Reused), (TLSv[\d.]+), Cipher is ([\w-]+)\s*$", data, re.M)
    brief = match(r"^Protocol version: (TLSv[\d.]+)\s*$", data)
    cipher = match(r"^Ciphersuite: ([\w-]+)\s*$", data)
    # s_client can print a session summary even after an unsuccessful handshake.
    done = all(re.search(rf"^SSL_connect:SSLv3/TLS {direction} finished\s*$", data, re.M)
               for direction in ("read", "write"))
    if not ((session and done) or (brief and cipher and "CONNECTION ESTABLISHED" in data)):
        obs.status, obs.reason = failure(run)
        if (obs.offered and obs.status == "handshake_failed"
                and re.search(r"^SSL3 alert read:fatal:handshake failure\s*$", data, re.M)
                and re.search(r"^SSL_connect:SSLv3/TLS write client hello\s*$", data, re.M)
                and "SSL_connect:SSLv3/TLS read server hello" not in data):
            obs.status, obs.reason = "offer_declined", "Peer declined ClientHello before ServerHello"
        return obs
    obs.status = "success"
    obs.protocol, obs.cipher = session.groups() if session else (brief, cipher)
    obs.group = match(r"^Negotiated TLS1\.3 group: ([\w.@+-]+)", data)
    if not obs.group:
        obs.group = match(r"^(?:Server|Peer) Temp Key: (?:ECDH, )?([\w.@+-]+)", data)
    obs.signature = match(r"^(?:Peer )?[Ss]ignature type: ([\w.@+-]+)", data)
    obs.digest = match(r"^(?:Peer )?[Ss]igning digest: ([\w-]+)", data)
    verify = match(r"^Verify return code: (\d+) ", data)
    if verify is not None:
        obs.trust = "verified" if verify == "0" else "verification_failed"
    elif re.search(r"^Verification: OK\s*$", data, re.M):
        obs.trust = "verified"
    elif re.search(r"^Verification error:", data, re.M):
        obs.trust = "verification_failed"
    if "no peer certificate available" in data.lower():
        obs.trust = "unverified"
    return obs


def inspect_certificates(runner, path, output):
    result = []
    for pem in re.findall(r"^-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----",
                          output, re.M)[:8]:
        if len(pem) > 32768:
            continue
        run = runner.run([path, "x509", "-noout", "-text", "-subject", "-issuer", "-enddate",
                          "-nameopt", "RFC2253"], pem.encode("ascii"))
        if run.code == 0:
            result.append({k: match(pattern, run.output) for k, pattern in {
                "subject": r"^subject=(.*)", "issuer": r"^issuer=(.*)", "expires": r"^notAfter=(.*)",
                "public_key": r"^\s*Public Key Algorithm: ([\w.-]+)",
                "bits": r"^\s*Public-Key: \((\d+) bit", "issuer_signature": r"^\s*Signature Algorithm: ([\w.-]+)",
                "subject_alt_names": r"X509v3 Subject Alternative Name:[^\n]*\n\s*([^\r\n]+)",
            }.items()})
    return result


def probe(runner, target, path, test, groups=(), hostkeys=(), debug=False):
    if target.service == "ssh":
        args = ssh_args(path, target, groups, hostkeys)
    else:
        args = tls_args(path, target, groups, test) + ["-state"]
    run = runner.run(args)
    obs = Observation(test, "unknown", run.elapsed_ms, list(groups or hostkeys))
    if run.truncated:
        obs.limitations.append("Diagnostic capture reached the 256 KiB limit.")
    if run.timed_out:
        obs.limitations.append("Client deadline reached; completed handshake evidence was retained when available.")
    if debug:
        obs.command = [os.path.basename(path), *args[1:]]
    if target.service == "ssh":
        return parse_ssh(run, obs)
    parse_tls(run, obs)
    if test == "default" and obs.status == "success":
        obs.certificates = inspect_certificates(runner, path, run.output)
        if not obs.certificates:
            obs.limitations.append("Presented certificate metadata was unavailable.")
    return obs

