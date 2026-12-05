"""Exact wire identifiers and client display aliases. Unknowns stay unknown."""
from dataclasses import dataclass

IANA = "https://www.iana.org/assignments/tls-parameters/"
SSH = "https://www.openssh.org/releasenotes.html"
COMPOSITE = "https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/"
PQ = {"hybrid_pq", "pq"}


@dataclass(frozen=True)
class Algorithm:
    protocol: str
    name: str
    kind: str
    status: str
    reference: str
    aliases: tuple[str, ...] = ()


def entries():
    for name in ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"):
        yield Algorithm("tls", name, "hybrid_pq", "RFC 10024", IANA)
    for size in (512, 768, 1024):
        yield Algorithm("tls", f"MLKEM{size}", "pq", "IANA assigned", IANA)
    yield Algorithm("tls", "X25519Kyber768Draft00", "hybrid_pq", "obsolete draft", IANA)
    for names in (("X25519",), ("X448",), ("P-256", "prime256v1", "secp256r1"),
                  ("P-384", "secp384r1"), ("P-521", "secp521r1"), ("DH",),
                  *((f"ffdhe{size}",) for size in (2048, 3072, 4096, 6144, 8192))):
        yield Algorithm("tls", names[0], "classical", "conventional", IANA, names[1:])
    for name in ("mlkem768x25519-sha256", "sntrup761x25519-sha512",
                 "sntrup761x25519-sha512@openssh.com"):
        yield Algorithm("ssh", name, "hybrid_pq", "implemented", SSH)
    for name in ("curve25519-sha256", "curve25519-sha256@libssh.org",
                 "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
                 "diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512",
                 "diffie-hellman-group18-sha512", "diffie-hellman-group-exchange-sha256"):
        yield Algorithm("ssh", name, "classical", "conventional", SSH)
    for size in (44, 65, 87):
        yield Algorithm("tls_sig", f"ML-DSA-{size}", "pq", "FIPS 204", IANA,
                        (f"id-ml-dsa-{size}", f"mldsa{size}"))
    for name in ("RSA", "RSA-PSS", "ECDSA", "Ed25519", "Ed448", "DSA",
                 "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512",
                 "ecdsa_secp256r1_sha256", "ecdsa_secp384r1_sha384", "ecdsa_secp521r1_sha512"):
        yield Algorithm("tls_sig", name, "classical", "conventional", IANA)
    for name in ("ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519-cert",
                 "ssh-mldsa44-ed25519@openssh.com", "ssh-mldsa44-ed25519-cert-v01@openssh.com"):
        status = "historical implementation" if "@" in name else "IETF draft"
        yield Algorithm("ssh_sig", name, "hybrid_pq", status, COMPOSITE)
    for name in ("ssh-ed25519", "rsa-sha2-256", "rsa-sha2-512", "ssh-rsa",
                 "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"):
        yield Algorithm("ssh_sig", name, "classical", "conventional", SSH,
                        (name + "-cert-v01@openssh.com",))


REGISTRY = {(a.protocol, n.lower() if a.protocol.startswith("tls") else n): a
            for a in entries() for n in (a.name, *a.aliases)}


def lookup(protocol, name):
    key = (name or "").lower() if protocol.startswith("tls") else name
    return REGISTRY.get((protocol, key))


def classify(protocol, name):
    a = lookup(protocol, name)
    return a.kind if a else "unknown"


def offers(protocol, names, kinds):
    seen = set()
    result = []
    for name in names:
        a = lookup(protocol, name)
        if a and a.kind in kinds and a.name not in seen and a.status != "obsolete draft" and name != "DH":
            result.append(name)
            seen.add(a.name)
    return result

