"""Normalize endpoint identity independently from its connection address."""
from dataclasses import dataclass
from ipaddress import ip_address
import re
from urllib.parse import urlsplit

PORTS = dict(https=443, ssh=22, smtp=25, submission=587, smtps=465,
             imap=143, imaps=993, pop3=110, pop3s=995, tls=None)
MAIL = tuple(list(PORTS)[2:-1])
UPGRADE = dict(smtp="smtp", submission="smtp", imap="imap", pop3="pop3")


def is_ip(name):
    try:
        ip_address(name)
        return True
    except ValueError:
        return False


def hostname(raw):
    if not raw or "%" in raw or any(c.isspace() or ord(c) < 32 for c in raw):
        raise ValueError("Invalid address")
    if is_ip(raw):
        return str(ip_address(raw))
    value = raw.removesuffix(".").encode("idna").decode("ascii").lower()
    if (len(value) > 253 or re.fullmatch(r"[0-9.]+", value)
            or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                       for label in value.split("."))):
        raise ValueError("Invalid DNS hostname")
    return value


@dataclass(frozen=True)
class Target:
    service: str
    host: str
    port: int
    address: str
    sni: str | None
    identity: str | None

    @property
    def destination(self):
        return f"[{self.address}]:{self.port}" if ":" in self.address else f"{self.address}:{self.port}"


def targets(values, selected=(), port=None, connect=None, servername=None):
    result = {}
    for value in values:
        if any(ord(c) < 33 or ord(c) == 127 for c in value):
            raise ValueError("Unexpected whitespace or control character in target")
        explicit = "://" in value
        services = selected or ("https",)
        number = None
        if explicit or not is_ip(value):
            uri = urlsplit(value if explicit else "//" + value)
            if (uri.path not in ("", "/") or any(c in value for c in "@?#\\")
                    or uri.netloc.endswith(":") or not uri.hostname
                    or not re.fullmatch(r"(?:\[[^\]]+\]|[^:\[\]]+)(?::[0-9]+)?", uri.netloc)):
                raise ValueError("Expected an endpoint without credentials, path, query or fragment")
            if explicit:
                if uri.scheme not in PORTS or selected and uri.scheme not in selected:
                    raise ValueError("Unsupported scheme or conflicting service selection")
                services = (uri.scheme,)
            host, number = hostname(uri.hostname), uri.port
        else:
            host = hostname(value)
        if number is not None and port is not None and port != number:
            raise ValueError("Conflicting port overrides")
        if number is not None and len(services) > 1:
            raise ValueError("A port requires a single service")
        for service in services:
            p = port if port is not None else number if number is not None else PORTS[service]
            if p is None or not 1 <= p <= 65535:
                raise ValueError("Specify a port between 1 and 65535")
            if service == "ssh" and servername:
                raise ValueError("--servername applies to TLS services")
            identity = None if service == "ssh" else hostname(servername or host)
            result[Target(service, host, p, hostname(connect or host),
                          identity if identity and not is_ip(identity) else None, identity)] = None
    if port is not None and len({t.service for t in result}) != 1:
        raise ValueError("--port requires a single service")
    return list(result)

