"""Public CLI and bounded inventory scheduler."""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys

from . import __version__
from .algorithms import PQ
from .capabilities import discover
from .engine import exit_code, inspect, unmet
from .output import render
from .runner import Runner
from .targets import MAIL, PORTS, targets


def parser():
    p = argparse.ArgumentParser(prog="pqcheck", description="Inspect negotiated post-quantum key exchange and server authentication.",
                                epilog="Examples: pqcheck example.org --ssh --https | pqcheck --local | pqcheck --targets hosts.txt --json")
    p.add_argument("target", nargs="*", metavar="ENDPOINT")
    p.add_argument("--version", action="version", version=f"pqcheck {__version__}")
    service = p.add_argument_group("endpoints")
    for name in list(PORTS)[:-1]:
        service.add_argument("--" + name, action="store_true", help=f"inspect {name.upper()} (port {PORTS[name]})")
    service.add_argument("--mail", action="store_true", help="seven mail services on the supplied host (no MX lookup)")
    service.add_argument("--targets", metavar="FILE", action="append", default=[], help="one endpoint per line, repeatable")
    service.add_argument("--port", type=int, help="override port for one service")
    service.add_argument("--connect", metavar="ADDRESS", help="connect to this address while retaining logical identity")
    service.add_argument("--servername", metavar="NAME", help="override TLS identity and DNS SNI")
    p.add_argument("--local", action="store_true", help="report local client capabilities")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--quick", action="store_true", help="observe default negotiation only")
    mode.add_argument("--deep", action="store_true", help="also test individual PQ groups, TLS 1.2 and SSH PQ host keys")
    p.add_argument("--timeout", type=float, default=8, help="seconds per native command (0.1–120, default 8)")
    p.add_argument("--jobs", type=int, default=4, help="concurrent endpoints (1–32, default 4)")
    out = p.add_argument_group("output")
    out.add_argument("--format", choices=("human", "plain", "json"), default="human")
    out.add_argument("--json", dest="format", action="store_const", const="json")
    out.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    out.add_argument("--no-color", dest="color", action="store_const", const="never")
    out.add_argument("--icons", choices=("auto", "ascii", "unicode", "nerd", "none"), default="auto")
    out.add_argument("--no-icons", dest="icons", action="store_const", const="none")
    for opt, help_text in (("no-progress","suppress transient counters"), ("verbose","show probes and certificates"),
                           ("debug","include sanitized native commands")):
        out.add_argument("--" + opt, action="store_true", help=help_text)
    for name, message in (("kex","require default PQ key exchange"), ("auth","require default PQ server signature"),
                          ("only","require default PQ KEX and tested classical rejection (enables deep mode)")):
        p.add_argument("--require-pq-" + name, action="store_true", help=message)
    return p


def main(argv=None):
    p = parser()
    a = p.parse_intermixed_args(argv)
    if not 0.1 <= a.timeout <= 120 or not 1 <= a.jobs <= 32:
        p.error("timeout must be 0.1–120 seconds and jobs must be 1–32")
    selected = [s for s in PORTS if getattr(a, s, False) or a.mail and s in MAIL]
    try:
        values = list(a.target)
        for filename in a.targets:
            with Path(filename).open(encoding="utf-8-sig") as f:
                values.extend(v for line in f if (v := line.partition("#")[0].strip()))
        endpoints = targets(values, selected, a.port, a.connect, a.servername)
        required = set()
        if a.mail:
            explicit = [s for s in PORTS if getattr(a, s, False)]
            for value in values:
                if "://" in value or explicit:
                    required.update(targets([value], () if "://" in value else explicit,
                                            a.port, a.connect, a.servername))
    except (ValueError, OSError) as exc:
        from .runner import clean
        p.error(clean(str(exc)))
    if not endpoints and (not a.local or selected or a.require_pq_kex or a.require_pq_auth
                          or a.require_pq_only or a.connect or a.servername):
        p.error("supply an endpoint for remote inspection or use --local alone")
    if a.quick and a.require_pq_only:
        p.error("--require-pq-only requires restricted probes")
    runner = Runner(a.timeout)
    progress = (not a.no_progress and a.format == "human" and sys.stdout.isatty()
                and sys.stderr.isatty() and os.environ.get("TERM") != "dumb")
    pool = None
    try:
        local = discover(runner, a.local or any(t.service != "ssh" for t in endpoints),
                         a.local or any(t.service == "ssh" for t in endpoints))
        items = [None] * len(endpoints)
        pool = ThreadPoolExecutor(max_workers=a.jobs)
        mode = "quick" if a.quick else "deep" if a.deep or a.require_pq_only else "normal"
        futures = {pool.submit(inspect, t, local, runner, mode, a.debug): i for i, t in enumerate(endpoints)}
        if progress and items:
            print(f"Inspecting 0/{len(items)} endpoints", file=sys.stderr, end="", flush=True)
        for n, future in enumerate(as_completed(futures), 1):
            items[futures[future]] = future.result()
            index = futures[future]
            items[index]["optional_service"] = bool(a.mail and endpoints[index] not in required)
            if progress:
                print(f"\rInspecting {n}/{len(items)} endpoints", file=sys.stderr, end="", flush=True)
    except KeyboardInterrupt:
        runner.cancel()
        return 130
    finally:
        if pool:
            pool.shutdown(wait=True, cancel_futures=True)
        if progress and endpoints:
            print("\r\033[K", file=sys.stderr, end="")
    summary = dict(endpoints=len(items), default_pq_kex=sum(i["default_kex"] in PQ for i in items),
                   pq_server_authentication=sum(i["server_authentication"] in PQ for i in items),
                   classical_fallback_accepted=sum(i["classical_fallback"] == "accepted" for i in items),
                   inconclusive=sum(i["status"] != "success" for i in items))
    report = dict(schema_version=1, tool_version=__version__, generated_at=datetime.now(timezone.utc).isoformat(),
                  local=local, endpoints=items, summary=summary)
    observed = [i for i in items if not (i["optional_service"] and i["status"] == "connection_refused")]
    for item in observed or items:
        item["unmet_requirements"] = unmet(item, a.require_pq_kex, a.require_pq_auth, a.require_pq_only)
    try:
        if a.format == "json":
            print(json.dumps(report, indent=2))
        else:
            render(report, a)
    except BrokenPipeError:
        return 0
    code = exit_code(observed or items, a.require_pq_kex, a.require_pq_auth, a.require_pq_only)
    # Each mail host needs at least one inspected listener; another host cannot cover it.
    if {i["target"]["host"] for i in items} - {i["target"]["host"] for i in observed}:
        code = code or 3
    if a.local and any(not local[k].get("version") for k in ("ssh", "openssl")):
        return code or 3
    return code

