"""TTY formatting is applied after measurement. Never truncate identifiers."""
import os
import shutil
import sys
import textwrap

from . import __version__
from .algorithms import PQ, offers

ICONS = {"none": ("", "", ""), "unicode": ("✓ ", "! ", "× "),
         "ascii": ("[OK] ", "[!] ", "[FAIL] "), "nerd": ("\uf00c ", "\uf071 ", "\uf00d ")}


def render(report, args, stream=sys.stdout, width=None):
    tty = stream.isatty() and os.environ.get("TERM") != "dumb"
    human = args.format == "human"
    color = human and (args.color == "always" or args.color == "auto" and tty and "NO_COLOR" not in os.environ)
    icons = args.icons
    if icons == "auto":
        icons = "unicode" if tty and "utf" in (stream.encoding or "").lower() else "none"
    markers = ICONS[icons if human else "none"]
    width = max(24, width or shutil.get_terminal_size((80, 24)).columns)

    def paint(value, code):
        return f"\033[{code}m{value}\033[0m" if color else value

    def line(value=""):
        print(value, file=stream)

    def row(label, value):
        if value is None:
            value = "unknown"
        prefix = f"  {label:<19} "
        visible = str(value)
        if color:
            import re
            visible = re.sub(r"\033\[[0-9;]*m", "", visible)
        if len(prefix) + len(visible) > width:
            line("  " + label)
            for part in textwrap.wrap(str(value), width=max(16, width - 4),
                                      break_long_words=False, break_on_hyphens=False):
                line("    " + part)
        else:
            line(prefix + str(value))

    line(paint(f"pqcheck {__version__}", "1") + "  |  Post-quantum readiness")
    local = report["local"]
    if args.local:
        line()
        line(paint("Local environment", "36"))
        row("System", f"{local['os']} {local['architecture']} / Python {local['python']}")
        for program, proto in (("openssl", "tls"), ("ssh", "ssh")):
            info = local.get(program, {})
            row(program, info.get("version") or "unavailable")
            row("PQ groups", ", ".join(offers(proto, info.get("groups", []), PQ)) or "none discovered")
            if args.verbose:
                for key in ("path", "groups", "default_groups", "keys", "signatures"):
                    if info.get(key):
                        row(key.replace("_", " "), ", ".join(info[key]) if isinstance(info[key], list) else info[key])
        for message in local["limitations"]:
            row("Limitation", message)
    seen = set()
    for item in report["endpoints"]:
        t = item["target"]
        obs = item["observations"][0]
        line()
        host = f"[{t['host']}]" if ":" in t["host"] else t["host"]
        line(paint(f"{t['service'].upper()}  {host}:{t['port']}", "1;36"))
        status = item["status"]
        idx = 0 if status == "success" else 1 if status == "partial" else 2
        row("Inspection", paint(markers[idx] + status, ("32", "33", "31")[idx]))
        if obs["reason"]:
            row("Detail", obs["reason"])
        if item.get("unmet_requirements"):
            row("Unmet requirement", ", ".join(item["unmet_requirements"]))
        if obs["protocol"]:
            if len(report["endpoints"]) > 4 and not (args.verbose or args.debug):
                row("Default KEX", f"{obs['group'] or 'unknown'} ({item['default_kex']})")
                row("PQ / classical", f"{item['pq_support']} / {item['classical_fallback']}")
                row("Signature / trust", f"{item['server_authentication']} / {item['trust']}")
                continue
            row("Transport", f"{obs['protocol']} / {obs['group'] or 'unknown group'}")
            row("Default KEX", item["default_kex"])
            row("PQ support", item["pq_support"])
            row("Classical fallback", item["classical_fallback"])
            row("Server signature", f"{obs['signature'] or 'unknown'} ({item['server_authentication']})")
            row("Identity", item["trust"])
            if t["service"] == "ssh":
                row("User auth", "not tested")
            if t["address"] != t["host"] or t["identity"] and t["identity"] != t["host"]:
                row("Connection address", t["address"])
                row("TLS identity", t["identity"])
        if args.verbose or args.debug:
            for o in item["observations"]:
                row(o["test"], f"{o['status']} / {o['elapsed_ms']} ms / {o['group'] or o['reason'] or 'unknown'}")
                if o["offered"]:
                    row("Offer", ", ".join(o["offered"]))
                if o["command"]:
                    import shlex
                    row("Command", shlex.join(o["command"]))
                for cert in o["certificates"]:
                    for k, v in cert.items():
                        if v:
                            row(k.replace("_", " "), v)
        for o in item["observations"]:
            if o["test"] == "pq_host_key":
                row("PQ host key probe", o["signature"] or o["reason"] or o["status"])
            for limitation in o.get("limitations", []):
                row("Limitation", limitation)
        for rec in item["recommendations"]:
            if rec["code"] not in seen:
                row("Next step", rec["message"])
                seen.add(rec["code"])
    if report["endpoints"]:
        s = report["summary"]
        line()
        line(paint("Summary", "1"))
        row("Endpoints", s["endpoints"])
        row("Default PQ KEX", s["default_pq_kex"])
        row("PQ server auth", s["pq_server_authentication"])
        row("Classical accepted", s["classical_fallback_accepted"])
        row("Incomplete", s["inconclusive"])

