from platform import machine, python_version, system
from shutil import which
import re

from .runner import clean


def discover(runner, tls, ssh):
    result = dict(os=system(), architecture=machine(), python=python_version(), limitations=[])
    for program, needed in (("openssl", tls), ("ssh", ssh)):
        if not needed:
            continue
        path = which(program)
        info = result[program] = dict(path=path, version=None)
        if not path:
            result["limitations"].append(f"Install the {program} client for this protocol.")
            continue

        def query(*args):
            run = runner.run([path, *args])
            return run.output.strip() if run.code == 0 and not run.truncated else ""

        version = query("version") if program == "openssl" else query("-V")
        info["version"] = clean(version.splitlines()[0]) if version else None
        if not version:
            result["limitations"].append(f"The {program} executable could not report its version.")
        if program == "ssh":
            for key, option in (("groups", "kex"), ("keys", "key"), ("signatures", "sig")):
                info[key] = [x for x in query("-Q", option).splitlines() if re.fullmatch(r"[\w.@+-]+", x)]
            config = query("-G", "-F", "none", "localhost")
            info["default_groups"] = next((line.split()[1].split(",") for line in config.splitlines()
                                          if line.startswith("kexalgorithms ")), [])
        else:
            for key, opt in (("groups", "-all-tls-groups"), ("default_groups", "-tls-groups")):
                raw = query("list", opt, "-tls1_3")
                info[key] = re.findall(r"[\w.-]+", raw)
            if not info["groups"]:
                result["limitations"].append("OpenSSL cannot enumerate TLS groups. Restricted probes use conventional candidate names; PQ availability is unknown.")
    return result

