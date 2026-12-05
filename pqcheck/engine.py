"""Plan a finite set of offers and interpret only completed negotiations."""
from dataclasses import asdict

from .algorithms import PQ, classify, lookup, offers
from .probes import Observation, probe


def assess(target, observations, groups_known, pq_candidates):
    first = observations[0]
    proto = "ssh" if target.service == "ssh" else "tls"
    good = [o for o in observations if o.status == "success"]
    default = classify(proto, first.group) if first in good else "not_tested"
    signature = classify(proto + "_sig", first.signature) if first in good else "not_tested"
    supported = any(classify(proto, o.group) in PQ for o in good)
    classical = any(classify(proto, o.group) == "classical" for o in good)
    restricted = next((o for o in observations if o.test == "classical"), None)
    pq_test = next((o for o in observations if o.test == "pq"), None)
    fallback = "accepted" if classical else "not_tested"
    if restricted and not classical:
        fallback = "rejected_tested" if restricted.status == "kex_rejected" else "inconclusive"
    support = "supported" if supported else "not_tested"
    if not supported and first in good:
        if groups_known and not pq_candidates:
            support = "local_unsupported"
        elif pq_test:
            support = "not_observed" if pq_test.status == "kex_rejected" else "inconclusive"
        elif first.group is None:
            support = "inconclusive"
    status = first.status
    if first in good and (default == "unknown" or signature == "unknown" or first.trust == "unknown"
                          or any(o.status not in {"success", "kex_rejected", "version_rejected"}
                                 for o in observations[1:])):
        status = "partial"
    alg = lookup(proto, first.group)
    item = dict(target=asdict(target), status=status, default_kex=default, pq_support=support,
                classical_fallback=fallback, server_authentication=signature, trust=first.trust,
                user_authentication="not_tested" if proto == "ssh" else "not_applicable",
                algorithm_status=alg.status if alg else None,
                observations=[asdict(o) for o in observations])
    item["recommendations"] = recommendations(item)
    return item


def recommendations(item):
    rules = [
        (item["pq_support"] == "local_unsupported", "LOCAL_CLIENT",
         "Repeat with a client offering a recognized PQ group."),
        (item["default_kex"] == "classical" and item["pq_support"] == "supported", "GROUP_PREFERENCE",
         "Review client and server group preferences; an explicit PQ offer succeeded."),
        (item["default_kex"] in PQ and item["server_authentication"] == "classical", "AUTH_MIGRATION",
         "Plan server signature migration separately from key exchange."),
        (item["classical_fallback"] == "accepted" and item["pq_support"] == "supported", "FALLBACK",
         "For controlled clients, test compatibility before restricting classical fallback."),
        (item["trust"] == "verification_failed", "TRUST", "Check the identity, expiry and local trust store."),
        (item["default_kex"] == "unknown", "UNKNOWN_KEX", "Review the client output format and algorithm registry."),
        (item["algorithm_status"] == "obsolete draft", "OBSOLETE_GROUP", "Migrate from draft Kyber to a current group."),
        (item["pq_support"] == "not_observed", "PQ_OFFER", "Review server policy for the specific rejected offer."),
        (item["status"] == "protocol_error" and item["target"]["service"] in {"smtp","submission","imap","pop3"},
         "STARTTLS", "Check STARTTLS availability on this mail listener."),
    ]
    return [dict(code=code, message=message) for condition, code, message in rules if condition]


def inspect(target, local, runner, mode, debug):
    proto = "ssh" if target.service == "ssh" else "tls"
    client = local["ssh" if proto == "ssh" else "openssl"]
    groups = client.get("groups", [])
    pq = offers(proto, groups, PQ)
    classical = offers(proto, groups, {"classical"})
    if proto == "tls" and not groups:
        classical = ["X25519", "P-256", "P-384"]
    observations = []

    def attempt(test, groups=(), hostkeys=()):
        result = probe(runner, target, client["path"], test, groups, hostkeys, debug)
        observations.append(result)
        return result

    if not client["path"] or not client["version"]:
        observations.append(Observation("default", "missing_dependency", 0, reason="Client unavailable"))
    else:
        first = attempt("default")
        if first.status == "success" and mode != "quick":
            kind = classify(proto, first.group)
            if pq and kind not in PQ:
                attempt("pq", pq)
            if classical and kind != "classical":
                fallback = attempt("classical", classical)
                if (proto == "tls" and fallback.status == "offer_declined"
                        and first.protocol == "TLSv1.3" and kind in PQ):
                    control = attempt("pq_control", [first.group])
                    if control.status == "success" and control.group == first.group:
                        fallback.status = "kex_rejected"
                        fallback.reason = "Classical TLS 1.3 offer declined; adjacent PQ control succeeded"
            if mode == "deep":
                for group in pq:
                    if not any(group.lower() == (o.group or "").lower() or o.offered == [group]
                               for o in observations):
                        attempt("individual", [group])
                if proto == "tls" and first.protocol != "TLSv1.2":
                    attempt("tls12")
                if proto == "ssh":
                    keys = offers("ssh_sig", client.get("keys", []), PQ)
                    if keys and classify("ssh_sig", first.signature) not in PQ:
                        attempt("pq_host_key", hostkeys=keys)
                    elif not keys and classify("ssh_sig", first.signature) not in PQ:
                        first.limitations.append("This client lists no recognized PQ host key type for a restricted test.")
            if proto == "tls" and not groups and kind not in PQ:
                first.limitations.append("This client could not enumerate TLS groups for a PQ-only offer.")
    return assess(target, observations, bool(groups), pq)


def unmet(item, require_kex, require_auth, require_only):
    failures = []
    if (require_kex or require_only) and (item["default_kex"] not in PQ
                                          or item["algorithm_status"] == "obsolete draft"):
        failures.append("default_pq_kex")
    if require_auth and item["server_authentication"] not in PQ:
        failures.append("default_pq_signature")
    if require_only and item["classical_fallback"] != "rejected_tested":
        failures.append("tested_classical_rejection")
    if require_only and item["target"]["service"] != "ssh" and not any(
            o["test"] == "tls12" and o["status"] == "version_rejected" for o in item["observations"]):
        failures.append("tls12_rejection")
    return failures


def exit_code(items, require_kex, require_auth, require_only):
    if any(unmet(i, require_kex, require_auth, require_only) for i in items):
        return 1
    return 3 if any(i["status"] != "success" for i in items) else 0

