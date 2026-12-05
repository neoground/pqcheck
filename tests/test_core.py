import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from pqcheck.algorithms import classify, lookup, offers, PQ
from pqcheck.cli import main, parser
from pqcheck.engine import assess, exit_code
from pqcheck.output import render
from pqcheck.probes import Observation, parse_tls, parse_ssh, ssh_args, tls_args
from pqcheck.runner import Capture, Runner, clean
from pqcheck.targets import targets, MAIL, UPGRADE

FIX = Path(__file__).parent / "fixtures"


def parse(fn, data, timeout=False):
    return fn(Capture(data, 255, 10, timeout), Observation("default", "unknown", 10))


class Targets(unittest.TestCase):
    def test_normalize(self):
        for value, host, port in (("ExAmple.Org.", "example.org", 443), ("192.0.2.1","192.0.2.1",443),
                                 ("2001:db8::1","2001:db8::1",443), ("ssh://[::1]:2222","::1",2222),
                                 ("tls://bücher.example:999","xn--bcher-kva.example",999)):
            t, = targets([value, value])
            self.assertEqual((t.host,t.port), (host,port))

    def test_invalid(self):
        for v in ("user@example.org", "https://a/b", "-V", "::wrong", "https://[::1]x",
                  "a:0", "a:65536", "a:", "a\nb", "127.1", "tls://a", "foo://a",
                  "http://u:p@a", "a?x", "a#frag", "192.0.2.0/24", "https://a%00"):
            with self.subTest(v=v), self.assertRaises(ValueError):
                targets([v])
        with self.assertRaises(ValueError):
            targets(["host"], ["ssh","https"], 42)

    def test_origin(self):
        t, = targets(["Example.org"], connect="::1")
        self.assertEqual((t.destination,t.sni,t.identity), ("[::1]:443","example.org","example.org"))
        self.assertIn("-verify_hostname", tls_args("openssl", t, [], "default"))
        t, = targets(["127.0.0.1"])
        self.assertIn("-verify_ip", tls_args("openssl", t, [], "default"))
        self.assertEqual(targets(["127.0.0.1"], servername="test.example")[0].sni,"test.example")

    def test_mail(self):
        services = targets(["mail.example"], MAIL)
        self.assertEqual(len(services), 7)
        for t in services:
            args = tls_args("openssl", t, [], "default")
            self.assertEqual("-starttls" in args, t.service in UPGRADE)
            if t.service in UPGRADE:
                self.assertEqual(args[args.index("-starttls")+1], UPGRADE[t.service])

    def test_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d)/"inventory"
            f.write_text("# comment\n\nhost.example\nssh://host.example:22 # admin\n")
            stream = io.StringIO()
            with patch("pqcheck.capabilities.which", return_value=None), contextlib.redirect_stdout(stream):
                code = main(["--targets", str(f), "--targets", str(f), "host.example", "--json"])
            data = json.loads(stream.getvalue())
            self.assertEqual(code,3)
            self.assertEqual([x["target"]["service"] for x in data["endpoints"]], ["https","ssh"])


class Evidence(unittest.TestCase):
    def test_tls_versions(self):
        for file, group, auth, trust in (("openssl35.txt","X25519MLKEM768","rsa_pss_rsae_sha256","verification_failed"),
                                        ("openssl111.txt","prime256v1","ECDSA","verified")):
            o = parse(parse_tls, (FIX/file).read_text())
            self.assertEqual((o.group,o.signature,o.trust,o.status), (group,auth,trust,"success"))

    def test_tls_incomplete(self):
        data = (FIX/"openssl35.txt").read_text()
        self.assertNotEqual(parse(parse_tls, data.replace("read finished","read certificate")).status, "success")
        o = parse(parse_tls, data.replace("Negotiated TLS1.3 group:", "omitted:"))
        self.assertIsNone(o.group)
        self.assertEqual(o.status,"success")
        self.assertEqual(parse(parse_tls, data, True).status,"success")

    def test_ssh(self):
        data = (FIX/"openssh106.txt").read_text()
        for name in ("mlkem768x25519-sha256","sntrup761x25519-sha512@openssh.com","curve25519-sha256"):
            o = parse(parse_ssh, data.replace("mlkem768x25519-sha256",name))
            self.assertEqual((o.group,o.trust,o.status), (name,"unverified","success"))
            self.assertEqual(o.signature,"ssh-mldsa44-ed25519")
        self.assertNotEqual(parse(parse_ssh, data.split("debug1: SSH2_MSG_NEWKEYS")[0]).status,"success")

    def test_isolation(self):
        t, = targets(["ssh://localhost"])
        args = ssh_args("ssh",t,[],[])
        for opt in ("IdentityFile=none","IdentityAgent=none","PubkeyAuthentication=no",
                    "PasswordAuthentication=no","GSSAPIAuthentication=no","ProxyCommand=none",
                    "ControlPath=none","PreferredAuthentications=none","-N","-T","-n",
                    "UserKnownHostsFile="+os.devnull,"GlobalKnownHostsFile="+os.devnull):
            self.assertIn(opt,args)
        self.assertEqual(args[1:3],["-F","none"])
        self.assertEqual(args[-1],"localhost")

    def test_failures(self):
        for data, status in (("Connection refused","connection_refused"), ("Didn't find STARTTLS","protocol_error"),
                             ("Call to SSL_CONF_cmd failed","local_unsupported"),
                             ("ssl alert handshake failure","handshake_failed"),
                             ("Unable to negotiate with 127.0.0.1 port 22: no matching key exchange method found. Their offer: x","kex_rejected"),
                             ("no matching host key type found","handshake_failed")):
            self.assertEqual(parse(parse_ssh,data).status,status)
        self.assertEqual(parse(parse_tls, "alert handshake failure", True).status,"timeout")

    def test_registry(self):
        self.assertEqual(classify("tls","prime256v1"),"classical")
        self.assertEqual(classify("tls","future-mlkem-thing"),"unknown")
        self.assertEqual(lookup("tls","X25519Kyber768Draft00").status,"obsolete draft")
        self.assertEqual(offers("tls",["X25519Kyber768Draft00"],PQ),[])
        self.assertEqual(classify("ssh_sig","ssh-mldsa44-ed25519-cert"),"hybrid_pq")

    def test_policy(self):
        first = parse(parse_ssh,(FIX/"openssh106.txt").read_text().replace("ssh-mldsa44-ed25519","ssh-ed25519"))
        t, = targets(["ssh://example.org"])
        for status, fallback, code in (("timeout","inconclusive",1),("kex_rejected","rejected_tested",0)):
            i = assess(t,[first, Observation("classical",status,1)],True,["mlkem768x25519-sha256"])
            self.assertEqual((i["server_authentication"],i["classical_fallback"]),("classical",fallback))
            self.assertEqual(exit_code([i],False,False,True),code)
            self.assertEqual(exit_code([i],False,True,False),1)
            self.assertIn("AUTH_MIGRATION",[r["code"] for r in i["recommendations"]])
        first.group = "curve25519-sha256"
        i = assess(t,[first],True,[])
        self.assertEqual(i["pq_support"],"local_unsupported")
        self.assertEqual(exit_code([i],False,False,False),0)
        self.assertEqual(exit_code([i],True,False,False),1)

    def test_terminal(self):
        obs = parse(parse_tls,(FIX/"openssl35.txt").read_text())
        i = assess(targets(["example.org"])[0],[obs],True,[obs.group])
        report = dict(local={}, endpoints=[i], summary=dict(endpoints=1,default_pq_kex=1,
                      pq_server_authentication=0,classical_fallback_accepted=0,inconclusive=0))
        out = io.StringIO()
        render(report,parser().parse_args(["--format","plain","--color","always"]),out,width=36)
        self.assertIn("X25519MLKEM768",out.getvalue())
        self.assertNotIn("\033",out.getvalue())
        self.assertEqual(clean("A\x1b[31mB\nC\u202e"),"ABC")

    def test_bounded_subprocess(self):
        r = Runner(2).run([sys.executable,"-c","import sys; sys.stdout.write('a'*300000)"])
        self.assertTrue(r.truncated)
        self.assertEqual(len(r.output),262144)
        r = Runner(.2).run([sys.executable,"-c","import time; print('evidence',flush=True);time.sleep(10)"])
        self.assertTrue(r.timed_out)
        self.assertIn("evidence",r.output)

