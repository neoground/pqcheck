import io
import json
import shutil
import subprocess
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from pqcheck.cli import main
from pqcheck.engine import inspect, exit_code
from pqcheck.probes import Observation, parse_tls, ssh_args
from pqcheck.runner import Capture, Runner
from pqcheck.targets import targets
from pqcheck.engine import assess


class Plan(unittest.TestCase):
    def plan(self, outcomes, mode="normal"):
        target, = targets(["example.org"])
        client = dict(openssl=dict(path="openssl",version="fixture",groups=["X25519MLKEM768","X25519"]))
        tests = []

        def fake(runner,t,path,test,groups,keys,debug):
            tests.append(test)
            status, group, protocol = outcomes[test]
            return Observation(test,status,10,list(groups),protocol=protocol,group=group,
                               signature="RSA-PSS",trust="verified")

        with patch("pqcheck.engine.probe", side_effect=fake):
            i = inspect(target,client,Runner(4),mode,False)
        return i, tests

    def test_tls_control(self):
        good = ("success","X25519MLKEM768","TLSv1.3")
        outcomes = dict(default=good, classical=("offer_declined",None,None),
                        pq_control=good, tls12=("version_rejected",None,None))
        i, tests = self.plan(outcomes,"deep")
        self.assertEqual(tests,["default","classical","pq_control","tls12"])
        self.assertEqual(exit_code([i],True,False,True),0)
        outcomes["pq_control"] = ("timeout",None,None)
        self.assertEqual(self.plan(outcomes,"deep")[0]["classical_fallback"],"inconclusive")
        outcomes["pq_control"] = good
        outcomes["tls12"] = ("success","X25519","TLSv1.2")
        self.assertEqual(exit_code([self.plan(outcomes,"deep")[0]],True,False,True),1)

    def test_early_alert(self):
        data = "SSL_connect:SSLv3/TLS write client hello\nSSL3 alert read:fatal:handshake failure\nssl alert handshake failure"
        obs = Observation("classical","unknown",0,["X25519"])
        self.assertEqual(parse_tls(Capture(data,1,1),obs).status,"offer_declined")
        data += "\nSSL_connect:SSLv3/TLS read server hello\n"
        self.assertEqual(parse_tls(Capture(data,1,1),obs).status,"handshake_failed")

    def test_no_retry_unreachable(self):
        i, tests = self.plan(dict(default=("timeout",None,None)), "deep")
        self.assertEqual(tests,["default"])
        self.assertEqual(i["status"],"timeout")
        self.assertEqual(exit_code([i],True,False,False),1)

    def test_explicit_support(self):
        i, tests = self.plan(dict(default=("success","X25519","TLSv1.3"),
                                  pq=("success","X25519MLKEM768","TLSv1.3")))
        self.assertEqual(tests,["default","pq"])
        self.assertEqual(i["pq_support"],"supported")
        self.assertEqual(exit_code([i],True,False,False),1)

    @unittest.skipUnless(shutil.which("ssh"),"needs ssh")
    def test_effective_isolation(self):
        target, = targets(["ssh://localhost"])
        args = ssh_args(shutil.which("ssh"),target,[],[])
        args.insert(1,"-G")
        cmd = Runner(3).run(args)
        self.assertEqual(cmd.code,0)
        config = [line.removesuffix(" false") + " no" if line.endswith(" false") else line
                  for line in cmd.output.lower().splitlines()]
        for value in ("identityfile none","identityagent none","pubkeyauthentication no",
                      "passwordauthentication no","forwardagent no"):
            self.assertIn(value,config)
        self.assertEqual([x for x in config if x.startswith("identityfile ")],["identityfile none"])

    def test_json_without_clients(self):
        out = io.StringIO()
        with patch("pqcheck.capabilities.which",return_value=None), redirect_stdout(out):
            self.assertEqual(main(["--local","--json"]),3)
        data = json.loads(out.getvalue())
        self.assertEqual(len(data["local"]["limitations"]),2)
        self.assertEqual(data["summary"]["endpoints"],0)

    def test_mail_aggregation(self):
        def fake(target, *unused):
            obs = Observation("default","connection_refused",1)
            if target.service == "imaps":
                obs = Observation("default","success",1,protocol="TLSv1.3",group="X25519",
                                  signature="ECDSA",trust="verified")
            return assess(target,[obs],True,[])

        with patch("pqcheck.cli.inspect", side_effect=fake), patch("pqcheck.cli.discover",return_value={}):
            for args, code in ((["--mail"],0),(["--mail","--smtp"],3),(["--smtp"],3)):
                out = io.StringIO()
                with redirect_stdout(out):
                    self.assertEqual(main(["example.org","--json",*args]),code)
                self.assertIn("endpoints",json.loads(out.getvalue()))

