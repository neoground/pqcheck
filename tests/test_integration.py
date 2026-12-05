"""Native client integration against temporary loopback endpoints only."""
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest

from pqcheck.algorithms import classify, PQ
from pqcheck.capabilities import discover
from pqcheck.probes import probe
from pqcheck.runner import Runner
from pqcheck.targets import targets


def loopback_available():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        try:
            with socket.create_connection(listener.getsockname(), 1):
                pass
        except PermissionError as exc:
            raise unittest.SkipTest(f"local socket policy: {exc}") from exc


def unused_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def run(args):
    return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=10, check=True)


@unittest.skipUnless(shutil.which("openssl"), "requires openssl")
class NativeTLS(unittest.TestCase):
    def setUp(self):
        loopback_available()
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.cert, self.key = [str(Path(d.name)/n) for n in ("cert.pem","key.pem")]
        self.path = shutil.which("openssl")
        run([self.path,"req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=localhost",
             "-keyout",self.key,"-out",self.cert])
        self.runner = Runner(4)

    def handshake(self, group):
        port = unused_port()
        proc = subprocess.Popen([self.path,"s_server","-accept",f"127.0.0.1:{port}","-www",
                                 "-key",self.key,"-cert",self.cert,"-groups",group],
                                stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            target, = targets([f"https://localhost:{port}"],connect="127.0.0.1")
            for _ in range(25):
                obs = probe(self.runner,target,self.path,"default")
                if obs.status != "connection_refused" or proc.poll() is not None:
                    break
                time.sleep(.04)
            self.assertEqual(obs.status,"success",obs.reason)
            self.assertEqual(obs.trust,"verification_failed")
            self.assertEqual(obs.certificates[0]["public_key"],"rsaEncryption")
            self.assertEqual(classify("tls_sig",obs.signature),"classical")
            return obs
        finally:
            proc.terminate()
            proc.wait(timeout=5)

    def test_classical(self):
        self.assertEqual(self.handshake("X25519").group.lower(),"x25519")

    def test_hybrid(self):
        local = discover(self.runner,True,False)
        if "X25519MLKEM768" not in local["openssl"]["groups"]:
            self.skipTest("local TLS provider does not enumerate X25519MLKEM768")
        self.assertIn(classify("tls",self.handshake("X25519MLKEM768").group),PQ)

    def test_smtp_starttls(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.cert,self.key)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0))
            listener.listen()
            listener.settimeout(4)
            errors = []

            def serve():
                try:
                    sock, _ = listener.accept()
                    with sock:
                        sock.settimeout(4)
                        with sock.makefile("rb") as reader:
                            sock.sendall(b"220 localhost ESMTP\r\n")
                            self.assertTrue(reader.readline(512).startswith(b"EHLO "))
                            sock.sendall(b"250-localhost\r\n250 STARTTLS\r\n")
                            self.assertEqual(reader.readline(512).rstrip(),b"STARTTLS")
                            sock.sendall(b"220 Ready\r\n")
                        with context.wrap_socket(sock,server_side=True) as tls:
                            tls.recv(1)
                except Exception as exc:
                    errors.append(exc)

            thread = threading.Thread(target=serve)
            thread.start()
            try:
                target, = targets([f"smtp://127.0.0.1:{listener.getsockname()[1]}"])
                obs = probe(self.runner,target,self.path,"default")
            finally:
                thread.join(6)
            self.assertFalse(errors,errors)
            self.assertEqual(obs.status,"success",obs.reason)


@unittest.skipUnless(os.name == "posix" and shutil.which("sshd") and shutil.which("ssh-keygen"),
                     "requires a Unix OpenSSH server and keygen")
class NativeSSH(unittest.TestCase):
    def test_anonymous(self):
        loopback_available()
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            hostkey = str(base/"host")
            run(["ssh-keygen","-q","-t","ed25519","-N","","-f",hostkey])
            port = unused_port()
            config = base/"sshd_config"
            config.write_text(f"ListenAddress 127.0.0.1\nPort {port}\nHostKey {hostkey}\nPidFile {base}/pid\n"
                              "PasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\n")
            cmd = [shutil.which("sshd"),"-f",str(config)]
            check = subprocess.run(cmd+["-t"],capture_output=True,timeout=5)
            if check.returncode:
                self.skipTest("test sshd unavailable: " + check.stderr.decode(errors="replace").strip())
            proc = subprocess.Popen(cmd+["-D","-e"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                target, = targets([f"ssh://127.0.0.1:{port}"])
                for _ in range(25):
                    obs = probe(Runner(4),target,shutil.which("ssh"),"default")
                    if obs.status != "connection_refused":
                        break
                    time.sleep(.04)
                self.assertEqual((obs.status,obs.signature,obs.trust),("success","ssh-ed25519","unverified"))
            finally:
                proc.terminate()
                proc.wait(timeout=5)

