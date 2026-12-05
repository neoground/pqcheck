"""Exercise native certificate parsing and real TLS Finished without socket access."""
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import unittest

from pqcheck.probes import inspect_certificates
from pqcheck.runner import Runner


@unittest.skipUnless(shutil.which("openssl"), "requires openssl")
class NativeCertificates(unittest.TestCase):
    def test_chain_fields_and_verified_memory_handshake(self):
        # The MemoryBIO test checks certificate fixtures and native TLS without
        # implying that the s_client network integration test has run.
        with tempfile.TemporaryDirectory() as d:
            cert, key = Path(d)/"cert.pem", Path(d)/"key.pem"
            subprocess.run([shutil.which("openssl"),"req","-x509","-newkey","rsa:2048","-nodes",
                            "-subj","/CN=localhost","-days","1","-keyout",str(key),"-out",str(cert)],
                           stdin=subprocess.DEVNULL,capture_output=True,check=True,timeout=10)
            fields, = inspect_certificates(Runner(4),shutil.which("openssl"),cert.read_text())
            self.assertEqual(fields["public_key"],"rsaEncryption")
            self.assertEqual(fields["bits"],"2048")
            self.assertEqual(fields["subject"],"CN=localhost")
            self.assertTrue(fields["issuer_signature"])
            server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.load_cert_chain(cert,key)
            client = ssl.create_default_context(cafile=str(cert))
            incoming = [ssl.MemoryBIO(),ssl.MemoryBIO()]
            outgoing = [ssl.MemoryBIO(),ssl.MemoryBIO()]
            peers = [client.wrap_bio(incoming[0],outgoing[0],server_hostname="localhost"),
                     server.wrap_bio(incoming[1],outgoing[1],server_side=True)]
            done = set()
            for _ in range(20):
                for i, peer in enumerate(peers):
                    if i not in done:
                        try:
                            peer.do_handshake()
                            done.add(i)
                        except ssl.SSLWantReadError:
                            pass
                    if outgoing[i].pending:
                        incoming[1-i].write(outgoing[i].read())
                if len(done) == 2:
                    break
            self.assertEqual(len(done),2)
            self.assertEqual(peers[0].version(),"TLSv1.3")

