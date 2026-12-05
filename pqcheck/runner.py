"""Bounded in-memory capture. Only whitelisted parsed fields leave probe code."""
from dataclasses import dataclass
import os
import re
import subprocess
import threading
import time
import unicodedata


def clean(value):
    value = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", value)
    return "".join(c for c in value if not unicodedata.category(c).startswith("C"))[:512]


@dataclass
class Capture:
    output: str
    code: int
    elapsed_ms: int
    timed_out: bool = False
    truncated: bool = False


class Runner:
    def __init__(self, timeout):
        self.timeout = timeout
        self.stopped = threading.Event()
        self.lock = threading.Lock()
        self.children = set()

    def cancel(self):
        with self.lock:
            self.stopped.set()
            for child in self.children:
                child.kill()

    def run(self, args, data=None):
        started = time.monotonic()
        env = {k: os.environ[k] for k in ("PATH", "SystemRoot", "WINDIR", "TMP", "TEMP",
               "PROGRAMDATA", "USERPROFILE", "USERNAME", "SYSTEMDRIVE", "COMSPEC", "LOCALAPPDATA",
               "SSL_CERT_FILE", "SSL_CERT_DIR", "OPENSSL_CONF", "OPENSSL_MODULES") if k in os.environ}
        env.update(LC_ALL="C", LANG="C", SSH_ASKPASS_REQUIRE="never")
        with self.lock:
            if self.stopped.is_set():
                raise InterruptedError()
            try:
                child = subprocess.Popen(args, stdin=subprocess.PIPE if data else subprocess.DEVNULL,
                                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
            except OSError:
                return Capture("", 127, 0)
            self.children.add(child)
        buffer = bytearray()
        capped = False

        def drain():
            nonlocal capped
            with child.stdout as pipe:
                while chunk := pipe.read(8192):
                    room = 262144 - len(buffer)
                    buffer.extend(chunk[:room])
                    capped |= len(chunk) > room

        def feed():
            try:
                with child.stdin as pipe:
                    pipe.write(data)
            except (BrokenPipeError, OSError):
                pass

        writer = threading.Thread(target=feed, daemon=True) if data else None
        thread = threading.Thread(target=drain, daemon=True)
        thread.start()
        expired = False
        try:
            if writer:
                writer.start()
            try:
                child.wait(timeout=self.timeout)
            except subprocess.TimeoutExpired:
                expired = True
        finally:
            if child.poll() is None:
                child.kill()
            child.wait()
            thread.join()
            if writer and writer.ident:
                writer.join()
            with self.lock:
                self.children.discard(child)
        return Capture(buffer.decode("utf-8", "replace"), child.returncode,
                       round((time.monotonic() - started) * 1000), expired, capped)

