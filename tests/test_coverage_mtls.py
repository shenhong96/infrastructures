"""The coverage API's second listener (coverage.py, mtls_server): who gets in, and that nothing about it
can hurt the plain port. Certificates are made here, for each run."""
import contextlib
import datetime
import importlib.util
import io
import shutil
import socket
import ssl
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
except ImportError:  # ci has it through ansible-core
    x509 = None

SCRIPT = Path(__file__).resolve().parent.parent / "ansible/roles/vpn/files/coverage/coverage.py"
spec = importlib.util.spec_from_file_location("coverage_mtls_script", SCRIPT)
coverage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(coverage)

SERVER, CALLER = "coverage.mtls.home.arpa", "gateway.client.home.arpa"
HOUR = datetime.timedelta(hours=1)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class CA:
    """A root, and an intermediate that signs: what a step-ca certificate file holds."""
    def __init__(self):
        self.root_key, self.key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
        self.root = self.sign("Root", self.root_key.public_key(), "Root", self.root_key, ca=1)
        self.intermediate = self.sign("Int", self.key.public_key(), "Root", self.root_key, ca=0)

    @staticmethod
    def sign(cn, public, issuer, key, ca=None, usage=None, start=-HOUR, end=HOUR):
        name = lambda n: x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, n)])
        now = datetime.datetime.now(datetime.timezone.utc)
        b = (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(name(issuer)).public_key(public)
             .serial_number(x509.random_serial_number()).not_valid_before(now + start).not_valid_after(now + end)
             .add_extension(x509.BasicConstraints(ca is not None, ca), True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), False))
        if ca is None:
            b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), False).add_extension(x509.ExtendedKeyUsage([usage]), False)
        else:
            b = b.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
        return b.sign(key, hashes.SHA256())

    def leaf(self, folder, cn, usage=x509 and x509.ExtendedKeyUsageOID.CLIENT_AUTH, **life):
        folder.mkdir(exist_ok=True)
        key = ec.generate_private_key(ec.SECP256R1())
        crt = self.sign(cn, key.public_key(), "Int", self.key, usage=usage, **life)
        pem = lambda c: c.public_bytes(serialization.Encoding.PEM)
        (folder / "tls.key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                           serialization.NoEncryption()))
        (folder / "tls.crt").write_bytes(pem(crt) + pem(self.intermediate))
        (folder / "root_ca.crt").write_bytes(pem(self.root))
        return folder


@unittest.skipIf(x509 is None, "needs cryptography")
class MtlsListener(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.tmp)
        cls.ca, cls.other = CA(), CA()

    def setUp(self):
        self.pki = Path(tempfile.mkdtemp(dir=self.tmp)) / "coverage"
        self.server_cert()
        self.log = io.StringIO()
        for p in (patch.object(coverage, "MTLS", self.pki), patch.object(coverage, "api_read", lambda path, q: f"read {path}"),
                  contextlib.redirect_stderr(self.log)):
            p.__enter__()
            self.addCleanup(p.__exit__, None, None, None)

    def server_cert(self, **life):
        return self.ca.leaf(self.pki, SERVER, x509.ExtendedKeyUsageOID.SERVER_AUTH, **life)

    def serve(self, allow="127.0.0.1", mtls_port=None):
        self.port, self.mtls_port = free_port(), mtls_port or free_port()
        threading.Thread(target=coverage.cmd_serve, daemon=True, args=(SimpleNamespace(
            bind="127.0.0.1", port=self.port, mtls_port=self.mtls_port, allow=[allow]), None)).start()
        for _ in range(100):
            with contextlib.suppress(OSError):
                return socket.create_connection(("127.0.0.1", self.port)).close()
            time.sleep(0.05)
        self.fail("the plain port never opened")

    def plain(self):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/coverage/shows", timeout=5) as r:
            return r.read()

    def client(self, cert=None, ca=None):
        c = ssl.create_default_context(cadata=(ca or self.ca).root.public_bytes(serialization.Encoding.PEM).decode())
        if cert:
            c.load_cert_chain(cert / "tls.crt", cert / "tls.key")
        return c

    def get(self, cert=None, ca=None, name=SERVER, context=None):
        """The answer, or b"" when the server hung up on us."""
        raw = socket.create_connection(("127.0.0.1", self.mtls_port), timeout=5)
        with (context or self.client(cert, ca)).wrap_socket(raw, server_hostname=name) as s:
            s.sendall(b"GET /coverage/shows HTTP/1.0\r\n\r\n")
            out = b""
            while chunk := s.recv(4096):
                out += chunk
            return out

    def gateway(self, **kw):
        return self.ca.leaf(self.tmp / "gateway", CALLER, **kw)

    def refused(self, reason, *args, **kw):
        """TLS 1.3 tells a client only after its handshake, so either step may see it."""
        self.log.truncate(0)
        with contextlib.suppress(ConnectionError, ssl.SSLError):
            self.assertEqual(self.get(*args, **kw), b"")
        for _ in range(100):
            if self.log.getvalue():
                break
            time.sleep(0.02)
        self.assertRegex(self.log.getvalue(), reason)
        self.assertIn(b"read /coverage/shows", self.plain())

    def test_the_gateway_gets_the_same_answer_on_both_ports(self):
        self.serve()
        head, _, body = self.get(self.gateway()).partition(b"\r\n\r\n")
        self.assertRegex(head, rb"^HTTP/1.0 200 ")
        self.assertEqual(body, self.plain())
        old = self.client(self.gateway())
        old.maximum_version = ssl.TLSVersion.TLSv1_2
        self.assertIn(b" 200 ", self.get(context=old))

    def test_everyone_else_is_refused(self):
        self.serve()
        leaf = lambda name, cn=CALLER, ca=self.ca, **kw: ca.leaf(self.tmp / name, cn, **kw)
        self.refused("PEER_DID_NOT_RETURN_A_CERTIFICATE")
        self.refused("CERTIFICATE_VERIFY_FAILED.*(unable to get|self.signed)", leaf("alien", ca=self.other))
        self.refused("CERTIFICATE_VERIFY_FAILED.*expired", leaf("expired", start=-3 * HOUR, end=-HOUR))
        self.refused("CERTIFICATE_VERIFY_FAILED.*(purpose|unsuitable)", leaf("server", usage=x509.ExtendedKeyUsageOID.SERVER_AUTH))
        for i, cn in enumerate(["hermes.client.home.arpa", CALLER.upper(), "x" + CALLER, CALLER + ".evil"]):
            self.refused("client certificate of another machine", leaf(f"wrong{i}", cn))

    def test_tls_1_1_is_refused(self):
        self.serve()
        old = self.client(self.gateway())
        with self.assertWarns(DeprecationWarning):
            old.minimum_version, old.maximum_version = ssl.TLSVersion.TLSv1_1, ssl.TLSVersion.TLSv1_1
        old.set_ciphers("DEFAULT:@SECLEVEL=0")
        with self.assertRaises((ssl.SSLError, ConnectionError)):
            self.get(context=old)

    def test_a_caller_from_another_address_is_dropped_before_tls(self):
        self.serve(allow="192.0.2.1")
        with self.assertRaises((ssl.SSLError, ConnectionError)):
            self.get(self.gateway())
        self.assertEqual(self.log.getvalue(), "")

    def test_the_client_refuses_a_wrong_server(self):
        self.serve()
        cert = self.gateway()
        for reason, kw in (("Hostname mismatch", {"name": "coverage.home.arpa"}), ("IP address mismatch", {"name": "127.0.0.1"}),
                           ("unable to get|self.signed", {"ca": self.other})):
            with self.subTest(reason), self.assertRaisesRegex(ssl.SSLCertVerificationError, reason):
                self.get(cert, **kw)
        self.server_cert(start=-3 * HOUR, end=-HOUR)
        with self.assertRaisesRegex(ssl.SSLCertVerificationError, "expired"):
            self.get(cert)

    def test_a_renewed_certificate_is_served_without_a_restart(self):
        self.serve()
        cert, serials = self.gateway(), []
        for _ in range(2):
            self.server_cert()
            raw = socket.create_connection(("127.0.0.1", self.mtls_port), timeout=5)
            with self.client(cert).wrap_socket(raw, server_hostname=SERVER) as s:
                serials.append(s.getpeercert()["serialNumber"])
        self.assertNotEqual(*serials)

    def test_missing_or_bad_files_do_not_hurt_the_plain_port(self):
        cert = self.gateway()
        shutil.rmtree(self.pki)
        self.serve()
        self.refused("FileNotFoundError", cert)
        self.server_cert()
        (self.pki / "tls.crt").write_text("garbage")
        self.refused("SSLError", cert)
        self.server_cert()
        self.assertIn(b" 200 ", self.get(cert))

    def test_a_taken_port_does_not_hurt_the_plain_port(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            s.listen()
            self.serve(mtls_port=s.getsockname()[1])
            self.assertIn(b"read ", self.plain())
        self.assertIn("mtls port not opened", self.log.getvalue())

    def test_silent_clients_block_nobody(self):
        self.serve()
        silent = [socket.create_connection(("127.0.0.1", self.mtls_port)) for _ in range(20)]
        silent[0].sendall(b"\x16\x03\x01")  # the start of a handshake
        try:
            start = time.monotonic()
            self.assertIn(b" 200 ", self.get(self.gateway()))
            self.assertIn(b"read ", self.plain())
            self.assertLess(time.monotonic() - start, 3)
        finally:
            for s in silent:
                s.close()

    def test_off_by_default(self):
        role = SCRIPT.parent.parent.parent
        self.assertRegex((role / "defaults/main.yml").read_text(), r"(?m)^vpn_coverage_mtls_port: 0$")
        self.assertIn("'mtls_port': vpn_coverage_mtls_port | int", (role / "templates/coverage-config.json.j2").read_text())
        with patch.object(coverage, "mtls_server") as made, patch("http.server.ThreadingHTTPServer"):
            coverage.cmd_serve(SimpleNamespace(bind="127.0.0.1", port=1, mtls_port=0, allow=["127.0.0.1"]), None)
        made.assert_not_called()


if __name__ == "__main__":
    unittest.main()
