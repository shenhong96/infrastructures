"""Certificates for tests, made for each run: never commit any."""
import datetime

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
except ImportError:  # ci has it through ansible-core
    x509 = None

HOUR = datetime.timedelta(hours=1)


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

    def root_pem(self):
        return self.root.public_bytes(serialization.Encoding.PEM)

    def leaf(self, folder, cn, usage=x509 and x509.ExtendedKeyUsageOID.CLIENT_AUTH, **life):
        folder.mkdir(exist_ok=True)
        key = ec.generate_private_key(ec.SECP256R1())
        crt = self.sign(cn, key.public_key(), "Int", self.key, usage=usage, **life)
        pem = lambda c: c.public_bytes(serialization.Encoding.PEM)
        (folder / "tls.key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                           serialization.NoEncryption()))
        (folder / "tls.crt").write_bytes(pem(crt) + pem(self.intermediate))
        (folder / "root_ca.crt").write_bytes(self.root_pem())
        return folder
