"""Temporary certificates exercise the profile without trusting test roots in Relict."""
from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import runpy
import struct
import tempfile
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, pkcs7

import relict_apple_cms as policy

verify = runpy.run_path(str(Path(__file__).with_name("verify-macho-signature.py")))["verify_cms"]


def issue(name, parent=None, *, ca=True, marker=True, expired=False, wrong_usage=False):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .issuer_name(parent[0].subject if parent else subject)
            .not_valid_before(now - timedelta(days=3))
            .not_valid_after(now + timedelta(days=-1 if expired else 1))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=not ca,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=ca,
                    crl_sign=ca,
                    encipher_only=False,
                    decipher_only=False,
                ),
                True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    parent[0].public_key() if parent else key.public_key()
                ),
                False,
            ))
    if not ca:
        eku = x509.ExtendedKeyUsageOID
        usage = eku.SERVER_AUTH if wrong_usage else eku.CODE_SIGNING
        cert = cert.add_extension(x509.ExtendedKeyUsage([usage]), False)
        if marker:
            oid = x509.ObjectIdentifier("1.2.840.113635.100.6.1.3")
            cert = cert.add_extension(x509.UnrecognizedExtension(oid, b"\x05\x00"), False)
    return cert.sign(parent[1] if parent else key, hashes.SHA256()), key


class PolicyTests(unittest.TestCase):
    def test_signer_and_policy(self):
        root = issue("Temporary test root")
        issuer = issue("Apple iPhone Certification Authority", root)
        cd = b"test directory"
        der = root[0].public_bytes(Encoding.DER)

        def signed(**kwargs):
            leaf, key = issue("Apple iPhone OS Application Signing", issuer, ca=False, **kwargs)
            # Keep add_certificate() after add_signer(): cryptography <42 drops
            # _additional_certs accumulated before add_signer().
            cms = (pkcs7.PKCS7SignatureBuilder().set_data(cd)
                   .add_signer(leaf, key, hashes.SHA256())
                   .add_certificate(issuer[0])
                   .sign(Encoding.DER, [
                       pkcs7.PKCS7Options.DetachedSignature, pkcs7.PKCS7Options.Binary]))
            return {0x10000: struct.pack(">II", 0xFADE0B01, len(cms) + 8) + cms}

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "anchor.der"
            path.write_bytes(der)
            slots = signed()
            with self.assertRaisesRegex(ValueError, "fingerprint"):
                policy.inspect_cms(cd, slots, 0, path, verify)
            with patch.object(policy, "ROOT_SHA256", hashlib.sha256(der).hexdigest()):
                self.assertEqual(policy.inspect_cms(cd, slots, 0, path, verify), "verified")
                with self.assertRaisesRegex(ValueError, "chain failed"):
                    policy.inspect_cms(cd + b"x", slots, 0, path, verify)
                for options, message in ((dict(marker=False), "production"),
                                         (dict(expired=True), "chain failed"),
                                         (dict(wrong_usage=True), "EKU")):
                    with self.subTest(options=options), self.assertRaisesRegex(ValueError, message):
                        policy.inspect_cms(cd, signed(**options), 0, path, verify)

    def test_wrapper(self):
        inspect = policy.inspect_cms
        self.assertEqual(inspect(b"", {}, 2, None, verify), "missing")
        with self.assertRaisesRegex(ValueError, "wrapper"):
            inspect(b"", {0x10000: bytes(8)}, 2, None, verify)
        with self.assertRaisesRegex(ValueError, "ad hoc"):
            inspect(b"", {0x10000: bytes.fromhex("fade0b010000000901")}, 2, None, verify)


if __name__ == "__main__":
    unittest.main()
