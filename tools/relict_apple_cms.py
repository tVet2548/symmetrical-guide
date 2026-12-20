"""Offline iPhone application CMS profile. Never grants platform privileges."""
import hashlib
from pathlib import Path
import tempfile

# https://www.apple.com/appleca/AppleIncRootCertificate.cer (DER)
ROOT_SHA256 = "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024"


def check_profile(signers, certificates, root):
    # Security-58286.70.7 SecPolicyCreateiPhoneApplicationSigning, production.
    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    def cn(name):
        return [attr.value for attr in name.get_attributes_for_oid(NameOID.COMMON_NAME)]

    leaves = x509.load_pem_x509_certificates(signers)
    if len(leaves) != 1:
        raise ValueError("expected one CMS signer")
    leaf = leaves[0]
    others = [cert for cert in x509.load_pem_x509_certificates(certificates)
              if cert not in (leaf, root)]
    if (len(others) != 1 or leaf == root or
            cn(leaf.subject) != ["Apple iPhone OS Application Signing"] or
            cn(others[0].subject) != ["Apple iPhone Certification Authority"]):
        raise ValueError("unexpected iPhone application signing chain")
    leaf.verify_directly_issued_by(others[0])
    others[0].verify_directly_issued_by(root)
    try:
        leaf.extensions.get_extension_for_oid(x509.ObjectIdentifier("1.2.840.113635.100.6.1.3"))
    except x509.ExtensionNotFound as exc:
        raise ValueError("missing production iPhone application marker") from exc
    for ext in leaf.extensions:
        value = ext.value
        if isinstance(value, x509.BasicConstraints) and value.ca:
            raise ValueError("CA certificate cannot sign applications")
        if isinstance(value, x509.KeyUsage) and not value.digital_signature:
            raise ValueError("signer lacks digitalSignature")
        if isinstance(value, x509.ExtendedKeyUsage) and not any(
                oid in value for oid in (ExtendedKeyUsageOID.CODE_SIGNING,
                                         ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE)):
            raise ValueError("signer EKU excludes code signing")


def inspect_cms(cd, slots, flags, root_path, verify_cms):
    wrapper = slots.get(0x10000)
    if wrapper is None:
        return "missing"
    if wrapper[:4] != bytes.fromhex("fade0b01"):
        raise ValueError("invalid CMS wrapper")
    cms = wrapper[8:]  # parse_superblob already bounded and checked the length.
    if not cms:
        return "empty (0 payload bytes)"
    if flags & 2:
        raise ValueError("ad hoc directory with nonempty CMS")
    if root_path is None:
        raise ValueError("CMS requires --apple-root with Apple Root CA DER")
    der = root_path.read_bytes()
    if hashlib.sha256(der).hexdigest() != ROOT_SHA256:
        raise ValueError("unexpected Apple Root CA fingerprint")
    try:
        from cryptography import x509
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives.serialization import Encoding
    except ImportError as exc:
        raise ValueError("CMS policy requires Python cryptography >= 40") from exc

    root = x509.load_der_x509_certificate(der)
    with tempfile.TemporaryDirectory() as tmp:
        anchor = Path(tmp) / "root.pem"
        anchor.write_bytes(root.public_bytes(Encoding.PEM))
        signers, certs = verify_cms(cd, cms, anchor)
    try:
        check_profile(signers, certs, root)
    except (InvalidSignature, UnsupportedAlgorithm, x509.DuplicateExtension,
            x509.UnsupportedGeneralNameType) as exc:
        raise ValueError("unsupported or invalid CMS certificate chain") from exc
    return "verified"
