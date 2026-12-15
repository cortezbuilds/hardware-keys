"""Short-lived X.509 profile for a single disposable PIV signing slot."""

from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding

from acceptance.isolation import Stop, require


def _check_key(key):
    require((isinstance(key, rsa.RSAPublicKey) and key.key_size == 2048) or
            (isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)),
            "unsupported-slot-key")


def _name(ca):
    return x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,
                                        "PIV Lab CA" if ca else "PIV Lab Signer")])


def _profile(key, issuer, ca):
    return [
        (x509.BasicConstraints(ca=ca, path_length=0 if ca else None), True),
        (x509.KeyUsage(digital_signature=not ca, content_commitment=False,
                       key_encipherment=False, data_encipherment=False, key_agreement=False,
                       key_cert_sign=ca, crl_sign=ca, encipher_only=False, decipher_only=False), True),
        (x509.SubjectKeyIdentifier.from_public_key(key), False),
        (x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer), False),
    ]


def generate(public_key):
    """Issue a one-day leaf. Return only the CA and leaf public certificates in DER."""
    _check_key(public_key)
    now = datetime.now(timezone.utc)
    issuer = ec.generate_private_key(ec.SECP256R1())

    def issue(key, ca):
        builder = (x509.CertificateBuilder().subject_name(_name(ca)).issuer_name(_name(True))
                   .serial_number(x509.random_serial_number()).public_key(key)
                   .not_valid_before(now - timedelta(minutes=5))
                   .not_valid_after(now + timedelta(days=2 if ca else 1)))
        for extension, critical in _profile(key, issuer.public_key(), ca):
            builder = builder.add_extension(extension, critical)
        return builder.sign(issuer, hashes.SHA256()).public_bytes(Encoding.DER)

    return issue(issuer.public_key(), True), issue(public_key, False)


def validate(ca_der, leaf_der, public_key):
    """Check our two-certificate profile against the caller's trusted CA and slot key."""
    _check_key(public_key)
    now = datetime.now(timezone.utc)
    try:
        root = x509.load_der_x509_certificate(ca_der)
        leaf = x509.load_der_x509_certificate(leaf_der)
        issuer = root.public_key()
        require(isinstance(issuer, ec.EllipticCurvePublicKey) and
                isinstance(issuer.curve, ec.SECP256R1), "certificate-issuer")
        for cert, ca in ((root, True), (leaf, False)):
            cert.verify_directly_issued_by(root)
            require(cert.not_valid_before_utc <= now < cert.not_valid_after_utc,
                    "certificate-validity")
            require(cert.subject == _name(ca) and isinstance(cert.signature_hash_algorithm,
                                                            hashes.SHA256), "certificate-profile")
            expected = _profile(cert.public_key(), issuer, ca)
            require(len(cert.extensions) == len(expected), "certificate-profile")
            for value, critical in expected:
                actual = cert.extensions.get_extension_for_oid(value.oid)
                require(actual.value == value and actual.critical == critical, "certificate-profile")
        require(leaf.public_key() == public_key, "certificate-key-mismatch")
        return leaf.not_valid_after_utc.isoformat()
    except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm, x509.InvalidVersion,
            x509.DuplicateExtension, x509.ExtensionNotFound, x509.UnsupportedGeneralNameType):
        raise Stop("invalid-certificate-chain") from None
