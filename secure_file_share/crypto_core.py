"""
Core Cryptographic Operations for Secure File Sharing System.
Uses the 'cryptography' library for production-grade primitives.
"""

import os
import base64
import hashlib
from pathlib import Path
from typing import Tuple, Optional, Dict, Any
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding, ed25519
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.x509 import (
    Name, NameAttribute, CertificateBuilder, random_serial_number
)
from cryptography.x509.oid import NameOID
from cryptography.hazmat.backends import default_backend


# ------------------------------------------------------------
# Key Generation & Management
# ------------------------------------------------------------

def generate_rsa_keypair(key_size: int = 2048) -> Tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )
    return private_key, private_key.public_key()


def generate_ecc_keypair(curve=ec.SECP256R1()) -> Tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
    private_key = ec.generate_private_key(curve, default_backend())
    return private_key, private_key.public_key()


def generate_ed25519_keypair() -> Tuple[ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey]:
    private_key = ed25519.Ed25519PrivateKey.generate()
    return private_key, private_key.public_key()


def serialize_private_key(private_key, password: Optional[bytes] = None) -> bytes:
    encryption = serialization.NoEncryption()
    if password:
        encryption = serialization.BestAvailableEncryption(password)
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption
    )


def serialize_public_key(public_key) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )


def load_private_key(pem_data: bytes, password: Optional[bytes] = None):
    return serialization.load_pem_private_key(pem_data, password=password, backend=default_backend())


def load_public_key(pem_data: bytes):
    return serialization.load_pem_public_key(pem_data, backend=default_backend())


# ------------------------------------------------------------
# Symmetric Encryption (Authenticated)
# ------------------------------------------------------------

def generate_aes_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def generate_chacha_key() -> bytes:
    return ChaCha20Poly1305.generate_key()


def encrypt_file_aes_gcm(file_path: str, key: bytes, associated_data: bytes = b"") -> Dict[str, Any]:
    """Encrypt a file using AES-256-GCM. Returns dict with ciphertext, nonce, tag info."""
    with open(file_path, "rb") as f:
        plaintext = f.read()

    aesgcm = AESGCM(key)
    nonce = os.urandom(12)  # 96-bit nonce recommended for GCM
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data)

    return {
        "algorithm": "AES-256-GCM",
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "associated_data": base64.b64encode(associated_data).decode() if associated_data else "",
        "original_size": len(plaintext)
    }


def decrypt_file_aes_gcm(enc_data: Dict[str, Any], key: bytes, output_path: str) -> bool:
    """Decrypt AES-GCM data. Returns True on success, False on authentication failure."""
    try:
        nonce = base64.b64decode(enc_data["nonce"])
        ciphertext = base64.b64decode(enc_data["ciphertext"])
        associated_data = base64.b64decode(enc_data["associated_data"]) if enc_data.get("associated_data") else b""

        aesgcm = AESGCM(key)
        plaintext = aesgcm.decrypt(nonce, ciphertext, associated_data)

        with open(output_path, "wb") as f:
            f.write(plaintext)
        return True
    except Exception:
        return False


def encrypt_file_chacha20(file_path: str, key: bytes, associated_data: bytes = b"") -> Dict[str, Any]:
    """Encrypt a file using ChaCha20-Poly1305."""
    with open(file_path, "rb") as f:
        plaintext = f.read()

    chacha = ChaCha20Poly1305(key)
    nonce = os.urandom(12)
    ciphertext = chacha.encrypt(nonce, plaintext, associated_data)

    return {
        "algorithm": "ChaCha20-Poly1305",
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "associated_data": base64.b64encode(associated_data).decode() if associated_data else "",
        "original_size": len(plaintext)
    }


def decrypt_file_chacha20(enc_data: Dict[str, Any], key: bytes, output_path: str) -> bool:
    try:
        nonce = base64.b64decode(enc_data["nonce"])
        ciphertext = base64.b64decode(enc_data["ciphertext"])
        associated_data = base64.b64decode(enc_data["associated_data"]) if enc_data.get("associated_data") else b""

        chacha = ChaCha20Poly1305(key)
        plaintext = chacha.decrypt(nonce, ciphertext, associated_data)

        with open(output_path, "wb") as f:
            f.write(plaintext)
        return True
    except Exception:
        return False


# ------------------------------------------------------------
# Hashing & Integrity
# ------------------------------------------------------------

def sha256_file(file_path: str) -> str:
    """Compute SHA-256 hash of a file."""
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ------------------------------------------------------------
# RSA-OAEP Key Wrapping
# ------------------------------------------------------------

def rsa_oaep_encrypt(public_key: rsa.RSAPublicKey, data: bytes) -> bytes:
    return public_key.encrypt(
        data,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )


def rsa_oaep_decrypt(private_key: rsa.RSAPrivateKey, ciphertext: bytes) -> bytes:
    return private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )


# ------------------------------------------------------------
# ECDH Key Agreement
# ------------------------------------------------------------

def ecdh_shared_secret(private_key: ec.EllipticCurvePrivateKey,
                       peer_public_key: ec.EllipticCurvePublicKey) -> bytes:
    return private_key.exchange(ec.ECDH(), peer_public_key)


def derive_key_from_shared_secret(shared_secret: bytes, length: int = 32, info: bytes = b"file-encryption") -> bytes:
    """HKDF to derive a symmetric key from ECDH shared secret."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=None,
        info=info,
        backend=default_backend()
    )
    return hkdf.derive(shared_secret)


# ------------------------------------------------------------
# Digital Signatures
# ------------------------------------------------------------

def sign_data_rsa(private_key: rsa.RSAPrivateKey, data: bytes) -> bytes:
    """Sign with RSA-PSS."""
    return private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )


def verify_signature_rsa(public_key: rsa.RSAPublicKey, data: bytes, signature: bytes) -> bool:
    try:
        public_key.verify(
            signature,
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False


def sign_data_ed25519(private_key: ed25519.Ed25519PrivateKey, data: bytes) -> bytes:
    return private_key.sign(data)


def verify_signature_ed25519(public_key: ed25519.Ed25519PublicKey, data: bytes, signature: bytes) -> bool:
    try:
        public_key.verify(signature, data)
        return True
    except Exception:
        return False


# ------------------------------------------------------------
# Simple Self-Signed Certificate (for demonstration)
# ------------------------------------------------------------

def create_self_signed_cert(private_key, public_key, common_name: str = "Demo User",
                            days_valid: int = 365) -> bytes:
    """Create a simple self-signed X.509 certificate binding identity to public key."""
    subject = issuer = Name([
        NameAttribute(NameOID.COUNTRY_NAME, "PK"),
        NameAttribute(NameOID.ORGANIZATION_NAME, "University Demo"),
        NameAttribute(NameOID.COMMON_NAME, common_name),
    ])

    builder = CertificateBuilder()
    builder = builder.subject_name(subject)
    builder = builder.issuer_name(issuer)
    builder = builder.public_key(public_key)
    builder = builder.serial_number(random_serial_number())
    builder = builder.not_valid_before(datetime.now(timezone.utc))
    builder = builder.not_valid_after(datetime.now(timezone.utc) + timedelta(days=days_valid))

    certificate = builder.sign(private_key, hashes.SHA256(), default_backend())
    return certificate.public_bytes(serialization.Encoding.PEM)


def load_certificate(pem_data: bytes):
    from cryptography import x509
    return x509.load_pem_x509_certificate(pem_data, default_backend())


def verify_certificate_basic(cert) -> Tuple[bool, str]:
    """Basic validity check (not full PKI)."""
    now = datetime.now(timezone.utc)
    # Compatibility with different cryptography library versions
    not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
    not_after  = getattr(cert, "not_valid_after_utc", None)  or cert.not_valid_after.replace(tzinfo=timezone.utc)
    if now < not_before:
        return False, "Certificate is not yet valid"
    if now > not_after:
        return False, "Certificate has expired"
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    return True, f"Certificate valid for: {cn}"


# ------------------------------------------------------------
# Educational Math Helpers
# ------------------------------------------------------------

def gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return a


def mod_inverse(a: int, m: int) -> Optional[int]:
    """Extended Euclidean Algorithm for modular inverse."""
    if gcd(a, m) != 1:
        return None
    # Extended Euclidean
    m0, x0, x1 = m, 0, 1
    while a > 1:
        q = a // m
        m, a = a % m, m
        x0, x1 = x1 - q * x0, x0
    return x1 + m0 if x1 < 0 else x1


def mod_exp(base: int, exp: int, mod: int) -> int:
    """Fast modular exponentiation."""
    return pow(base, exp, mod)


def demonstrate_math() -> str:
    """Return a multi-line string explaining the math demos."""
    lines = []
    lines.append("=== Cryptographic Mathematics Demonstration ===\n")

    # GCD
    a, b = 48, 18
    lines.append(f"1. GCD({a}, {b}) = {gcd(a, b)}")
    lines.append("   Used in RSA key generation (checking coprimality).\n")

    # Modular Inverse
    a, m = 7, 26
    inv = mod_inverse(a, m)
    lines.append(f"2. Modular Inverse of {a} mod {m} = {inv}")
    lines.append(f"   Check: ({a} * {inv}) % {m} = {(a * inv) % m}")
    lines.append("   Critical for RSA private key derivation and decryption.\n")

    # Modular Exponentiation
    base, exp, mod = 7, 13, 17
    result = mod_exp(base, exp, mod)
    lines.append(f"3. Modular Exponentiation: {base}^{exp} mod {mod} = {result}")
    lines.append("   Core operation in RSA encryption/decryption and Diffie-Hellman.\n")

    # Finite field note
    lines.append("4. Finite Field Arithmetic (brief):")
    lines.append("   - Operations performed modulo a prime p (or irreducible polynomial for extension fields).")
    lines.append("   - ECC uses the group of points on an elliptic curve over a finite field.")
    lines.append("   - All addition/multiplication stay within the field → security & efficiency.")

    return "\n".join(lines)
