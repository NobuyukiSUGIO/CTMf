"""
Field-level Encryption

Encrypts sensitive fields of audit logs using AES-GCM.
The key is read from the AUDIT_ENCRYPTION_KEY environment variable.
If not set, encryption is skipped and data is stored in plaintext (for development environments).
"""

import base64

# Modules required for encryption (using standard library only)
import hashlib
import hmac
import json
import os
import struct
from typing import Optional

# Use cryptography library for AES encryption (fallback if unavailable)
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    _HAS_CRYPTOGRAPHY = True
except ImportError:
    _HAS_CRYPTOGRAPHY = False


ENVIRONMENT = os.getenv("ENVIRONMENT", "development")


def _get_encryption_key() -> Optional[bytes]:
    """Retrieve encryption key from environment variable (normalized to 32 bytes)"""
    key_str = os.getenv("AUDIT_ENCRYPTION_KEY", "")
    if not key_str:
        return None
    # Normalize to 32 bytes (AES-256) using SHA-256
    return hashlib.sha256(key_str.encode()).digest()


def encrypt_field(plaintext: str) -> str:
    """Encrypt a string with AES-GCM and return as Base64 encoded

    Args:
        plaintext: String to encrypt

    Returns:
        Encrypted Base64 string. Returns plaintext if encryption is unavailable.
        Encrypted data is identified by the "ENC:" prefix.
    """
    key = _get_encryption_key()
    if key is None or not _HAS_CRYPTOGRAPHY:
        return plaintext

    nonce = os.urandom(12)  # 96-bit nonce (AES-GCM recommended)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)

    # Concatenate nonce + ciphertext and Base64 encode
    encrypted = base64.b64encode(nonce + ciphertext).decode("ascii")
    return f"ENC:{encrypted}"


def decrypt_field(data: str) -> str:
    """Decrypt an encrypted field

    Args:
        data: Encrypted string with "ENC:" prefix, or plaintext

    Returns:
        Decrypted string. Returns "[encrypted data]" if decryption fails.
    """
    if not data or not data.startswith("ENC:"):
        return data  # Not encrypted (plaintext)

    key = _get_encryption_key()
    if key is None or not _HAS_CRYPTOGRAPHY:
        return (
            "[encrypted data - cannot decrypt because AUDIT_ENCRYPTION_KEY is not set]"
        )

    try:
        raw = base64.b64decode(data[4:])  # Remove "ENC:" prefix
        nonce = raw[:12]
        ciphertext = raw[12:]
        aesgcm = AESGCM(key)
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        return plaintext.decode("utf-8")
    except Exception:
        return "[encrypted data - decryption failed]"


def encrypt_json(data: dict) -> str:
    """Convert dictionary to JSON string and then encrypt"""
    plaintext = json.dumps(data, ensure_ascii=False)
    return encrypt_field(plaintext)


def decrypt_json(data: str) -> Optional[dict]:
    """Decrypt an encrypted JSON string and convert to dictionary"""
    plaintext = decrypt_field(data)
    if plaintext.startswith("[encrypted data"):
        return {"_encrypted": True, "_message": plaintext}
    try:
        return json.loads(plaintext)
    except (json.JSONDecodeError, TypeError):
        return None


def is_encryption_available() -> bool:
    """Return whether encryption is available"""
    return _HAS_CRYPTOGRAPHY and _get_encryption_key() is not None
