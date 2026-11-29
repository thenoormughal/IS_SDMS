
import secrets
import hashlib
import hmac

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import (
    aes_key_wrap,
    aes_key_unwrap
)

from config import Config


def generate_document_key():
    return secrets.token_bytes(32)


def generate_nonce():
    return secrets.token_bytes(12)


def calculate_hash(data):
    return hashlib.sha256(data).hexdigest()


def verify_integrity(data, expected_hash):

    actual_hash = calculate_hash(data)

    return hmac.compare_digest(
        actual_hash,
        expected_hash
    )


def wrap_document_key(document_key):

    return aes_key_wrap(
        Config.MASTER_KEY,
        document_key
    )


def unwrap_document_key(wrapped_key):

    return aes_key_unwrap(
        Config.MASTER_KEY,
        wrapped_key
    )


def encrypt_document(file_data, document_id):

    document_key = generate_document_key()
    nonce = generate_nonce()

    aes = AESGCM(document_key)

    associated_data = document_id.encode("utf-8")

    ciphertext = aes.encrypt(
        nonce,
        file_data,
        associated_data
    )

    wrapped_key = wrap_document_key(document_key)

    ciphertext_hash = calculate_hash(ciphertext)

    return {
        "ciphertext": ciphertext,
        "wrapped_dek": wrapped_key,
        "nonce": nonce,
        "ciphertext_hash": ciphertext_hash
    }


def decrypt_document(
    ciphertext,
    wrapped_dek,
    nonce,
    expected_hash,
    document_id
):

    if not verify_integrity(ciphertext, expected_hash):
        raise ValueError(
            "Document integrity verification failed."
        )

    document_key = unwrap_document_key(wrapped_dek)

    aes = AESGCM(document_key)

    associated_data = document_id.encode("utf-8")

    plaintext = aes.decrypt(
        nonce,
        ciphertext,
        associated_data
    )

    return plaintext
