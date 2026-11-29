
import uuid
import pytest

from cryptography.exceptions import InvalidTag

from services.crypto import (
    encrypt_document,
    decrypt_document,
    calculate_hash
)


def test_encryption_decryption():

    document_id = str(uuid.uuid4())
    original = b"Confidential SDMS document."

    result = encrypt_document(original, document_id)

    assert result["ciphertext"] != original
    assert len(result["nonce"]) == 12
    assert len(result["wrapped_dek"]) == 40

    decrypted = decrypt_document(
        result["ciphertext"],
        result["wrapped_dek"],
        result["nonce"],
        result["ciphertext_hash"],
        document_id
    )

    assert decrypted == original


def test_unique_encryption():

    original = b"Same confidential document."
    document_id = str(uuid.uuid4())

    first = encrypt_document(original, document_id)
    second = encrypt_document(original, document_id)

    assert first["ciphertext"] != second["ciphertext"]
    assert first["nonce"] != second["nonce"]
    assert first["wrapped_dek"] != second["wrapped_dek"]


def test_modified_ciphertext():

    document_id = str(uuid.uuid4())

    result = encrypt_document(
        b"Confidential document",
        document_id
    )

    modified = bytearray(result["ciphertext"])
    modified[0] ^= 1

    with pytest.raises(ValueError):

        decrypt_document(
            bytes(modified),
            result["wrapped_dek"],
            result["nonce"],
            result["ciphertext_hash"],
            document_id
        )


def test_modified_ciphertext_with_recomputed_hash():

    document_id = str(uuid.uuid4())

    result = encrypt_document(
        b"Confidential document",
        document_id
    )

    modified = bytearray(result["ciphertext"])
    modified[0] ^= 1
    modified = bytes(modified)

    with pytest.raises(InvalidTag):

        decrypt_document(
            modified,
            result["wrapped_dek"],
            result["nonce"],
            calculate_hash(modified),
            document_id
        )


def test_wrong_document_id():

    document_id = str(uuid.uuid4())

    result = encrypt_document(
        b"Confidential document",
        document_id
    )

    with pytest.raises(InvalidTag):

        decrypt_document(
            result["ciphertext"],
            result["wrapped_dek"],
            result["nonce"],
            result["ciphertext_hash"],
            str(uuid.uuid4())
        )
