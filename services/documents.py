
import uuid
import io
import zipfile

from pathlib import Path
from werkzeug.utils import secure_filename
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap

from config import Config
from database.connection import get_db_connection
from services.crypto import encrypt_document, decrypt_document
from services.permissions import has_permission


MAX_FILE_SIZE = 10 * 1024 * 1024

ALLOWED_TYPES = {
    ".pdf": "application/pdf",
    ".txt": "text/plain",
    ".docx": (
        "application/vnd.openxmlformats-officedocument."
        "wordprocessingml.document"
    ),
    ".xlsx": (
        "application/vnd.openxmlformats-officedocument."
        "spreadsheetml.sheet"
    ),
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg"
}


class DocumentAccessError(Exception):
    pass


class DocumentIntegrityError(Exception):
    pass


def validate_file(file):

    if not file or not file.filename:
        raise ValueError("Please select a document.")

    filename = secure_filename(file.filename)

    if not filename or len(filename) > 255:
        raise ValueError("Invalid filename.")

    extension = Path(filename).suffix.lower()

    if extension not in ALLOWED_TYPES:
        raise ValueError("This file type is not allowed.")

    data = file.stream.read(MAX_FILE_SIZE + 1)

    if not data:
        raise ValueError("Empty files are not allowed.")

    if len(data) > MAX_FILE_SIZE:
        raise ValueError("File size must not exceed 10 MB.")

    if extension == ".pdf":
        valid = data.startswith(b"%PDF-")

    elif extension == ".png":
        valid = data.startswith(b"\x89PNG\r\n\x1a\n")

    elif extension in {".jpg", ".jpeg"}:
        valid = data.startswith(b"\xff\xd8\xff")

    elif extension == ".txt":
        try:
            data.decode("utf-8")
            valid = b"\x00" not in data
        except UnicodeDecodeError:
            valid = False

    elif extension in {".docx", ".xlsx"}:

        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:

                names = set(archive.namelist())

                required = (
                    "word/document.xml"
                    if extension == ".docx"
                    else "xl/workbook.xml"
                )

                valid = (
                    "[Content_Types].xml" in names
                    and required in names
                )

        except (zipfile.BadZipFile, OSError):
            valid = False

    else:
        valid = False

    if not valid:
        raise ValueError(
            "File content does not match its extension."
        )

    return filename, ALLOWED_TYPES[extension], data


def storage_path(storage_name):

    if Path(storage_name).name != storage_name:
        raise DocumentIntegrityError("Invalid storage reference.")

    root = Config.STORAGE_DIR.resolve()
    path = (root / storage_name).resolve()

    if path.parent != root:
        raise DocumentIntegrityError("Invalid storage location.")

    return path


def upload_document(file, owner_id):

    filename, mime_type, data = validate_file(file)

    document_id = str(uuid.uuid4())
    storage_name = document_id + ".enc"

    encrypted = encrypt_document(data, document_id)

    path = storage_path(storage_name)

    connection = get_db_connection()
    created = False

    try:

        with path.open("xb") as output:
            created = True
            output.write(encrypted["ciphertext"])

        with connection.cursor() as cursor:

            cursor.execute(
                """
                INSERT INTO documents (
                    id,
                    owner_id,
                    original_filename,
                    storage_name,
                    mime_type,
                    file_size,
                    wrapped_dek,
                    nonce,
                    ciphertext_hash
                )
                VALUES (%s, %s, %s, %s, %s,
                        %s, %s, %s, %s)
                """,
                (
                    document_id,
                    owner_id,
                    filename,
                    storage_name,
                    mime_type,
                    len(data),
                    encrypted["wrapped_dek"],
                    encrypted["nonce"],
                    encrypted["ciphertext_hash"]
                )
            )

        connection.commit()

        return document_id

    except Exception:

        connection.rollback()

        if created:
            path.unlink(missing_ok=True)

        raise

    finally:
        connection.close()


def list_documents(user_id):

    connection = get_db_connection()

    try:

        with connection.cursor() as cursor:

            cursor.execute(
                """
                SELECT
                    d.id,
                    d.original_filename,
                    d.file_size,
                    d.version,
                    d.created_at,
                    d.updated_at,
                    u.username AS owner_name,
                    CASE
                        WHEN d.owner_id = %s THEN 'owner'
                        ELSE p.permission_role
                    END AS access_role
                FROM documents AS d
                JOIN users AS u ON d.owner_id = u.id
                LEFT JOIN document_permissions AS p
                    ON d.id = p.document_id
                    AND p.user_id = %s
                WHERE d.owner_id = %s
                   OR p.user_id = %s
                ORDER BY d.created_at DESC
                """,
                (user_id, user_id, user_id, user_id)
            )

            return cursor.fetchall()

    finally:
        connection.close()


def download_document(document_id, user_id):

    connection = get_db_connection()

    try:

        with connection.cursor() as cursor:

            if not has_permission(
                cursor, document_id, user_id, "download"
            ):
                raise DocumentAccessError(
                    "Document unavailable or access denied."
                )

            cursor.execute(
                """
                SELECT id, original_filename, storage_name,
                       mime_type, wrapped_dek, nonce,
                       ciphertext_hash
                FROM documents
                WHERE id = %s
                """,
                (document_id,)
            )

            document = cursor.fetchone()

            if not document:
                raise DocumentAccessError(
                    "Document unavailable or access denied."
                )

        try:

            path = storage_path(document["storage_name"])

            with path.open("rb") as source:
                ciphertext = source.read(MAX_FILE_SIZE + 17)

            if len(ciphertext) > MAX_FILE_SIZE + 16:
                raise ValueError("Invalid ciphertext size.")

            plaintext = decrypt_document(
                ciphertext,
                document["wrapped_dek"],
                document["nonce"],
                document["ciphertext_hash"],
                document["id"]
            )

        except (OSError, ValueError, InvalidTag, InvalidUnwrap):

            raise DocumentIntegrityError(
                "Document integrity verification failed."
            )

        return (
            plaintext,
            document["original_filename"],
            document["mime_type"]
        )

    finally:
        connection.close()


def delete_document(document_id, user_id):

    connection = get_db_connection()

    try:

        with connection.cursor() as cursor:

            cursor.execute(
                """
                SELECT owner_id, storage_name
                FROM documents
                WHERE id = %s
                FOR UPDATE
                """,
                (document_id,)
            )

            document = cursor.fetchone()

            if not document or document["owner_id"] != user_id:
                raise DocumentAccessError(
                    "Document unavailable or access denied."
                )

            path = storage_path(document["storage_name"])

            cursor.execute(
                """
                DELETE FROM document_permissions
                WHERE document_id = %s
                """,
                (document_id,)
            )

            cursor.execute(
                """
                DELETE FROM documents
                WHERE id = %s AND owner_id = %s
                """,
                (document_id, user_id)
            )

        connection.commit()

        path.unlink(missing_ok=True)

    except Exception:

        connection.rollback()
        raise

    finally:
        connection.close()

def update_document(document_id, user_id, file):

    filename, mime_type, data = validate_file(file)

    connection = get_db_connection()

    new_path = None
    old_path = None
    created = False
    committed = False

    try:

        with connection.cursor() as cursor:

            cursor.execute(
                """
                SELECT id, owner_id, storage_name, version
                FROM documents
                WHERE id = %s
                FOR UPDATE
                """,
                (document_id,)
            )

            document = cursor.fetchone()

            if not document or not has_permission(
                cursor, document_id, user_id, "update"
            ):
                raise DocumentAccessError(
                    "Document unavailable or access denied."
                )

            encrypted = encrypt_document(data, document_id)

            new_storage_name = str(uuid.uuid4()) + ".enc"

            new_path = storage_path(new_storage_name)
            old_path = storage_path(document["storage_name"])

            with new_path.open("xb") as output:

                created = True
                output.write(encrypted["ciphertext"])

            cursor.execute(
                """
                UPDATE documents
                SET original_filename = %s,
                    storage_name = %s,
                    mime_type = %s,
                    file_size = %s,
                    wrapped_dek = %s,
                    nonce = %s,
                    ciphertext_hash = %s,
                    version = version + 1
                WHERE id = %s
                """,
                (
                    filename,
                    new_storage_name,
                    mime_type,
                    len(data),
                    encrypted["wrapped_dek"],
                    encrypted["nonce"],
                    encrypted["ciphertext_hash"],
                    document_id
                )
            )

        connection.commit()
        committed = True

    except Exception:

        connection.rollback()

        if created and not committed:
            new_path.unlink(missing_ok=True)

        raise

    finally:
        connection.close()

    if committed and old_path:

        try:
            old_path.unlink(missing_ok=True)
        except OSError:
            import logging
            logging.exception(
                "Old encrypted file cleanup failed."
            )

    return document["version"] + 1

