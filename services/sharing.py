from database.connection import get_db_connection
from services.documents import DocumentAccessError


ALLOWED_ROLES = {"editor", "viewer"}


def require_owner(cursor, document_id, owner_id):

    cursor.execute(
        """
        SELECT id, owner_id, original_filename
        FROM documents
        WHERE id = %s
        FOR UPDATE
        """,
        (document_id,)
    )

    document = cursor.fetchone()

    if not document or document["owner_id"] != owner_id:
        raise DocumentAccessError(
            "Document unavailable or access denied."
        )

    return document


def share_document(document_id, owner_id, email, role, *, return_details=False):

    if role not in ALLOWED_ROLES:
        raise ValueError("Invalid permission role.")

    email = email.strip().lower()

    if not email or len(email) > 255:
        raise ValueError("Enter a valid email address.")

    connection = get_db_connection()

    try:

        with connection.cursor() as cursor:

            require_owner(cursor, document_id, owner_id)

            cursor.execute(
                """
                SELECT id, username, email
                FROM users
                WHERE email = %s AND is_active = 1
                """,
                (email,)
            )

            recipient = cursor.fetchone()

            if not recipient:
                raise ValueError(
                    "No active account found with this email."
                )

            if recipient["id"] == owner_id:
                raise ValueError(
                    "You already own this document."
                )

            cursor.execute(
                """
                SELECT id, permission_role
                FROM document_permissions
                WHERE document_id = %s AND user_id = %s
                """,
                (document_id, recipient["id"])
            )

            existing = cursor.fetchone()

            if existing:

                cursor.execute(
                    """
                    UPDATE document_permissions
                    SET permission_role = %s,
                        granted_by = %s,
                        granted_at = CURRENT_TIMESTAMP(6)
                    WHERE id = %s
                    """,
                    (role, owner_id, existing["id"])
                )

            else:

                cursor.execute(
                    """
                    INSERT INTO document_permissions (
                        document_id,
                        user_id,
                        permission_role,
                        granted_by
                    )
                    VALUES (%s, %s, %s, %s)
                    """,
                    (
                        document_id,
                        recipient["id"],
                        role,
                        owner_id
                    )
                )

        connection.commit()

        if return_details:
            previous = existing["permission_role"] if existing else None
            return {
                "username": recipient["username"],
                "recipient_id": recipient["id"],
                "previous_role": previous,
                "action": ("ACCESS_GRANTED" if not existing else
                           "PERMISSION_CHANGED" if previous != role else
                           "PERMISSION_REAFFIRMED")
            }
        return recipient["username"]

    except Exception:

        connection.rollback()
        raise

    finally:
        connection.close()


def get_shared_users(document_id, owner_id):

    connection = get_db_connection()

    try:

        with connection.cursor() as cursor:

            document = require_owner(
                cursor, document_id, owner_id
            )

            cursor.execute(
                """
                SELECT
                    p.user_id,
                    p.permission_role,
                    p.granted_at,
                    u.username,
                    u.email,
                    u.is_active
                FROM document_permissions AS p
                JOIN users AS u ON p.user_id = u.id
                WHERE p.document_id = %s
                ORDER BY p.granted_at DESC
                """,
                (document_id,)
            )

            users = cursor.fetchall()

        return document, users

    finally:
        connection.close()


def revoke_access(document_id, owner_id, recipient_id):

    connection = get_db_connection()

    try:

        with connection.cursor() as cursor:

            require_owner(cursor, document_id, owner_id)

            cursor.execute(
                """
                DELETE FROM document_permissions
                WHERE document_id = %s
                  AND user_id = %s
                """,
                (document_id, recipient_id)
            )

            removed = cursor.rowcount

        connection.commit()

        return removed > 0

    except Exception:

        connection.rollback()
        raise

    finally:
        connection.close()
