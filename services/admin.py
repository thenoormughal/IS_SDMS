
from database.connection import get_db_connection


class AdminAccessError(Exception):
    pass


def is_admin(user):

    return bool(
        user and user.get("system_role") == "admin"
    )


def require_admin(cursor, admin_id):

    cursor.execute(
        """
        SELECT id, system_role, is_active
        FROM users
        WHERE id = %s
        FOR UPDATE
        """,
        (admin_id,)
    )

    user = cursor.fetchone()

    if not is_admin(user) or not user["is_active"]:
        raise AdminAccessError("Administrator access required.")


def get_admin_statistics():

    connection = get_db_connection()

    try:

        with connection.cursor() as cursor:

            queries = {
                "total_users":
                    "SELECT COUNT(*) AS total FROM users",

                "active_users":
                    "SELECT COUNT(*) AS total FROM users WHERE is_active = 1",

                "inactive_users":
                    "SELECT COUNT(*) AS total FROM users WHERE is_active = 0",

                "total_documents":
                    "SELECT COUNT(*) AS total FROM documents",

                "total_permissions":
                    "SELECT COUNT(*) AS total FROM document_permissions",

                "total_audit_logs":
                    "SELECT COUNT(*) AS total FROM audit_logs",

                "denied_attempts":
                    "SELECT COUNT(*) AS total FROM audit_logs WHERE outcome = 'DENIED'",

                "failed_events":
                    "SELECT COUNT(*) AS total FROM audit_logs WHERE outcome = 'FAILED'"
            }

            statistics = {}

            for name, query in queries.items():

                cursor.execute(query)
                statistics[name] = cursor.fetchone()["total"]

            return statistics

    finally:
        connection.close()


def get_users():

    connection = get_db_connection()

    try:

        with connection.cursor() as cursor:

            cursor.execute(
                """
                SELECT id, username, email,
                       system_role, is_active, created_at
                FROM users
                ORDER BY created_at DESC
                """
            )

            return cursor.fetchall()

    finally:
        connection.close()


def set_user_status(admin_id, user_id, active):

    if active not in (0, 1):
        raise ValueError("Invalid account status.")

    if admin_id == user_id:
        raise ValueError("You cannot deactivate your own account.")

    connection = get_db_connection()

    try:

        with connection.cursor() as cursor:

            require_admin(cursor, admin_id)

            cursor.execute(
                """
                SELECT id, system_role
                FROM users
                WHERE id = %s
                FOR UPDATE
                """,
                (user_id,)
            )

            target = cursor.fetchone()

            if not target:
                raise ValueError("User account not found.")

            if target["system_role"] == "admin":
                raise ValueError(
                    "Administrator accounts cannot be modified here."
                )

            cursor.execute(
                """
                UPDATE users
                SET is_active = %s
                WHERE id = %s
                """,
                (active, user_id)
            )

            if active == 0:

                cursor.execute(
                    """
                    DELETE FROM user_sessions
                    WHERE user_id = %s
                    """,
                    (user_id,)
                )

        connection.commit()

    except Exception:

        connection.rollback()
        raise

    finally:
        connection.close()
