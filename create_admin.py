
from getpass import getpass

from database.connection import get_db_connection
from services.auth import hash_password, validate_registration
from services.audit import log_event


def create_admin():

    print("\nSDMS Administrator Setup\n")

    username = input("Admin username: ").strip()
    email = input("Admin email: ").strip().lower()

    password = getpass("Admin password: ")
    confirm_password = getpass("Confirm password: ")

    error = validate_registration(
        username,
        email,
        password,
        confirm_password
    )

    if error:
        print(error)
        return

    connection = get_db_connection()

    try:

        with connection.cursor() as cursor:

            cursor.execute(
                """
                SELECT id FROM users
                WHERE username = %s OR email = %s
                """,
                (username, email)
            )

            if cursor.fetchone():
                print("Username or email already exists.")
                return

            cursor.execute(
                """
                INSERT INTO users (
                    username,
                    email,
                    password_hash,
                    system_role,
                    is_active
                )
                VALUES (%s, %s, %s, 'admin', 1)
                """,
                (
                    username,
                    email,
                    hash_password(password)
                )
            )

            admin_id = cursor.lastrowid

        connection.commit()

    except Exception:

        connection.rollback()
        raise

    finally:
        connection.close()

    print("Administrator account created successfully.")

    log_event(
        action="ADMIN_ACCOUNT_CREATED",
        outcome="SUCCESS",
        target_id=admin_id,
        details="Administrator created through local setup script."
    )


if __name__ == "__main__":
    create_admin()
