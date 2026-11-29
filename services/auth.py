
import bcrypt
import hashlib
import secrets
import re

from datetime import datetime, timedelta, timezone
from pymysql.err import IntegrityError
from database.connection import get_db_connection
from config import Config


def hash_password(password):
    return bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt(rounds=12)
    ).decode("utf-8")


def verify_password(password, password_hash):
    try:
        return bcrypt.checkpw(
            password.encode("utf-8"),
            password_hash.encode("utf-8")
        )
    except (ValueError, TypeError):
        return False


def validate_registration(username, email, password, confirm_password):

    if not re.fullmatch(r"[A-Za-z0-9_]{3,50}", username):
        return "Username must contain 3-50 letters, numbers or underscores."

    if len(email) > 255 or not re.fullmatch(
        r"[^@\s]+@[^@\s]+\.[^@\s]+", email
    ):
        return "Enter a valid email address."

    if len(password) < 12:
        return "Password must contain at least 12 characters."

    if len(password.encode("utf-8")) > 72:
        return "Password exceeds the supported length."

    if not re.search(r"[A-Z]", password):
        return "Password must contain an uppercase letter."

    if not re.search(r"[a-z]", password):
        return "Password must contain a lowercase letter."

    if not re.search(r"[0-9]", password):
        return "Password must contain a number."

    if not re.search(r"[^A-Za-z0-9\s]", password):
        return "Password must contain a special character."

    if password != confirm_password:
        return "Passwords do not match."

    return None


def register_user(username, email, password):

    password_hash = hash_password(password)
    connection = get_db_connection()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO users
                (username, email, password_hash, system_role)
                VALUES (%s, %s, %s, 'user')
                """,
                (username, email.lower(), password_hash)
            )

        connection.commit()
        return True, "Account created successfully."

    except IntegrityError:
        connection.rollback()
        return False, "Username or email already exists."

    finally:
        connection.close()


def authenticate_user(email, password):

    if len(password.encode("utf-8")) > 72:
        return None

    connection = get_db_connection()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT id, username, email, password_hash,
                       system_role, is_active
                FROM users
                WHERE email = %s
                """,
                (email.lower(),)
            )

            user = cursor.fetchone()

        if not user:
            return None

        if not verify_password(password, user["password_hash"]):
            return None

        if not user["is_active"]:
            return None

        user.pop("password_hash", None)
        return user

    finally:
        connection.close()


def hash_token(token):
    return hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()


def create_session(user_id):

    token = secrets.token_urlsafe(32)
    token_hash = hash_token(token)

    expires_at = (
        datetime.now(timezone.utc)
        + timedelta(hours=Config.SESSION_HOURS)
    ).replace(tzinfo=None)

    connection = get_db_connection()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO user_sessions
                (token_hash, user_id, expires_at)
                VALUES (%s, %s, %s)
                """,
                (token_hash, user_id, expires_at)
            )

        connection.commit()
        return token

    finally:
        connection.close()


def get_session_user(token):

    if not token:
        return None

    connection = get_db_connection()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT u.id, u.username, u.email,
                       u.system_role, u.is_active
                FROM user_sessions AS s
                JOIN users AS u ON s.user_id = u.id
                WHERE s.token_hash = %s
                  AND s.expires_at > UTC_TIMESTAMP(6)
                  AND u.is_active = 1
                """,
                (hash_token(token),)
            )

            return cursor.fetchone()

    finally:
        connection.close()


def destroy_session(token):

    if not token:
        return

    connection = get_db_connection()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                DELETE FROM user_sessions
                WHERE token_hash = %s
                """,
                (hash_token(token),)
            )

        connection.commit()

    finally:
        connection.close()
