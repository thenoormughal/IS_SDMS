
import hashlib
import hmac
import json
import os

from pathlib import Path
from datetime import datetime, timezone
from contextlib import contextmanager

from config import Config
from database.connection import get_db_connection


GENESIS_HASH = "0" * 64

LOCK_NAME = "sdms_audit_chain_v1"

CHECKPOINT_PATH = (
    Path(__file__).resolve().parent.parent
    / "instance"
    / "audit_checkpoint.json"
)

AUDIT_FIELDS = (
    "actor_id",
    "actor_username",
    "action",
    "target_id",
    "outcome",
    "ip_address",
    "details",
    "created_at",
    "prev_hash"
)

ALLOWED_OUTCOMES = {
    "SUCCESS",
    "DENIED",
    "FAILED",
    "TAMPER_ALERT"
}


class AuditIntegrityError(Exception):
    pass


def canonical_json(data):

    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    ).encode("utf-8")


def calculate_audit_hash(record):

    payload = {
        field: record.get(field)
        for field in AUDIT_FIELDS
    }

    timestamp = payload["created_at"]

    if isinstance(timestamp, datetime):

        payload["created_at"] = timestamp.isoformat(
            timespec="microseconds"
        )

    return hmac.new(
        Config.AUDIT_KEY,
        b"SDMS-AUDIT-V1:" + canonical_json(payload),
        hashlib.sha256
    ).hexdigest()


def checkpoint_signature(payload):

    return hmac.new(
        Config.AUDIT_KEY,
        b"SDMS-CHECKPOINT-V1:" + canonical_json(payload),
        hashlib.sha256
    ).hexdigest()


def save_checkpoint(record_id, current_hash):

    CHECKPOINT_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    payload = {
        "last_id": record_id,
        "last_hash": current_hash
    }

    checkpoint = {
        **payload,
        "signature": checkpoint_signature(payload)
    }

    temporary = CHECKPOINT_PATH.with_suffix(".tmp")

    with temporary.open("w", encoding="utf-8") as output:

        json.dump(checkpoint, output)
        output.flush()
        os.fsync(output.fileno())

    os.replace(temporary, CHECKPOINT_PATH)


def load_checkpoint():

    if not CHECKPOINT_PATH.exists():
        return None

    try:

        checkpoint = json.loads(
            CHECKPOINT_PATH.read_text(encoding="utf-8")
        )

        payload = {
            "last_id": checkpoint["last_id"],
            "last_hash": checkpoint["last_hash"]
        }

        expected = checkpoint_signature(payload)

        if not hmac.compare_digest(
            expected,
            checkpoint["signature"]
        ):
            raise AuditIntegrityError(
                "Checkpoint authentication failed."
            )

        return payload

    except (OSError, ValueError, KeyError, TypeError) as error:

        raise AuditIntegrityError(
            "Invalid audit checkpoint."
        ) from error


@contextmanager
def audit_connection():

    connection = get_db_connection()
    acquired = False

    try:

        with connection.cursor() as cursor:

            cursor.execute(
                "SELECT GET_LOCK(%s, 10) AS acquired",
                (LOCK_NAME,)
            )

            acquired = cursor.fetchone()["acquired"] == 1

            if not acquired:
                raise RuntimeError(
                    "Could not acquire audit chain lock."
                )

        yield connection

    except Exception:

        connection.rollback()
        raise

    finally:

        try:

            if acquired:

                with connection.cursor() as cursor:

                    cursor.execute(
                        "SELECT RELEASE_LOCK(%s)",
                        (LOCK_NAME,)
                    )

        finally:
            connection.close()


def verify_records(records, checkpoint):

    previous_hash = GENESIS_HASH
    previous_id = 0

    for record in records:

        if record["id"] <= previous_id:

            return False, "Invalid audit record ordering."

        if not hmac.compare_digest(
            record["prev_hash"],
            previous_hash
        ):

            return False, (
                f"Broken hash chain at record {record['id']}."
            )

        expected_hash = calculate_audit_hash(record)

        if not hmac.compare_digest(
            expected_hash,
            record["current_hash"]
        ):

            return False, (
                f"Modified audit record detected: {record['id']}."
            )

        previous_hash = record["current_hash"]
        previous_id = record["id"]

    if checkpoint is None:

        return False, "Audit checkpoint is missing."

    if checkpoint["last_id"] != previous_id:

        return False, "Audit record count or tail mismatch."

    if not hmac.compare_digest(
        checkpoint["last_hash"],
        previous_hash
    ):

        return False, "Audit checkpoint hash mismatch."

    return True, "Audit chain integrity verified."


def read_records(connection):

    with connection.cursor() as cursor:

        cursor.execute(
            """
            SELECT *
            FROM audit_logs
            ORDER BY id ASC
            """
        )

        return cursor.fetchall()


def initialize_audit():

    with audit_connection() as connection:

        records = read_records(connection)
        checkpoint = load_checkpoint()

        if checkpoint is None:

            if records:

                raise AuditIntegrityError(
                    "Existing audit records have no checkpoint."
                )

            save_checkpoint(0, GENESIS_HASH)

        else:

            valid, message = verify_records(
                records,
                checkpoint
            )

            if not valid:
                raise AuditIntegrityError(message)


def log_event(
    action,
    outcome,
    actor_id=None,
    actor_username=None,
    target_id=None,
    ip_address=None,
    details=None
):

    if outcome not in ALLOWED_OUTCOMES:
        raise ValueError("Invalid audit outcome.")

    with audit_connection() as connection:

        records = read_records(connection)
        checkpoint = load_checkpoint()

        valid, message = verify_records(
            records,
            checkpoint
        )

        if not valid:
            raise AuditIntegrityError(message)

        record = {
            "actor_id": actor_id,
            "actor_username": actor_username,
            "action": str(action)[:100],
            "target_id": (
                str(target_id)[:100]
                if target_id is not None
                else None
            ),
            "outcome": outcome,
            "ip_address": ip_address,
            "details": details,
            "created_at": datetime.now(
                timezone.utc
            ).replace(tzinfo=None),
            "prev_hash": checkpoint["last_hash"]
        }

        current_hash = calculate_audit_hash(record)

        with connection.cursor() as cursor:

            cursor.execute(
                """
                INSERT INTO audit_logs (
                    actor_id,
                    actor_username,
                    action,
                    target_id,
                    outcome,
                    ip_address,
                    details,
                    created_at,
                    prev_hash,
                    current_hash
                )
                VALUES (
                    %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s
                )
                """,
                (
                    record["actor_id"],
                    record["actor_username"],
                    record["action"],
                    record["target_id"],
                    record["outcome"],
                    record["ip_address"],
                    record["details"],
                    record["created_at"],
                    record["prev_hash"],
                    current_hash
                )
            )

            record_id = cursor.lastrowid

        connection.commit()

        save_checkpoint(record_id, current_hash)

        return record_id


def verify_audit_chain():

    try:

        with audit_connection() as connection:

            records = read_records(connection)
            checkpoint = load_checkpoint()

            valid, message = verify_records(
                records,
                checkpoint
            )

            return {
                "valid": valid,
                "message": message,
                "total_records": len(records)
            }

    except AuditIntegrityError as error:

        return {
            "valid": False,
            "message": str(error),
            "total_records": None
        }


def get_audit_logs(limit=100):

    limit = max(1, min(int(limit), 500))

    connection = get_db_connection()

    try:

        with connection.cursor() as cursor:

            cursor.execute(
                """
                SELECT *
                FROM audit_logs
                ORDER BY id DESC
                LIMIT %s
                """,
                (limit,)
            )

            return cursor.fetchall()

    finally:
        connection.close()
