
import copy

from datetime import datetime

from services.audit import (
    GENESIS_HASH,
    calculate_audit_hash,
    verify_records,
    checkpoint_signature
)


def build_chain():

    records = []
    previous_hash = GENESIS_HASH

    for index in range(1, 4):

        record = {
            "id": index,
            "actor_id": 1,
            "actor_username": "testuser",
            "action": "DOCUMENT_DOWNLOAD",
            "target_id": "test-document",
            "outcome": "SUCCESS",
            "ip_address": "127.0.0.1",
            "details": f"Test event {index}",
            "created_at": datetime(
                2026, 11, 30, 10, 0, index
            ),
            "prev_hash": previous_hash
        }

        record["current_hash"] = calculate_audit_hash(
            record
        )

        records.append(record)

        previous_hash = record["current_hash"]

    checkpoint = {
        "last_id": records[-1]["id"],
        "last_hash": records[-1]["current_hash"]
    }

    return records, checkpoint


def test_valid_audit_chain():

    records, checkpoint = build_chain()

    valid, message = verify_records(
        records, checkpoint
    )

    assert valid is True


def test_modified_audit_record():

    records, checkpoint = build_chain()

    records[1]["action"] = "MODIFIED_ACTION"

    valid, message = verify_records(
        records, checkpoint
    )

    assert valid is False


def test_deleted_middle_record():

    records, checkpoint = build_chain()

    del records[1]

    valid, message = verify_records(
        records, checkpoint
    )

    assert valid is False


def test_deleted_last_record():

    records, checkpoint = build_chain()

    records.pop()

    valid, message = verify_records(
        records, checkpoint
    )

    assert valid is False


def test_reordered_records():

    records, checkpoint = build_chain()

    records[0], records[1] = (
        records[1],
        records[0]
    )

    valid, message = verify_records(
        records, checkpoint
    )

    assert valid is False


def test_modified_outcome():

    records, checkpoint = build_chain()

    records[0]["outcome"] = "DENIED"

    valid, message = verify_records(
        records, checkpoint
    )

    assert valid is False


def test_missing_checkpoint():

    records, checkpoint = build_chain()

    valid, message = verify_records(
        records, None
    )

    assert valid is False


def test_modified_checkpoint_signature():

    records, checkpoint = build_chain()

    original_signature = checkpoint_signature(
        checkpoint
    )

    modified = copy.deepcopy(checkpoint)
    modified["last_id"] = 1

    assert checkpoint_signature(
        modified
    ) != original_signature


def test_deleted_all_records():

    records, checkpoint = build_chain()

    valid, message = verify_records(
        [], checkpoint
    )

    assert valid is False
