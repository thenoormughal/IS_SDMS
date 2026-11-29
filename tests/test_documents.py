
import io
import pytest

from werkzeug.datastructures import FileStorage

from services.documents import validate_file, MAX_FILE_SIZE
from services.permissions import role_allows


def make_file(filename, data):

    return FileStorage(
        stream=io.BytesIO(data),
        filename=filename
    )


def test_valid_text_file():

    file = make_file(
        "confidential.txt",
        b"Confidential SDMS test document."
    )

    filename, mime_type, data = validate_file(file)

    assert filename == "confidential.txt"
    assert mime_type == "text/plain"
    assert data == b"Confidential SDMS test document."


def test_disallowed_extension():

    file = make_file("malicious.exe", b"test")

    with pytest.raises(ValueError):
        validate_file(file)


def test_fake_pdf():

    file = make_file("fake.pdf", b"Not a PDF")

    with pytest.raises(ValueError):
        validate_file(file)


def test_empty_file():

    file = make_file("empty.txt", b"")

    with pytest.raises(ValueError):
        validate_file(file)


def test_oversized_file():

    file = make_file(
        "large.txt",
        b"A" * (MAX_FILE_SIZE + 1)
    )

    with pytest.raises(ValueError):
        validate_file(file)


def test_owner_permissions():

    for action in [
        "read", "download", "update",
        "delete", "share", "revoke"
    ]:
        assert role_allows("owner", action)


def test_editor_permissions():

    assert role_allows("editor", "download")
    assert role_allows("editor", "update")
    assert not role_allows("editor", "delete")
    assert not role_allows("editor", "share")


def test_viewer_permissions():

    assert role_allows("viewer", "read")
    assert role_allows("viewer", "download")
    assert not role_allows("viewer", "update")
    assert not role_allows("viewer", "delete")


def test_unauthorized_permissions():

    assert not role_allows(None, "download")
    assert not role_allows(None, "delete")
    assert not role_allows("admin", "download")
