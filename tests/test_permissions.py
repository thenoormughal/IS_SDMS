
import pytest

from services.permissions import role_allows


@pytest.mark.parametrize(
    "role, action, expected",
    [
        ("owner", "share", True),
        ("owner", "revoke", True),
        ("owner", "delete", True),
        ("owner", "update", True),
        ("editor", "download", True),
        ("editor", "update", True),
        ("editor", "delete", False),
        ("editor", "share", False),
        ("editor", "revoke", False),
        ("viewer", "download", True),
        ("viewer", "update", False),
        ("viewer", "delete", False),
        ("viewer", "share", False),
        ("viewer", "revoke", False),
        (None, "download", False),
        ("admin", "download", False),
    ]
)
def test_permission_matrix(role, action, expected):

    assert role_allows(role, action) == expected
