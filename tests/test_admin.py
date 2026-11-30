import pytest

from services.admin import is_admin


@pytest.mark.parametrize(
    "user, expected",
    [
        ({"system_role": "admin"}, True),
        ({"system_role": "user"}, False),
        ({"system_role": "editor"}, False),
        ({"system_role": "viewer"}, False),
        ({}, False),
        (None, False),
    ]
)
def test_admin_role(user, expected):

    assert is_admin(user) == expected