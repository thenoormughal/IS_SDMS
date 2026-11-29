
ROLE_PERMISSIONS = {
    "owner": {"read", "download", "update", "delete", "share", "revoke"},
    "editor": {"read", "download", "update"},
    "viewer": {"read", "download"}
}


def get_document_role(cursor, document_id, user_id):

    cursor.execute(
        """
        SELECT d.owner_id, p.permission_role
        FROM documents AS d
        LEFT JOIN document_permissions AS p
            ON d.id = p.document_id
            AND p.user_id = %s
        WHERE d.id = %s
        """,
        (user_id, document_id)
    )

    result = cursor.fetchone()

    if not result:
        return None

    if result["owner_id"] == user_id:
        return "owner"

    return result["permission_role"]


def role_allows(role, action):

    return action in ROLE_PERMISSIONS.get(role, set())


def has_permission(cursor, document_id, user_id, action):

    role = get_document_role(
        cursor,
        document_id,
        user_id
    )

    return role_allows(role, action)
