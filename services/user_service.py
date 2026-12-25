"""User lifecycle: onboarding (create) and offboarding (deactivate)."""

from datetime import datetime, timezone
from db import run, run_returning_id
from services.audit_service import log_action


class ServiceError(Exception):
    pass


def create_user(username, email, actor="system"):
    existing = run("SELECT id FROM users WHERE username = %s", (username,), fetch="one")
    if existing:
        raise ServiceError(f"Username '{username}' already exists.")

    user_id = run_returning_id(
        "INSERT INTO users (username, email) VALUES (%s, %s)",
        (username, email),
    )
    log_action(actor, "USER_CREATED", f"user_id={user_id} username={username}")
    return user_id


def deactivate_user(user_id, actor="system"):
    user = get_user(user_id)
    if not user:
        raise ServiceError(f"User {user_id} does not exist.")
    if not user["is_active"]:
        raise ServiceError(f"User {user_id} is already deactivated.")

    run("UPDATE users SET is_active = %s WHERE id = %s", (False, user_id))
    # Revoke all active role grants on offboarding
    run("UPDATE user_roles SET is_active = %s WHERE user_id = %s AND is_active = %s",
        (False, user_id, True))

    log_action(actor, "USER_DEACTIVATED", f"user_id={user_id}")


def get_user(user_id):
    row = run(
        "SELECT id, username, email, is_active, created_at FROM users WHERE id = %s",
        (user_id,), fetch="one",
    )
    if not row:
        return None
    return {
        "id": row[0], "username": row[1], "email": row[2],
        "is_active": bool(row[3]), "created_at": row[4],
    }


def list_users():
    rows = run(
        "SELECT id, username, email, is_active, created_at FROM users ORDER BY id",
        fetch="all",
    )
    return [
        {"id": r[0], "username": r[1], "email": r[2], "is_active": bool(r[3]), "created_at": r[4]}
        for r in rows
    ]


def _is_expired(expires_at):
    """True if the grant has an expiry time that is already in the past."""
    if expires_at is None or expires_at == "":
        return False
    if isinstance(expires_at, str):
        expires_at = datetime.fromisoformat(expires_at)
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    return expires_at <= datetime.now(timezone.utc)


def get_user_roles(user_id):
    """Active, non-expired roles currently held by a user."""
    rows = run(
        """SELECT ur.id, r.name, ur.granted_by, ur.granted_at, ur.expires_at
           FROM user_roles ur JOIN roles r ON ur.role_id = r.id
           WHERE ur.user_id = %s AND ur.is_active = %s""",
        (user_id, True), fetch="all",
    )
    return [
        {"grant_id": r[0], "role": r[1], "granted_by": r[2], "granted_at": r[3], "expires_at": r[4]}
        for r in rows
        if not _is_expired(r[4])
    ]
