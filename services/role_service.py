"""Role and permission definitions, and role<->permission mapping."""

from datetime import datetime, timezone
from db import run, run_returning_id, BACKEND
from services.audit_service import log_action


class ServiceError(Exception):
    pass


def create_role(name, description="", actor="system"):
    existing = run("SELECT id FROM roles WHERE name = %s", (name,), fetch="one")
    if existing:
        raise ServiceError(f"Role '{name}' already exists.")
    role_id = run_returning_id(
        "INSERT INTO roles (name, description) VALUES (%s, %s)", (name, description)
    )
    log_action(actor, "ROLE_CREATED", f"role_id={role_id} name={name}")
    return role_id


def create_permission(name, description="", actor="system"):
    existing = run("SELECT id FROM permissions WHERE name = %s", (name,), fetch="one")
    if existing:
        raise ServiceError(f"Permission '{name}' already exists.")
    perm_id = run_returning_id(
        "INSERT INTO permissions (name, description) VALUES (%s, %s)", (name, description)
    )
    log_action(actor, "PERMISSION_CREATED", f"perm_id={perm_id} name={name}")
    return perm_id


def assign_permission_to_role(role_id, permission_id, actor="system"):
    existing = run(
        "SELECT 1 FROM role_permissions WHERE role_id = %s AND permission_id = %s",
        (role_id, permission_id), fetch="one",
    )
    if existing:
        raise ServiceError("Permission already assigned to this role.")
    run(
        "INSERT INTO role_permissions (role_id, permission_id) VALUES (%s, %s)",
        (role_id, permission_id),
    )
    log_action(actor, "PERMISSION_ASSIGNED", f"role_id={role_id} permission_id={permission_id}")


def get_role_by_name(name):
    row = run("SELECT id, name, description FROM roles WHERE name = %s", (name,), fetch="one")
    if not row:
        return None
    return {"id": row[0], "name": row[1], "description": row[2]}


def list_roles():
    rows = run("SELECT id, name, description FROM roles ORDER BY id", fetch="all")
    return [{"id": r[0], "name": r[1], "description": r[2]} for r in rows]


def list_permissions():
    rows = run("SELECT id, name, description FROM permissions ORDER BY id", fetch="all")
    return [{"id": r[0], "name": r[1], "description": r[2]} for r in rows]


def get_role_permissions(role_id):
    rows = run(
        """SELECT p.id, p.name, p.description FROM permissions p
           JOIN role_permissions rp ON p.id = rp.permission_id
           WHERE rp.role_id = %s""",
        (role_id,), fetch="all",
    )
    return [{"id": r[0], "name": r[1], "description": r[2]} for r in rows]


# Roles allowed to approve access requests / grant roles directly.
APPROVER_ROLES = {"ADMIN", "MANAGER"}


def _is_expired(expires_at):
    """True if the grant has an expiry time that is already in the past."""
    if expires_at is None or expires_at == "":
        return False
    if isinstance(expires_at, str):
        expires_at = datetime.fromisoformat(expires_at)
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    return expires_at <= datetime.now(timezone.utc)


def is_approver(username):
    """
    Check whether a given username currently holds an approver role.
    A role whose expires_at has passed does not count, even if the
    expiry job has not run yet.
    """
    rows = run(
        """SELECT r.name, ur.expires_at FROM user_roles ur
           JOIN roles r ON ur.role_id = r.id
           JOIN users u ON ur.user_id = u.id
           WHERE u.username = %s AND ur.is_active = %s""",
        (username, True), fetch="all",
    )
    held_roles = {name for name, expires_at in rows if not _is_expired(expires_at)}
    return bool(held_roles & APPROVER_ROLES)
