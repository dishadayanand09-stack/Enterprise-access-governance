"""
Access request workflow:
  1. A user requests a role.
  2. An approver (ADMIN/MANAGER) approves or denies it.
  3. On approval, a time-bound (or permanent) role grant is created.
  4. A background-style check expires grants/requests past their expiry.
"""

from datetime import datetime, timedelta, timezone
from db import run, run_returning_id
from services.audit_service import log_action
from services.role_service import is_approver
from services.user_service import get_user


class ServiceError(Exception):
    pass


def _now_iso():
    return datetime.now(timezone.utc).isoformat()


def _is_expired(expires_at):
    """True if the grant has an expiry time that is already in the past."""
    if expires_at is None or expires_at == "":
        return False
    if isinstance(expires_at, str):
        expires_at = datetime.fromisoformat(expires_at)
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    return expires_at <= datetime.now(timezone.utc)


def request_access(user_id, role_id, justification="", duration_days=None):
    user = get_user(user_id)
    if not user:
        raise ServiceError(f"User {user_id} does not exist.")
    if not user["is_active"]:
        raise ServiceError("Deactivated users cannot request access.")

    expires_at = None
    if duration_days:
        expires_at = (datetime.now(timezone.utc) + timedelta(days=duration_days)).isoformat()

    request_id = run_returning_id(
        """INSERT INTO access_requests
           (user_id, requested_role_id, status, justification, expires_at)
           VALUES (%s, %s, 'pending', %s, %s)""",
        (user_id, role_id, justification, expires_at),
    )
    log_action(user["username"], "ACCESS_REQUESTED",
               f"request_id={request_id} role_id={role_id}")
    return request_id


def _get_request(request_id):
    row = run(
        """SELECT id, user_id, requested_role_id, status, justification, expires_at
           FROM access_requests WHERE id = %s""",
        (request_id,), fetch="one",
    )
    if not row:
        return None
    return {
        "id": row[0], "user_id": row[1], "role_id": row[2],
        "status": row[3], "justification": row[4], "expires_at": row[5],
    }


def approve_request(request_id, approver_username, note=""):
    if not is_approver(approver_username):
        raise ServiceError(
            f"'{approver_username}' does not hold an approver role (ADMIN/MANAGER)."
        )

    req = _get_request(request_id)
    if not req:
        raise ServiceError(f"Request {request_id} does not exist.")
    if req["status"] != "pending":
        raise ServiceError(f"Request {request_id} is already '{req['status']}'.")

    user = get_user(req["user_id"])
    if not user["is_active"]:
        raise ServiceError("Cannot grant access to a deactivated user.")

    run(
        """UPDATE access_requests
           SET status = 'approved', reviewed_by = %s, reviewed_at = %s, review_note = %s
           WHERE id = %s""",
        (approver_username, _now_iso(), note, request_id),
    )
    run(
        """INSERT INTO user_roles (user_id, role_id, granted_by, expires_at)
           VALUES (%s, %s, %s, %s)""",
        (req["user_id"], req["role_id"], approver_username, req["expires_at"]),
    )
    log_action(approver_username, "ACCESS_APPROVED",
               f"request_id={request_id} user_id={req['user_id']} role_id={req['role_id']}")


def deny_request(request_id, approver_username, note=""):
    if not is_approver(approver_username):
        raise ServiceError(
            f"'{approver_username}' does not hold an approver role (ADMIN/MANAGER)."
        )

    req = _get_request(request_id)
    if not req:
        raise ServiceError(f"Request {request_id} does not exist.")
    if req["status"] != "pending":
        raise ServiceError(f"Request {request_id} is already '{req['status']}'.")

    run(
        """UPDATE access_requests
           SET status = 'denied', reviewed_by = %s, reviewed_at = %s, review_note = %s
           WHERE id = %s""",
        (approver_username, _now_iso(), note, request_id),
    )
    log_action(approver_username, "ACCESS_DENIED", f"request_id={request_id} note={note}")


def list_pending_requests():
    rows = run(
        """SELECT ar.id, u.username, r.name, ar.justification, ar.requested_at, ar.expires_at
           FROM access_requests ar
           JOIN users u ON ar.user_id = u.id
           JOIN roles r ON ar.requested_role_id = r.id
           WHERE ar.status = 'pending'
           ORDER BY ar.id""",
        fetch="all",
    )
    return [
        {"id": r[0], "username": r[1], "role": r[2], "justification": r[3],
         "requested_at": r[4], "expires_at": r[5]}
        for r in rows
    ]


def check_and_expire_grants(actor="system-scheduler"):
    """
    Cleanup job: deactivates any user_roles grants whose expires_at has
    passed. Access checks no longer depend on this job, because expired
    grants are ignored when access is evaluated. This job just tidies the
    records and writes the audit entries.
    """
    candidates = run(
        """SELECT id, user_id, role_id, expires_at FROM user_roles
           WHERE is_active = %s AND expires_at IS NOT NULL""",
        (True,), fetch="all",
    )
    expired = [c for c in candidates if _is_expired(c[3])]
    for grant_id, user_id, role_id, _ in expired:
        run("UPDATE user_roles SET is_active = %s WHERE id = %s", (False, grant_id))
        log_action(actor, "ACCESS_EXPIRED",
                   f"grant_id={grant_id} user_id={user_id} role_id={role_id}")
    return len(expired)
