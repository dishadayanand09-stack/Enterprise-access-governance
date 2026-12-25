import os
import tempfile
from datetime import datetime, timedelta, timezone

os.environ["DB_BACKEND"] = "sqlite"
os.environ["SQLITE_PATH"] = os.path.join(tempfile.mkdtemp(), "test.db")

from db import init_db, run  # noqa: E402
from services.role_service import create_role, get_role_by_name, is_approver  # noqa: E402
from services.user_service import create_user, get_user_roles  # noqa: E402


def _grant(user_id, role_id, expires_at):
    run(
        "INSERT INTO user_roles (user_id, role_id, granted_by, expires_at) VALUES (%s, %s, %s, %s)",
        (user_id, role_id, "test", expires_at),
    )


def test_expired_manager_is_not_an_approver():
    init_db()
    create_role("MANAGER")
    manager_role = get_role_by_name("MANAGER")["id"]
    user_id = create_user("expired_manager", "em@example.com")

    yesterday = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    _grant(user_id, manager_role, yesterday)

    # The expiry job has NOT run, so is_active is still true in the database.
    assert is_approver("expired_manager") is False
    assert get_user_roles(user_id) == []


def test_unexpired_manager_is_still_an_approver():
    user_id = create_user("live_manager", "lm@example.com")
    manager_role = get_role_by_name("MANAGER")["id"]

    tomorrow = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    _grant(user_id, manager_role, tomorrow)

    assert is_approver("live_manager") is True
    assert len(get_user_roles(user_id)) == 1
