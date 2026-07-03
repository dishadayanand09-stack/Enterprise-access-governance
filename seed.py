"""Seed the database with sample roles, permissions, and users."""

from db import init_db
from services import role_service, user_service, request_service


def seed():
    init_db()

    # Permissions
    perms = {}
    for name, desc in [
        ("VIEW_REPORTS", "View internal reports"),
        ("EDIT_BILLING", "Edit billing records"),
        ("MANAGE_USERS", "Create/deactivate users"),
        ("APPROVE_ACCESS", "Approve access requests"),
        ("DEPLOY_CODE", "Deploy to production"),
    ]:
        try:
            perms[name] = role_service.create_permission(name, desc)
        except role_service.ServiceError:
            perms[name] = role_service.get_role_by_name(name)  # no-op fallback

    # Roles
    role_defs = {
        "ADMIN": ("Full system access", ["MANAGE_USERS", "APPROVE_ACCESS", "VIEW_REPORTS", "EDIT_BILLING"]),
        "MANAGER": ("Approves access, views reports", ["APPROVE_ACCESS", "VIEW_REPORTS"]),
        "ENGINEER": ("Software engineer", ["DEPLOY_CODE", "VIEW_REPORTS"]),
        "CONTRACTOR": ("Temporary/contract worker", ["VIEW_REPORTS"]),
    }
    role_ids = {}
    for role_name, (desc, perm_names) in role_defs.items():
        try:
            role_id = role_service.create_role(role_name, desc)
        except role_service.ServiceError:
            role_id = role_service.get_role_by_name(role_name)["id"]
        role_ids[role_name] = role_id
        for p in perm_names:
            try:
                role_service.assign_permission_to_role(role_id, perms[p])
            except role_service.ServiceError:
                pass

    # Users
    users = {}
    for username, email in [
        ("alice_admin", "alice@company.com"),
        ("mike_manager", "mike@company.com"),
        ("erin_engineer", "erin@company.com"),
        ("cody_contractor", "cody@company.com"),
    ]:
        try:
            users[username] = user_service.create_user(username, email)
        except user_service.ServiceError:
            pass

    # Grant alice ADMIN and mike MANAGER directly (bootstrap — normally
    # this would be done once by IT during initial setup)
    from db import run
    for username, role_name in [("alice_admin", "ADMIN"), ("mike_manager", "MANAGER")]:
        run(
            "INSERT INTO user_roles (user_id, role_id, granted_by) VALUES "
            "((SELECT id FROM users WHERE username=%s), %s, 'system-bootstrap')",
            (username, role_ids[role_name]),
        )

    print("Seed complete:")
    print("  Roles:", list(role_ids.keys()))
    print("  Users:", list(users.keys()) or "(already existed)")
    print("\nTry: alice_admin (ADMIN), mike_manager (MANAGER),")
    print("     erin_engineer & cody_contractor have no role yet — good for testing requests.")


if __name__ == "__main__":
    seed()
