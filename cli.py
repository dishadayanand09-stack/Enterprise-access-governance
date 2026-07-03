"""
CLI for the Enterprise Access Governance System.

Run: python3 cli.py
"""

from db import init_db
from services import user_service, role_service, request_service, audit_service


def pause():
    input("\nPress Enter to continue...")


def menu():
    print("""
==== Enterprise Access Governance System ====
 1. Create user (onboard)
 2. Deactivate user (offboard)
 3. List users
 4. Create role
 5. Create permission
 6. Assign permission to role
 7. List roles & permissions
 8. Request access
 9. List pending requests
10. Approve request
11. Deny request
12. Run expiry check (simulate scheduled job)
13. View audit log
14. Verify audit log integrity
 0. Exit
""")


def main():
    init_db()
    while True:
        menu()
        choice = input("Choose an option: ").strip()

        try:
            if choice == "1":
                username = input("Username: ").strip()
                email = input("Email: ").strip()
                uid = user_service.create_user(username, email)
                print(f"Created user id={uid}")

            elif choice == "2":
                uid = int(input("User id to deactivate: "))
                actor = input("Your username (actor): ").strip()
                user_service.deactivate_user(uid, actor=actor)
                print("User deactivated.")

            elif choice == "3":
                for u in user_service.list_users():
                    status = "active" if u["is_active"] else "DEACTIVATED"
                    print(f"  [{u['id']}] {u['username']} <{u['email']}> - {status}")
                    for r in user_service.get_user_roles(u["id"]):
                        print(f"       role: {r['role']} (granted by {r['granted_by']}, "
                              f"expires: {r['expires_at'] or 'never'})")

            elif choice == "4":
                name = input("Role name: ").strip().upper()
                desc = input("Description: ").strip()
                rid = role_service.create_role(name, desc)
                print(f"Created role id={rid}")

            elif choice == "5":
                name = input("Permission name: ").strip().upper()
                desc = input("Description: ").strip()
                pid = role_service.create_permission(name, desc)
                print(f"Created permission id={pid}")

            elif choice == "6":
                rid = int(input("Role id: "))
                pid = int(input("Permission id: "))
                actor = input("Your username (actor): ").strip()
                role_service.assign_permission_to_role(rid, pid, actor=actor)
                print("Permission assigned.")

            elif choice == "7":
                for r in role_service.list_roles():
                    print(f"  [{r['id']}] {r['name']} - {r['description']}")
                    for p in role_service.get_role_permissions(r["id"]):
                        print(f"       permission: {p['name']}")

            elif choice == "8":
                uid = int(input("User id requesting access: "))
                rid = int(input("Role id requested: "))
                justification = input("Justification: ").strip()
                dur = input("Duration in days (blank = permanent): ").strip()
                duration_days = int(dur) if dur else None
                req_id = request_service.request_access(uid, rid, justification, duration_days)
                print(f"Request created id={req_id}")

            elif choice == "9":
                for r in request_service.list_pending_requests():
                    print(f"  [{r['id']}] {r['username']} -> {r['role']} "
                          f"({r['justification']}) requested {r['requested_at']}")

            elif choice == "10":
                req_id = int(input("Request id to approve: "))
                approver = input("Your username (approver): ").strip()
                note = input("Note: ").strip()
                request_service.approve_request(req_id, approver, note)
                print("Approved.")

            elif choice == "11":
                req_id = int(input("Request id to deny: "))
                approver = input("Your username (approver): ").strip()
                note = input("Reason: ").strip()
                request_service.deny_request(req_id, approver, note)
                print("Denied.")

            elif choice == "12":
                count = request_service.check_and_expire_grants()
                print(f"Expired {count} grant(s).")

            elif choice == "13":
                for entry in audit_service.get_log():
                    print(f"  [{entry[0]}] {entry[1]} | {entry[2]} | {entry[3]} | {entry[4]}")

            elif choice == "14":
                ok, bad_id = audit_service.verify_log_integrity()
                if ok:
                    print("Audit log integrity: OK — chain is unbroken.")
                else:
                    print(f"Audit log integrity: TAMPERING DETECTED at entry id={bad_id}")

            elif choice == "0":
                print("Goodbye.")
                break

            else:
                print("Invalid option.")

        except Exception as e:
            print(f"Error: {e}")

        pause()


if __name__ == "__main__":
    main()
