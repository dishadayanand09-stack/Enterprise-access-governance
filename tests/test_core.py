"""
Automated tests. Run against the SQLite backend so they work with no
external database server:

    DB_BACKEND=sqlite SQLITE_PATH=:memory-like-file.db python3 -m pytest tests/ -v

Each test uses a fresh temp SQLite file to stay isolated.
"""

import os
import tempfile
import unittest

os.environ["DB_BACKEND"] = "sqlite"


class BaseTestCase(unittest.TestCase):
    def setUp(self):
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        os.environ["SQLITE_PATH"] = path
        self.db_path = path

        # Re-import modules fresh so they pick up the new SQLITE_PATH env var
        import importlib
        import db
        importlib.reload(db)
        global user_service, role_service, request_service, audit_service
        from services import user_service, role_service, request_service, audit_service
        importlib.reload(user_service)
        importlib.reload(role_service)
        importlib.reload(request_service)
        importlib.reload(audit_service)

        db.init_db()
        self.db = db
        self.user_service = user_service
        self.role_service = role_service
        self.request_service = request_service
        self.audit_service = audit_service

    def tearDown(self):
        os.remove(self.db_path)


class TestUserLifecycle(BaseTestCase):
    def test_create_user(self):
        uid = self.user_service.create_user("jdoe", "jdoe@co.com")
        user = self.user_service.get_user(uid)
        self.assertEqual(user["username"], "jdoe")
        self.assertTrue(user["is_active"])

    def test_duplicate_username_rejected(self):
        self.user_service.create_user("jdoe", "jdoe@co.com")
        with self.assertRaises(self.user_service.ServiceError):
            self.user_service.create_user("jdoe", "other@co.com")

    def test_deactivate_user(self):
        uid = self.user_service.create_user("jdoe", "jdoe@co.com")
        self.user_service.deactivate_user(uid, actor="admin")
        user = self.user_service.get_user(uid)
        self.assertFalse(user["is_active"])

    def test_deactivate_twice_fails(self):
        uid = self.user_service.create_user("jdoe", "jdoe@co.com")
        self.user_service.deactivate_user(uid, actor="admin")
        with self.assertRaises(self.user_service.ServiceError):
            self.user_service.deactivate_user(uid, actor="admin")

    def test_offboarding_revokes_active_roles(self):
        uid = self.user_service.create_user("jdoe", "jdoe@co.com")
        rid = self.role_service.create_role("ENGINEER")
        self.db.run(
            "INSERT INTO user_roles (user_id, role_id, granted_by) VALUES (%s, %s, %s)",
            (uid, rid, "admin"),
        )
        self.assertEqual(len(self.user_service.get_user_roles(uid)), 1)
        self.user_service.deactivate_user(uid, actor="admin")
        self.assertEqual(len(self.user_service.get_user_roles(uid)), 0)


class TestRolesAndPermissions(BaseTestCase):
    def test_create_role_and_permission(self):
        rid = self.role_service.create_role("ENGINEER", "desc")
        pid = self.role_service.create_permission("DEPLOY_CODE", "desc")
        self.role_service.assign_permission_to_role(rid, pid)
        perms = self.role_service.get_role_permissions(rid)
        self.assertEqual(len(perms), 1)
        self.assertEqual(perms[0]["name"], "DEPLOY_CODE")

    def test_duplicate_role_rejected(self):
        self.role_service.create_role("ENGINEER")
        with self.assertRaises(self.role_service.ServiceError):
            self.role_service.create_role("ENGINEER")

    def test_duplicate_permission_assignment_rejected(self):
        rid = self.role_service.create_role("ENGINEER")
        pid = self.role_service.create_permission("DEPLOY_CODE")
        self.role_service.assign_permission_to_role(rid, pid)
        with self.assertRaises(self.role_service.ServiceError):
            self.role_service.assign_permission_to_role(rid, pid)


class TestAccessRequestWorkflow(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.admin_id = self.user_service.create_user("admin1", "a@co.com")
        self.engineer_id = self.user_service.create_user("eng1", "e@co.com")
        self.admin_role = self.role_service.create_role("ADMIN")
        self.eng_role = self.role_service.create_role("ENGINEER")
        self.db.run(
            "INSERT INTO user_roles (user_id, role_id, granted_by) VALUES (%s, %s, %s)",
            (self.admin_id, self.admin_role, "bootstrap"),
        )

    def test_full_approval_flow_grants_role(self):
        req_id = self.request_service.request_access(self.engineer_id, self.eng_role,
                                                       "need it")
        self.request_service.approve_request(req_id, "admin1")
        roles = self.user_service.get_user_roles(self.engineer_id)
        self.assertEqual(len(roles), 1)
        self.assertEqual(roles[0]["role"], "ENGINEER")

    def test_non_approver_cannot_approve(self):
        req_id = self.request_service.request_access(self.engineer_id, self.eng_role)
        with self.assertRaises(self.request_service.ServiceError):
            self.request_service.approve_request(req_id, "eng1")

    def test_deny_does_not_grant_role(self):
        req_id = self.request_service.request_access(self.engineer_id, self.eng_role)
        self.request_service.deny_request(req_id, "admin1", "not needed")
        roles = self.user_service.get_user_roles(self.engineer_id)
        self.assertEqual(len(roles), 0)

    def test_deactivated_user_cannot_request(self):
        self.user_service.deactivate_user(self.engineer_id, actor="admin1")
        with self.assertRaises(self.request_service.ServiceError):
            self.request_service.request_access(self.engineer_id, self.eng_role)

    def test_cannot_double_review_request(self):
        req_id = self.request_service.request_access(self.engineer_id, self.eng_role)
        self.request_service.approve_request(req_id, "admin1")
        with self.assertRaises(self.request_service.ServiceError):
            self.request_service.approve_request(req_id, "admin1")

    def test_expired_grant_is_deactivated(self):
        req_id = self.request_service.request_access(
            self.engineer_id, self.eng_role, duration_days=-1  # already expired
        )
        self.request_service.approve_request(req_id, "admin1")
        expired_count = self.request_service.check_and_expire_grants()
        self.assertEqual(expired_count, 1)
        self.assertEqual(len(self.user_service.get_user_roles(self.engineer_id)), 0)


class TestAuditLog(BaseTestCase):
    def test_log_integrity_holds_after_normal_use(self):
        self.user_service.create_user("jdoe", "j@co.com")
        self.role_service.create_role("ENGINEER")
        ok, bad_id = self.audit_service.verify_log_integrity()
        self.assertTrue(ok)
        self.assertIsNone(bad_id)

    def test_tampering_is_detected(self):
        self.user_service.create_user("jdoe", "j@co.com")
        self.db.run("UPDATE audit_log SET details = 'HACKED' WHERE id = 1")
        ok, bad_id = self.audit_service.verify_log_integrity()
        self.assertFalse(ok)
        self.assertEqual(bad_id, 1)


if __name__ == "__main__":
    unittest.main()
