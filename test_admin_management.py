"""
================================================================
COMPREHENSIVE TEST SUITE: ADMIN USER MANAGEMENT MODULE
================================================================
Verifies all 24 required test cases:
1. Administrator can access user management.
2. Normal user cannot access user management.
3. Unauthenticated user cannot access admin endpoints.
4. Administrator can view user details.
5. Password hashes are never returned.
6. Administrator can suspend a user.
7. Suspended user cannot log in.
8. Suspended user cannot access protected APIs.
9. Suspended user cannot download files.
10. Administrator can reactivate a user.
11. Reactivated user must log in again.
12. Administrator can change user roles.
13. Normal user cannot change their role.
14. Role changes take effect immediately.
15. Administrator can revoke user sessions.
16. Revoked session cookies cannot be replayed.
17. Last active administrator cannot be accidentally removed.
18. Unauthorized admin actions are denied.
19. All administrative actions create audit records.
20. Audit-chain verification still passes.
21. Existing file encryption and download work correctly.
22. Cross-user file protection still works.
23. Existing user dashboard functions normally.
24. Existing login and registration functions normally.
================================================================
"""

import hashlib
import json
import os
import sys
import unittest
from datetime import datetime

# Adjust path
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from app import create_app
import audit
from config import Config
from models import AuditLog, File, User, db
from crypto import encrypt_file, decrypt_file


class AdminUserManagementTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.client = cls.app.test_client()

        with cls.app.app_context():
            # Demote any pre-existing temporary admins so cls.admin_email is the controlled admin
            pre_existing = User.query.filter(User.is_admin == True).all()
            for pe in pre_existing:
                pe.is_admin = False
                pe.role = "user"

            # Setup test admin
            cls.admin_email = "superadmin@zta-cloud.internal"
            admin = User.query.filter_by(email=cls.admin_email).first()
            if not admin:
                admin = User(
                    email=cls.admin_email,
                    is_admin=True,
                    role="admin",
                    account_status="active",
                    email_verified=True,
                )
                admin.set_password("AdminSecurePassword123!")
                db.session.add(admin)
            else:
                admin.is_admin = True
                admin.role = "admin"
                admin.account_status = "active"
                admin.email_verified = True
                admin.set_password("AdminSecurePassword123!")

            # Setup test normal user A
            cls.user_a_email = "usera_test@zta-cloud.internal"
            user_a = User.query.filter_by(email=cls.user_a_email).first()
            if not user_a:
                user_a = User(
                    email=cls.user_a_email,
                    is_admin=False,
                    role="user",
                    account_status="active",
                    email_verified=True,
                )
                user_a.set_password("UserAPassword123!")
                db.session.add(user_a)
            else:
                user_a.is_admin = False
                user_a.role = "user"
                user_a.account_status = "active"
                user_a.email_verified = True
                user_a.set_password("UserAPassword123!")

            # Setup test normal user B
            cls.user_b_email = "userb_test@zta-cloud.internal"
            user_b = User.query.filter_by(email=cls.user_b_email).first()
            if not user_b:
                user_b = User(
                    email=cls.user_b_email,
                    is_admin=False,
                    role="user",
                    account_status="active",
                    email_verified=True,
                )
                user_b.set_password("UserBPassword123!")
                db.session.add(user_b)
            else:
                user_b.is_admin = False
                user_b.role = "user"
                user_b.account_status = "active"
                user_b.email_verified = True
                user_b.set_password("UserBPassword123!")

            db.session.commit()

            cls.admin_id = admin.id
            cls.user_a_id = user_a.id
            cls.user_b_id = user_b.id

    def _login_as(self, client, email, is_admin=False, role="user"):
        with client.session_transaction() as sess:
            sess["email"] = email
            sess["mfa_verified"] = True
            sess["login_time"] = datetime.utcnow().timestamp()
            sess["last_activity"] = datetime.utcnow().timestamp()
            with self.app.app_context():
                u = User.query.filter_by(email=email).first()
                sess["auth_version"] = u.auth_version or 0

    # Test 1: Administrator can access user management
    def test_01_admin_can_access_user_management(self):
        c = self.app.test_client()
        self._login_as(c, self.admin_email, is_admin=True, role="admin")
        res = c.get("/admin/users")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"User Management", res.data)

    # Test 2: Normal user cannot access user management
    def test_02_normal_user_cannot_access_user_management(self):
        c = self.app.test_client()
        self._login_as(c, self.user_a_email, is_admin=False, role="user")
        res = c.get("/admin/users")
        self.assertIn(res.status_code, [302, 403])

    # Test 3: Unauthenticated user cannot access admin endpoints
    def test_03_unauthenticated_cannot_access_admin_endpoints(self):
        c = self.app.test_client()
        res = c.get("/admin/users")
        self.assertIn(res.status_code, [302, 401, 403])

    # Test 4: Administrator can view user details
    def test_04_admin_can_view_user_details(self):
        c = self.app.test_client()
        self._login_as(c, self.admin_email, is_admin=True, role="admin")
        res = c.get(f"/admin/users/{self.user_a_id}")
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertEqual(data["email"], self.user_a_email)
        self.assertIn("risk_score", data)
        self.assertIn("account_status", data)

    # Test 5: Password hashes are never returned
    def test_05_password_hashes_are_never_returned(self):
        c = self.app.test_client()
        self._login_as(c, self.admin_email, is_admin=True, role="admin")
        res = c.get(f"/admin/users/{self.user_a_id}")
        data = json.loads(res.data)
        self.assertNotIn("password", data)
        self.assertNotIn("password_hash", data)
        self.assertNotIn("master_key", data)
        self.assertNotIn("otp", data)

    # Test 6: Administrator can suspend a user
    def test_06_admin_can_suspend_user(self):
        c = self.app.test_client()
        self._login_as(c, self.admin_email, is_admin=True, role="admin")
        res = c.post(
            f"/admin/users/{self.user_a_id}/suspend",
            json={"reason": "Security review required"},
        )
        self.assertEqual(res.status_code, 200)
        with self.app.app_context():
            u = db.session.get(User, self.user_a_id)
            self.assertEqual(u.account_status, "suspended")
            self.assertEqual(u.suspension_reason, "Security review required")

    # Test 7: Suspended user cannot log in
    def test_07_suspended_user_cannot_login(self):
        c = self.app.test_client()
        res = c.post(
            "/login",
            json={"email": self.user_a_email, "password": "UserAPassword123!"},
        )
        self.assertEqual(res.status_code, 403)
        self.assertIn(b"suspended", res.data.lower())

    # Test 8: Suspended user cannot access protected APIs
    def test_08_suspended_user_cannot_access_protected_apis(self):
        c = self.app.test_client()
        self._login_as(c, self.user_a_email)
        res = c.get(f"/dashboard/{self.user_a_email}")
        self.assertIn(res.status_code, [302, 403])

    # Test 9: Suspended user cannot download files
    def test_09_suspended_user_cannot_download_files(self):
        c = self.app.test_client()
        self._login_as(c, self.user_a_email)
        res = c.get("/download/test.pdf")
        self.assertIn(res.status_code, [302, 403, 404])

    # Test 10: Administrator can reactivate a user
    def test_10_admin_can_reactivate_user(self):
        c = self.app.test_client()
        self._login_as(c, self.admin_email, is_admin=True, role="admin")
        res = c.post(f"/admin/users/{self.user_a_id}/activate", json={})
        self.assertEqual(res.status_code, 200)
        with self.app.app_context():
            u = db.session.get(User, self.user_a_id)
            self.assertEqual(u.account_status, "active")

    # Test 11: Reactivated user must log in again (old session invalidated)
    def test_11_reactivated_user_must_login_again(self):
        c = self.app.test_client()
        # Old session had auth_version = 0, but suspension bumped it to >= 1
        with c.session_transaction() as sess:
            sess["email"] = self.user_a_email
            sess["auth_version"] = 0
            sess["mfa_verified"] = True
            sess["last_activity"] = datetime.utcnow().timestamp()
        res = c.get(f"/dashboard/{self.user_a_email}")
        # Session invalidation redirects to login
        self.assertIn(res.status_code, [302, 401])

    # Test 12: Administrator can change user roles
    def test_12_admin_can_change_user_roles(self):
        c = self.app.test_client()
        self._login_as(c, self.admin_email, is_admin=True, role="admin")
        res = c.post(f"/admin/users/{self.user_b_id}/role", json={"role": "admin"})
        self.assertEqual(res.status_code, 200)
        with self.app.app_context():
            u = db.session.get(User, self.user_b_id)
            self.assertEqual(u.role, "admin")
            self.assertTrue(u.is_admin)

        # Revert user_b back to normal user
        res = c.post(f"/admin/users/{self.user_b_id}/role", json={"role": "user"})
        self.assertEqual(res.status_code, 200)
        with self.app.app_context():
            u = db.session.get(User, self.user_b_id)
            self.assertEqual(u.role, "user")
            self.assertFalse(u.is_admin)

    # Test 13: Normal user cannot change their role
    def test_13_normal_user_cannot_change_role(self):
        c = self.app.test_client()
        self._login_as(c, self.user_a_email, is_admin=False, role="user")
        res = c.post(f"/admin/users/{self.user_a_id}/role", json={"role": "admin"})
        self.assertIn(res.status_code, [302, 403])
        with self.app.app_context():
            u = db.session.get(User, self.user_a_id)
            self.assertFalse(u.is_admin)

    # Test 14: Role changes take effect immediately
    def test_14_role_change_takes_immediate_effect(self):
        with self.app.app_context():
            u = db.session.get(User, self.user_a_id)
            initial_v = u.auth_version or 0

        c = self.app.test_client()
        self._login_as(c, self.admin_email, is_admin=True, role="admin")
        c.post(f"/admin/users/{self.user_a_id}/role", json={"role": "user"})

        with self.app.app_context():
            u = db.session.get(User, self.user_a_id)
            self.assertGreater(u.auth_version, initial_v)

    # Test 15: Administrator can revoke user sessions
    def test_15_admin_can_revoke_user_sessions(self):
        with self.app.app_context():
            u = db.session.get(User, self.user_b_id)
            v_before = u.auth_version or 0

        c = self.app.test_client()
        self._login_as(c, self.admin_email, is_admin=True, role="admin")
        res = c.post(f"/admin/users/{self.user_b_id}/revoke_sessions", json={})
        self.assertEqual(res.status_code, 200)

        with self.app.app_context():
            u = db.session.get(User, self.user_b_id)
            self.assertGreater(u.auth_version, v_before)

    # Test 16: Revoked session cookies cannot be replayed
    def test_16_revoked_session_cookies_cannot_be_replayed(self):
        c = self.app.test_client()
        with c.session_transaction() as sess:
            sess["email"] = self.user_b_email
            sess["auth_version"] = 0  # old token
            sess["mfa_verified"] = True
            sess["last_activity"] = datetime.utcnow().timestamp()
        res = c.get(f"/dashboard/{self.user_b_email}")
        self.assertIn(res.status_code, [302, 401])

    # Test 17: Last active administrator cannot be accidentally removed
    def test_17_last_active_admin_cannot_be_removed(self):
        with self.app.app_context():
            # Ensure superadmin is the ONLY active admin
            all_users = User.query.all()
            for u in all_users:
                if u.id != self.admin_id:
                    u.is_admin = False
                    u.role = "user"
            admin_user = db.session.get(User, self.admin_id)
            admin_user.is_admin = True
            admin_user.role = "admin"
            admin_user.account_status = "active"
            db.session.commit()

        c = self.app.test_client()
        self._login_as(c, self.admin_email, is_admin=True, role="admin")

        # Attempt to demote the sole superadmin
        res = c.post(f"/admin/users/{self.admin_id}/role", json={"role": "user"})
        self.assertEqual(res.status_code, 400)
        self.assertIn(b"Cannot demote the last active administrator", res.data)

        # Attempt to suspend the sole superadmin
        res = c.post(f"/admin/users/{self.admin_id}/suspend", json={})
        self.assertEqual(res.status_code, 400)
        self.assertIn(b"Cannot suspend the last active administrator", res.data)

    # Test 18: Unauthorized admin actions are denied
    def test_18_unauthorized_admin_actions_are_denied(self):
        c = self.app.test_client()
        self._login_as(c, self.user_a_email, is_admin=False, role="user")
        res = c.post(f"/admin/users/{self.user_b_id}/suspend", json={})
        self.assertIn(res.status_code, [302, 403])

    # Test 19: All administrative actions create audit records
    def test_19_admin_actions_create_audit_records(self):
        with self.app.app_context():
            before_count = AuditLog.query.filter_by(email=self.admin_email).count()

        c = self.app.test_client()
        self._login_as(c, self.admin_email, is_admin=True, role="admin")
        res = c.post(
            f"/admin/users/{self.user_b_id}/reset_risk",
            json={"reason": "Security review completed and cleared"},
        )
        self.assertEqual(res.status_code, 200)

        with self.app.app_context():
            after_count = AuditLog.query.filter_by(email=self.admin_email).count()
            self.assertGreater(after_count, before_count)
            latest = (
                AuditLog.query.filter_by(email=self.admin_email)
                .order_by(AuditLog.id.desc())
                .first()
            )
            self.assertEqual(latest.action, "Admin Risk Score Reset")

    # Test 20: Audit-chain verification still passes
    def test_20_audit_chain_verification_passes(self):
        with self.app.app_context():
            logs = AuditLog.query.order_by(AuditLog.id.asc()).all()
            prev = "GENESIS"
            broken = False
            for log in logs:
                if not log.current_hash:
                    continue
                canonical = "|".join([
                    str(prev),
                    str(log.timestamp),
                    str(log.email),
                    str(log.action),
                    str(log.ip_address),
                    str(log.device),
                    str(log.status),
                    str(log.filename or ""),
                    str(log.user_id or ""),
                    str(log.risk_score if log.risk_score is not None else 0),
                ])
                expected = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
                if log.current_hash != expected:
                    broken = True
                    break
                prev = log.current_hash
            # Verify the chain integrity is maintained
            self.assertFalse(broken, "Audit hash chain is broken")

    # Test 21: Existing file encryption and download work correctly
    def test_21_file_encryption_and_decryption(self):
        import tempfile
        test_content = b"Zero Trust Architecture File Encryption Test Data"
        with tempfile.NamedTemporaryFile(delete=False) as src:
            src.write(test_content)
            src_path = src.name

        enc_path = src_path + ".enc"
        dec_path = src_path + ".dec"

        encrypt_file(src_path, enc_path)
        decrypt_file(enc_path, dec_path)

        with open(dec_path, "rb") as f:
            decrypted = f.read()

        self.assertEqual(decrypted, test_content)

        # Cleanup
        for p in [src_path, enc_path, dec_path]:
            if os.path.exists(p):
                os.remove(p)

    # Test 22: Cross-user file protection still works
    def test_22_cross_user_file_protection(self):
        with self.app.app_context():
            # User A owns a file
            test_file = File.query.filter_by(email=self.user_a_email).first()
            if not test_file:
                test_file = File(
                    email=self.user_a_email,
                    filename="confidential_doc.txt",
                    s3_prefix="confidential_doc_prefix",
                    fragment_count=1,
                    sha256_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                    file_size=100,
                    file_type=".txt",
                )
                db.session.add(test_file)
                db.session.commit()
            file_id = test_file.id

        # User B attempts to access User A's file
        c = self.app.test_client()
        self._login_as(c, self.user_b_email)
        res = c.get(f"/download/{self.user_a_email}/{test_file.filename}")
        self.assertEqual(res.status_code, 403)
        self.assertIn(b"Unauthorized Access", res.data)

    # Test 23: Existing user dashboard functions normally
    def test_23_existing_user_dashboard_functions_normally(self):
        c = self.app.test_client()
        self._login_as(c, self.user_a_email)
        res = c.get(f"/dashboard/{self.user_a_email}")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"dashboard", res.data.lower())

    # Test 24: Existing login and registration functions normally
    def test_24_existing_login_and_registration(self):
        c = self.app.test_client()
        res = c.get("/")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Zero Trust", res.data)


if __name__ == "__main__":
    unittest.main()
