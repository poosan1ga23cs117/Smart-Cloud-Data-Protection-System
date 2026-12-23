"""
================================================================
TARGETED TESTS: FORGOT PASSWORD, ADMIN USERS TABLE & ERROR HANDLING
================================================================
Runs against an isolated temporary SQLite database and mocked SMTP.
"""

import os
import re
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta
from unittest.mock import patch

_TMP_DIR = tempfile.mkdtemp(prefix="fp_test_")
_TMP_DB = os.path.join(_TMP_DIR, "test.db")
_TMP_UPLOADS = os.path.join(_TMP_DIR, "uploads")
os.makedirs(_TMP_UPLOADS, exist_ok=True)

os.environ["DATABASE_URL"] = "sqlite:///" + _TMP_DB.replace("\\", "/")
os.environ["STORAGE_BACKEND"] = "local"
os.environ["MAIL_ENABLED"] = "true"
os.environ["MAIL_SERVER"] = "smtp.mock.local"
os.environ["DEV_MODE"] = "false"
os.environ["FLASK_DEBUG"] = "false"
os.environ["RATELIMIT_STORAGE_URI"] = "memory://"
os.environ["CSRF_ENABLED"] = "true"
os.environ["MASTER_KEY"] = "01" * 32
os.environ["SECRET_KEY"] = "isolated-fp-test-secret"

from app import create_app  # noqa: E402
import audit  # noqa: E402
from config import Config  # noqa: E402
import email_service  # noqa: E402
from models import AuditLog, StepUpChallenge, User, db  # noqa: E402
import s3_manager  # noqa: E402
from security import limiter  # noqa: E402


def _extract_otp(html):
    m = re.search(r"letter-spacing:10px;[^>]*>(\d{6})<", html)
    return m.group(1) if m else None


class ForgotPasswordAndAdminUITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        Config.UPLOAD_FOLDER = _TMP_UPLOADS
        Config.SQLALCHEMY_DATABASE_URI = "sqlite:///" + _TMP_DB.replace("\\", "/")
        Config.DEV_MODE = False
        Config.DEBUG = False
        Config.MAIL_ENABLED = True
        Config.MAIL_SERVER = "smtp.mock.local"
        Config.CSRF_ENABLED = True
        Config.WTF_CSRF_ENABLED = True
        s3_manager.LOCAL_BUCKET_ROOT = _TMP_UPLOADS
        s3_manager.USE_S3 = False

        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = True

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            db.session.remove()
            db.engine.dispose()
        shutil.rmtree(_TMP_DIR, ignore_errors=True)

    def setUp(self):
        self.sent_emails = []
        self.smtp_fail = False

        def fake_send(to_email, subject, body):
            if self.smtp_fail:
                return False
            self.sent_emails.append({
                "to": to_email,
                "subject": subject,
                "body": body,
                "otp": _extract_otp(body),
            })
            return True

        def fake_send_async(to_email, subject, body):
            fake_send(to_email, subject, body)

        self._p1 = patch.object(email_service.service, "send", side_effect=fake_send)
        self._p2 = patch.object(email_service.service, "send_async", side_effect=fake_send_async)
        self._p1.start()
        self._p2.start()

        self.ctx = self.app.app_context()
        self.ctx.push()
        email_service.reset_alert_cooldowns()
        try:
            limiter.reset()
        except Exception:
            pass

        db.session.query(StepUpChallenge).delete()
        db.session.query(AuditLog).delete()
        db.session.query(User).delete()
        db.session.commit()
        self.client = self.app.test_client()

    def tearDown(self):
        self._p1.stop()
        self._p2.stop()
        db.session.rollback()
        self.ctx.pop()

    def _make_user(
        self,
        email="user@test.local",
        password="OldPassword123!",
        is_admin=False,
        status="active",
        locked=False,
        risk=0,
    ):
        u = User(
            email=email,
            is_admin=is_admin,
            role="admin" if is_admin else "user",
            account_status=status,
            account_locked=locked,
            risk_score=risk,
            email_verified=True,
            file_access_profile="full_access",
            last_login=datetime(2026, 12, 23, 0, 30, 15, 123456),
        )
        u.set_password(password)
        db.session.add(u)
        db.session.commit()
        return u

    def _last_otp(self, email):
        for m in reversed(self.sent_emails):
            if m["to"] == email and m["otp"]:
                return m["otp"]
        return None

    # 1. Valid password reset OTP flow + session invalidation + email + audit
    def test_01_valid_forgot_password_flow(self):
        u = self._make_user("fp1@test.local")

        # Existing active session before reset
        old_client = self.app.test_client()
        with old_client.session_transaction() as sess:
            sess["email"] = u.email
            sess["mfa_verified"] = True
            sess["auth_version"] = u.auth_version or 0
            sess["last_activity"] = datetime.utcnow().timestamp()

        # Step 1: Request reset OTP
        r1 = self.client.post("/forgot_password", json={"email": u.email})
        self.assertEqual(r1.status_code, 202)
        self.assertNotIn("otp", r1.get_json())
        otp = self._last_otp(u.email)
        self.assertIsNotNone(otp)

        # Step 2: Verify reset OTP
        r2 = self.client.post("/forgot_password/verify_otp", json={"email": u.email, "otp": otp})
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(r2.get_json()["reset_url"], "/reset_password")

        # Reusing the same OTP fails
        r_reuse_otp = self.client.post("/forgot_password/verify_otp", json={"email": u.email, "otp": otp})
        self.assertEqual(r_reuse_otp.status_code, 400)

        # Step 3: Reset password
        r3 = self.client.post(
            "/reset_password",
            json={"new_password": "NewPassword456!", "confirm_password": "NewPassword456!"},
        )
        self.assertEqual(r3.status_code, 200)
        self.assertEqual(r3.get_json()["redirect_url"], "/")

        # Reusing reset authorization fails
        r_reuse_reset = self.client.post(
            "/reset_password",
            json={"new_password": "AnotherPassword789!", "confirm_password": "AnotherPassword789!"},
        )
        self.assertEqual(r_reuse_reset.status_code, 400)

        # Old session is invalidated
        self.assertIn(old_client.get(f"/files/{u.email}").status_code, (401, 302))

        # New password works, old password fails
        limiter.reset()
        self.assertEqual(
            self.client.post("/login", json={"email": u.email, "password": "OldPassword123!"}).status_code,
            401,
        )
        self.assertEqual(
            self.client.post("/login", json={"email": u.email, "password": "NewPassword456!"}).status_code,
            200,
        )

        # Notification & audit records generated
        self.assertTrue(any("Password Reset Completed" in m["subject"] for m in self.sent_emails if m["to"] == u.email))
        self.assertIsNotNone(AuditLog.query.filter_by(email=u.email, action="Password Reset OTP Sent").first())
        self.assertIsNotNone(AuditLog.query.filter_by(email=u.email, action="Password Reset OTP Verified").first())
        self.assertIsNotNone(AuditLog.query.filter_by(email=u.email, action="Password Reset Completed").first())

    # 2. Incorrect and expired OTPs rejected + attempt limit enforced
    def test_02_wrong_and_expired_reset_otp_rejected(self):
        u = self._make_user("fp2@test.local")
        self.client.post("/forgot_password", json={"email": u.email})
        otp = self._last_otp(u.email)
        bad = "000000" if otp != "000000" else "999999"

        # 3 wrong attempts
        for _ in range(3):
            r = self.client.post("/forgot_password/verify_otp", json={"email": u.email, "otp": bad})
            self.assertEqual(r.status_code, 401)

        # Cannot bypass attempt limit by requesting again inside TTL window
        r_limit = self.client.post("/forgot_password", json={"email": u.email})
        self.assertEqual(r_limit.status_code, 429)

        # Expired OTP rejected
        u2 = self._make_user("fp2b@test.local")
        c2 = self.app.test_client()
        c2.post("/forgot_password", json={"email": u2.email})
        otp2 = self._last_otp(u2.email)
        ch = StepUpChallenge.query.filter_by(user_id=u2.id, intent="password_reset").first()
        ch.otp_expiry = datetime.utcnow() - timedelta(seconds=10)
        db.session.commit()
        r_exp = c2.post("/forgot_password/verify_otp", json={"email": u2.email, "otp": otp2})
        self.assertEqual(r_exp.status_code, 401)
        self.assertIn("expired", r_exp.get_json()["message"].lower())

    # 3. Non-enumerating responses & suspended/high-risk cannot bypass
    def test_03_no_enumeration_and_restricted_accounts_blocked(self):
        suspended = self._make_user("susp@test.local", status="suspended")
        high_risk = self._make_user("risk@test.local", risk=85, locked=True)

        r_missing = self.client.post("/forgot_password", json={"email": "nobody@test.local"})
        c_susp = self.app.test_client()
        r_susp = c_susp.post("/forgot_password", json={"email": suspended.email})
        c_risk = self.app.test_client()
        r_risk = c_risk.post("/forgot_password", json={"email": high_risk.email})

        # Identical status & generic message (no enumeration)
        self.assertEqual(r_missing.status_code, 202)
        self.assertEqual(r_susp.status_code, 202)
        self.assertEqual(r_risk.status_code, 202)
        self.assertEqual(r_missing.get_json()["message"], r_susp.get_json()["message"])
        self.assertEqual(r_susp.get_json()["message"], r_risk.get_json()["message"])

        # No OTPs were sent to restricted accounts
        self.assertIsNone(self._last_otp(suspended.email))
        self.assertIsNone(self._last_otp(high_risk.email))

    # 4. SMTP failure blocks password reset
    def test_04_smtp_failure_blocks_password_reset(self):
        u = self._make_user("fpsmtp@test.local")
        self.smtp_fail = True
        r = self.client.post("/forgot_password", json={"email": u.email})
        self.assertEqual(r.status_code, 500)
        self.assertIsNotNone(AuditLog.query.filter_by(email=u.email, action="OTP Delivery Failed (Password Reset)").first())

    # 5. Login page separation, Users table 10 columns + layout + timestamps + async admin errors
    def test_05_ui_layout_and_async_admin_error_handling(self):
        # Login page has separate Forgot Password? and Unlock Account
        r_login = self.client.get("/")
        self.assertEqual(r_login.status_code, 200)
        self.assertIn(b"Forgot Password?", r_login.data)
        self.assertIn(b"Unlock Account", r_login.data)
        self.assertIn(b"Send Verification OTP", r_login.data)
        self.assertIn(b"Back to Login", r_login.data)
        self.assertIn(b'document.getElementById("password").style.display = "none"', r_login.data)
        self.assertIn(b'document.getElementById("continueBtn").style.display = "none"', r_login.data)
        self.assertNotIn(b"Forgot password? Or account locked?", r_login.data)

        # Admin Users page renders all 10 columns, 2-col grid, no fractional seconds in Last Login
        adm = self._make_user("adm@test.local", is_admin=True, risk=10)
        with self.client.session_transaction() as sess:
            sess["email"] = adm.email
            sess["mfa_verified"] = True
            sess["auth_version"] = adm.auth_version or 0
            sess["sid"] = "adm-sid"
            sess["_csrf_token"] = "adm-csrf"
            sess["last_activity"] = datetime.utcnow().timestamp()

        r_users = self.client.get("/admin/users")
        self.assertEqual(r_users.status_code, 200)
        html = r_users.data.decode("utf-8")
        for col in [
            "ID", "Email", "Role", "Status", "File Access",
            "Risk Score", "Risk Level", "Failed Attempts", "Last Login", "Security Actions",
        ]:
            self.assertIn(col, html)
        self.assertIn("users-table-fixed", html)
        self.assertIn("user-actions-grid", html)
        self.assertIn("submitAdminRequest", html)
        # Last Login formatted without fractional seconds (e.g. .123456)
        self.assertNotIn(".123456", html)
        self.assertIn("06:00:15 IST", html)

        # Unauthorized user POST to /admin/users/<id>/suspend returns clean JSON 403
        norm = self._make_user("norm@test.local")
        nc = self.app.test_client()
        with nc.session_transaction() as sess:
            sess["email"] = norm.email
            sess["mfa_verified"] = True
            sess["auth_version"] = norm.auth_version or 0
            sess["sid"] = "n-sid"
            sess["_csrf_token"] = "n-csrf"
            sess["last_activity"] = datetime.utcnow().timestamp()

        r_denied = nc.post(
            f"/admin/users/{adm.id}/suspend",
            json={"reason": "test"},
            headers={"X-CSRF-Token": "n-csrf", "Accept": "application/json"},
        )
        self.assertEqual(r_denied.status_code, 403)
        self.assertIn("Administrator required", r_denied.get_json()["message"])

    # 6. Regression: login after password reset with Medium Risk returns HTTP 202 -> /verify_otp -> dashboard
    def test_06_login_after_password_reset_with_202_mfa(self):
        # Verify frontend checks 202 / otp_required BEFORE generic res.ok
        r_home = self.client.get("/")
        html = r_home.data.decode("utf-8")
        idx_otp = html.index("res.status === 202 || data.otp_required")
        idx_ok = html.index("res.ok && res.status === 200")
        self.assertLess(idx_otp, idx_ok)

        # User with medium risk (50) resets password
        u = self._make_user("mfa_reset@test.local", risk=50)
        self.client.post("/forgot_password", json={"email": u.email})
        reset_otp = self._last_otp(u.email)
        self.assertIsNotNone(reset_otp)
        self.assertEqual(
            self.client.post("/forgot_password/verify_otp", json={"email": u.email, "otp": reset_otp}).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(
                "/reset_password",
                json={"new_password": "ResetPassword999!", "confirm_password": "ResetPassword999!"},
            ).status_code,
            200,
        )

        # Subsequent login returns HTTP 202 with otp_required=True (does NOT create dashboard session yet)
        limiter.reset()
        r_login = self.client.post(
            "/login",
            json={"email": u.email, "password": "ResetPassword999!"},
        )
        self.assertEqual(r_login.status_code, 202)
        self.assertTrue(r_login.get_json().get("otp_required"))
        self.assertEqual(self.client.get(f"/dashboard/{u.email}").status_code, 302)

        # Complete login OTP -> authenticated dashboard access succeeds (200)
        login_otp = self._last_otp(u.email)
        self.assertIsNotNone(login_otp)
        r_ver = self.client.post(
            "/verify_otp",
            json={"email": u.email, "otp": login_otp, "mode": "login"},
        )
        self.assertEqual(r_ver.status_code, 200)
        self.assertEqual(self.client.get(f"/dashboard/{u.email}").status_code, 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
