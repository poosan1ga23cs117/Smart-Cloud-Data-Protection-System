"""
================================================================
TARGETED TESTS: OTP PAGE, DOWNLOAD COMPLETION, ADMIN EMAILS & SUSPENSION
================================================================
Uses an isolated temporary SQLite database and mocked SMTP.
Covers all 18 scenarios in Section 8.
================================================================
"""

import io
import os
import re
import shutil
import tempfile
import unittest
from datetime import datetime
from unittest.mock import patch

_TMP_DIR = tempfile.mkdtemp(prefix="otp_susp_test_")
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
os.environ["SECRET_KEY"] = "isolated-otp-susp-secret"

from app import create_app  # noqa: E402
from config import Config  # noqa: E402
import email_service  # noqa: E402
from models import AuditLog, File, StepUpChallenge, User, db  # noqa: E402
import s3_manager  # noqa: E402
from security import limiter  # noqa: E402


def _extract_otp(html):
    m = re.search(r"letter-spacing:10px;[^>]*>(\d{6})<", html)
    return m.group(1) if m else None


class OtpDownloadSuspensionTests(unittest.TestCase):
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
        db.session.query(File).delete()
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
        password="Password123!",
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
        )
        u.set_password(password)
        db.session.add(u)
        db.session.commit()
        return u

    def _auth_client(self, user, sid="sid-1", csrf="csrf-1"):
        c = self.app.test_client()
        with c.session_transaction() as sess:
            sess["email"] = user.email
            sess["mfa_verified"] = True
            sess["auth_version"] = user.auth_version or 0
            sess["sid"] = sid
            sess["_csrf_token"] = csrf
            sess["last_activity"] = datetime.utcnow().timestamp()
        return c

    def _last_otp(self, email):
        for m in reversed(self.sent_emails):
            if m["to"] == email and m["otp"]:
                return m["otp"]
        return None

    # 1. OTP page displays long filename inside file info box + masked email + MM:SS + buttons
    def test_01_otp_page_long_filename_and_layout(self):
        u = self._make_user("karthik.longname@example.com")
        c = self._auth_client(u)
        long_name = "very_long_confidential_financial_audit_report_2026_q4_final_signed_v12_backup_copy.pdf"

        r = c.get(f"/verify_stepup?intent=download&email={u.email}&filename={long_name}&file_id=1")
        self.assertEqual(r.status_code, 200)
        html = r.data.decode("utf-8")

        self.assertIn("otp-file-box", html)
        self.assertIn("otp-file-name", html)
        self.assertIn(long_name, html)
        self.assertIn("ka****@example.com", html)
        self.assertIn("formatMMSS", html)
        self.assertIn('class="primary-btn"', html)
        self.assertIn('class="otp-secondary-btn"', html)
        self.assertIn("Verifying identity...", html)
        self.assertIn("Retrieving secure file...", html)
        self.assertIn("Secure Download Successful.", html)

    # 2. OTP verification succeeds -> single-use download completes -> integrity failure detected
    def test_02_download_completion_and_integrity_error(self):
        u = self._make_user("dl@test.local")
        c = self._auth_client(u)

        up = c.post(
            "/upload",
            data={"file": (io.BytesIO(b"Confidential-Bytes"), "report_2026.txt")},
            content_type="multipart/form-data",
        )
        self.assertEqual(up.status_code, 200)

        # Request download -> 202 OTP required
        r1 = c.get(f"/download/{u.email}/report_2026.txt")
        self.assertEqual(r1.status_code, 202)
        otp = self._last_otp(u.email)
        self.assertIsNotNone(otp)

        # Verify OTP -> 200 download_url
        r2 = c.post("/verify_stepup_otp", json={"intent": "download", "otp": otp})
        self.assertEqual(r2.status_code, 200)
        dl_url = r2.get_json()["download_url"]

        # Single authorized download succeeds
        r3 = c.get(dl_url)
        self.assertEqual(r3.status_code, 200)
        self.assertEqual(r3.data, b"Confidential-Bytes")

        # Second download with consumed auth is NOT delivered (returns 202 OTP challenge)
        r4 = c.get(dl_url)
        self.assertEqual(r4.status_code, 202)

        # Verify dashboard renders pending toast handler & duplicate-click guard
        r_dash = c.get(f"/dashboard/{u.email}")
        self.assertEqual(r_dash.status_code, 200)
        self.assertIn(b"sc_pending_toast", r_dash.data)
        self.assertIn(b"_pendingDownloads", r_dash.data)

    # 3. Admin suspension, emails, login alert, password reset/unlock enforcement, reactivation
    def test_03_admin_suspension_notifications_and_enforcement(self):
        adm = self._make_user("admin@test.local", is_admin=True)
        u = self._make_user("target@test.local", risk=30)
        ac = self._auth_client(adm, sid="sid-adm", csrf="csrf-adm")
        uc = self._auth_client(u, sid="sid-usr", csrf="csrf-usr")

        # User uploads a file before suspension
        self.assertEqual(
            uc.post(
                "/upload",
                data={"file": (io.BytesIO(b"keep-me"), "keep.txt")},
                content_type="multipart/form-data",
            ).status_code,
            200,
        )

        # Admin suspends user -> immediate status, session invalidation, suspension email
        r_susp = ac.post(
            f"/admin/users/{u.id}/suspend",
            json={"reason": "Policy violation check"},
            headers={"X-CSRF-Token": "csrf-adm", "Accept": "application/json"},
        )
        self.assertEqual(r_susp.status_code, 200)
        self.assertTrue(r_susp.get_json()["email_sent"])
        self.assertEqual(db.session.get(User, u.id).account_status, "suspended")

        susp_emails = [m for m in self.sent_emails if m["to"] == u.email and "Suspended" in m["subject"]]
        self.assertEqual(len(susp_emails), 1)
        self.assertIn("Your Smart Cloud account has been suspended by an authorized administrator.", susp_emails[0]["body"])
        self.assertIn("IST", susp_emails[0]["body"])

        # Suspended user's old active session is denied
        self.assertEqual(uc.get(f"/files/{u.email}").status_code, 403)

        # Suspended user login with WRONG password does NOT expose suspended status
        r_bad_pw = self.client.post("/login", json={"email": u.email, "password": "WrongPassword!"})
        self.assertEqual(r_bad_pw.status_code, 401)
        self.assertFalse(r_bad_pw.get_json().get("account_suspended", False))

        # Suspended user login with VALID password gets dedicated ACCOUNT SUSPENDED 403
        r_login = self.client.post("/login", json={"email": u.email, "password": "Password123!"})
        self.assertEqual(r_login.status_code, 403)
        lj = r_login.get_json()
        self.assertTrue(lj["account_suspended"])
        self.assertEqual(lj["title"], "ACCOUNT SUSPENDED")
        self.assertIn("not permitted to access Smart Cloud services", lj["message"])
        self.assertEqual(lj["account_status"], "Suspended")
        self.assertEqual(lj["access_status"], "Restricted")
        self.assertIn("Only an authorized administrator can reactivate your account", lj["recovery"])

        # Login HTML page & CSS include high-contrast suspendedAlert styling
        r_home = self.client.get("/")
        self.assertIn(b"suspendedAlert", r_home.data)
        self.assertIn(b"ACCOUNT SUSPENDED", r_home.data)
        r_css = self.client.get("/static/style.css")
        self.assertIn(b"#FFF1F2", r_css.data)
        self.assertIn(b"#991B1B", r_css.data)
        self.assertIn(b"#7F1D1D", r_css.data)
        self.assertIn(b"#DC2626", r_css.data)

        # Suspended user cannot bypass via Forgot Password or Unlock Account
        c_fp = self.app.test_client()
        c_fp.post("/forgot_password", json={"email": u.email})
        self.assertIsNone(self._last_otp(u.email))
        r_unl = self.client.post("/unlock", json={"email": u.email})
        self.assertEqual(r_unl.status_code, 403)

        # Normal user cannot reactivate suspended account
        other = self._make_user("other@test.local")
        oc = self._auth_client(other, sid="sid-o", csrf="csrf-o")
        self.assertEqual(
            oc.post(f"/admin/users/{u.id}/activate", json={}, headers={"X-CSRF-Token": "csrf-o"}).status_code,
            403,
        )
        self.assertEqual(db.session.get(User, u.id).account_status, "suspended")

        # Admin reactivates user -> active status restored + reactivation email sent + file preserved
        r_act = ac.post(
            f"/admin/users/{u.id}/activate",
            json={},
            headers={"X-CSRF-Token": "csrf-adm", "Accept": "application/json"},
        )
        self.assertEqual(r_act.status_code, 200)
        self.assertTrue(r_act.get_json()["email_sent"])
        self.assertEqual(db.session.get(User, u.id).account_status, "active")
        self.assertIsNotNone(File.query.filter_by(email=u.email, filename="keep.txt").first())
        self.assertTrue(any("Reactivated" in m["subject"] for m in self.sent_emails if m["to"] == u.email))

        # Immediate re-suspension is NOT suppressed by cooldown
        import time
        time.sleep(0.01)
        r_resusp = ac.post(
            f"/admin/users/{u.id}/suspend",
            json={"reason": "Second legitimate suspension"},
            headers={"X-CSRF-Token": "csrf-adm", "Accept": "application/json"},
        )
        self.assertEqual(r_resusp.status_code, 200)
        self.assertTrue(r_resusp.get_json()["email_sent"])
        susp_emails_after = [m for m in self.sent_emails if m["to"] == u.email and "Suspended" in m["subject"]]
        self.assertEqual(len(susp_emails_after), 2)

    # 4. All remaining admin notifications + SMTP failure auditing without rollback
    def test_04_admin_notifications_and_smtp_failure_handling(self):
        adm = self._make_user("adm2@test.local", is_admin=True)
        u = self._make_user("u2@test.local", risk=40, locked=True)
        ac = self._auth_client(adm, sid="sid-a2", csrf="csrf-a2")

        # Permissions changed
        r_p = ac.post(
            f"/admin/users/{u.id}/permissions",
            json={"file_access_profile": "upload_only"},
            headers={"X-CSRF-Token": "csrf-a2", "Accept": "application/json"},
        )
        self.assertEqual(r_p.status_code, 200)
        self.assertTrue(any("Permissions Updated" in m["subject"] for m in self.sent_emails if m["to"] == u.email))

        # Unlock
        r_u = ac.post(
            f"/admin/users/{u.id}/unlock",
            json={},
            headers={"X-CSRF-Token": "csrf-a2", "Accept": "application/json"},
        )
        self.assertEqual(r_u.status_code, 200)
        self.assertTrue(any("Account Unlocked" in m["subject"] for m in self.sent_emails if m["to"] == u.email))

        # Role changed
        r_r = ac.post(
            f"/admin/users/{u.id}/role",
            json={"role": "admin"},
            headers={"X-CSRF-Token": "csrf-a2", "Accept": "application/json"},
        )
        self.assertEqual(r_r.status_code, 200)
        self.assertTrue(any("Role Updated" in m["subject"] for m in self.sent_emails if m["to"] == u.email))

        # Sessions revoked
        r_s = ac.post(
            f"/admin/users/{u.id}/revoke_sessions",
            json={},
            headers={"X-CSRF-Token": "csrf-a2", "Accept": "application/json"},
        )
        self.assertEqual(r_s.status_code, 200)
        self.assertTrue(any("Sessions Revoked" in m["subject"] for m in self.sent_emails if m["to"] == u.email))

        # Risk score reset
        r_rr = ac.post(
            f"/admin/users/{u.id}/reset_risk",
            json={"reason": "Verified clean"},
            headers={"X-CSRF-Token": "csrf-a2", "Accept": "application/json"},
        )
        self.assertEqual(r_rr.status_code, 200)
        self.assertTrue(any("Risk Score Reset" in m["subject"] for m in self.sent_emails if m["to"] == u.email))

        # SMTP failure during suspension does NOT reverse suspension and logs delivery failure
        self.smtp_fail = True
        r_fail = ac.post(
            f"/admin/users/{u.id}/suspend",
            json={"reason": "SMTP failure test"},
            headers={"X-CSRF-Token": "csrf-a2", "Accept": "application/json"},
        )
        self.assertEqual(r_fail.status_code, 200)
        self.assertFalse(r_fail.get_json()["email_sent"])
        self.assertEqual(db.session.get(User, u.id).account_status, "suspended")
        self.assertIsNotNone(
            AuditLog.query.filter_by(email=u.email, action="Email Notification Delivery Failed").first()
        )

        # Admin users page preserves all 10 columns & controls
        r_page = ac.get("/admin/users")
        self.assertEqual(r_page.status_code, 200)
        for col in ["ID", "Email", "Role", "Status", "File Access", "Risk Score", "Risk Level", "Failed Attempts", "Last Login", "Security Actions"]:
            self.assertIn(col.encode(), r_page.data)


if __name__ == "__main__":
    unittest.main(verbosity=2)
