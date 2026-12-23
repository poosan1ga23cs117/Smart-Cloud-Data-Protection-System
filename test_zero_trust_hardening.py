"""
================================================================
ISOLATED ZERO TRUST HARDENING TEST SUITE
================================================================
Uses an isolated temporary SQLite database, mocked SMTP email
delivery, and temporary local storage (never touches production
database, live AWS S3, or real email accounts).

Covers all 29 scenarios in Section 13 plus concurrency, CSRF,
proxy-safe IP extraction, and legacy DB migration safety.
================================================================
"""

import io
import os
import shutil
import sqlite3
import tempfile
import threading
import unittest
from datetime import datetime, timedelta
from unittest.mock import patch

# Configure isolated environment BEFORE importing app/config
_TMP_DIR = tempfile.mkdtemp(prefix="zt_test_")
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
os.environ["TRUST_PROXY_HEADERS"] = "false"
# Deterministic test-only master key (32 bytes hex)
os.environ["MASTER_KEY"] = "01" * 32
os.environ["SECRET_KEY"] = "isolated-test-secret-key-not-for-prod"

from app import create_app  # noqa: E402
import audit  # noqa: E402
from config import Config  # noqa: E402
import email_service  # noqa: E402
from models import (  # noqa: E402
    AuditLog,
    File,
    FileAccessEvent,
    StepUpChallenge,
    User,
    db,
    migrate_database,
)
import s3_manager  # noqa: E402
from security import (  # noqa: E402
    apply_risk_delta,
    get_client_ip,
    limiter,
)


def _extract_otp_from_html(html):
    import re
    m = re.search(r"letter-spacing:10px;[^>]*>(\d{6})<", html)
    return m.group(1) if m else None


class ZeroTrustHardeningTests(unittest.TestCase):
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
        Config.TRUST_PROXY_HEADERS = False
        Config.ALERT_COOLDOWN_SECONDS = 0  # Test every notification cleanly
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
        self.smtp_should_fail = False

        def fake_send(to_email, subject, body):
            if self.smtp_should_fail:
                return False
            self.sent_emails.append({
                "to": to_email,
                "subject": subject,
                "body": body,
                "otp": _extract_otp_from_html(body),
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

        # Clean tables between tests inside isolated DB
        db.session.query(FileAccessEvent).delete()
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

    # ---------------- helpers ----------------

    def _create_user(
        self,
        email,
        password="StrongPassword123!",
        is_admin=False,
        role="user",
        risk_score=0,
        account_locked=False,
        account_status="active",
        profile="full_access",
    ):
        u = User(
            email=email,
            is_admin=is_admin,
            role="admin" if is_admin else role,
            risk_score=risk_score,
            account_locked=account_locked,
            account_status=account_status,
            file_access_profile=profile,
            email_verified=True,
        )
        u.set_password(password)
        db.session.add(u)
        db.session.commit()
        return u

    def _login_session(self, client, user, sid="sess-fixed-1", csrf="csrf-tok-1"):
        with client.session_transaction() as sess:
            sess["email"] = user.email
            sess["mfa_verified"] = True
            sess["auth_version"] = user.auth_version or 0
            sess["sid"] = sid
            sess["_csrf_token"] = csrf
            sess["last_activity"] = datetime.utcnow().timestamp()

    def _upload_file(self, client, filename="secret.txt", content=b"Top Secret Data"):
        return client.post(
            "/upload",
            data={"file": (io.BytesIO(content), filename)},
            content_type="multipart/form-data",
        )

    def _last_otp_for(self, email):
        for msg in reversed(self.sent_emails):
            if msg["to"] == email and msg["otp"]:
                return msg["otp"]
        return None

    # ============================================================
    # RISK SCORE ENFORCEMENT (Scenarios 1–7)
    # ============================================================

    def test_01_risk_78_to_80_locks_immediately(self):
        u = self._create_user("alice@test.local", risk_score=78)
        blocked, msg, new_score = apply_risk_delta(u, 2, reason="Boundary test")
        self.assertTrue(blocked)
        self.assertEqual(new_score, 80)
        reloaded = db.session.get(User, u.id)
        self.assertTrue(reloaded.account_locked)
        self.assertIsNone(reloaded.locked_until)
        subjects = [m["subject"] for m in self.sent_emails if m["to"] == u.email]
        self.assertTrue(any("Threshold Reached" in s for s in subjects))
        self.assertTrue(any("Account Locked" in s for s in subjects))
        self.assertIsNotNone(
            AuditLog.query.filter_by(email=u.email, action="Risk Threshold Reached").first()
        )

    def test_02_existing_user_risk_167_blocked_on_all_protected_ops(self):
        u = self._create_user("high@test.local", risk_score=167, account_locked=False)
        self._login_session(self.client, u)

        # Upload blocked
        r_up = self._upload_file(self.client, "a.txt", b"data")
        self.assertEqual(r_up.status_code, 403)

        # Persisted score NOT lowered below 100 and account NOW locked
        reloaded = db.session.get(User, u.id)
        self.assertTrue(reloaded.account_locked)
        self.assertEqual(reloaded.risk_score, 167)

        # Re-establish cookie with stale auth_version -> rejected (403 locks & terminates session)
        self._login_session(self.client, reloaded)
        self.assertEqual(self.client.get(f"/files/{u.email}").status_code, 403)
        # Re-establish cookie -> download also blocked
        self._login_session(self.client, db.session.get(User, u.id))
        self.assertEqual(self.client.get(f"/download/{u.email}/a.txt").status_code, 403)

    def test_03_active_session_invalidated_on_lock_and_challenges_revoked(self):
        u = self._create_user("sess@test.local", risk_score=0)
        c = self.app.test_client()
        self._login_session(c, u, sid="sid-active")
        self.assertEqual(self._upload_file(c, "doc.txt", b"hello").status_code, 200)
        f = File.query.filter_by(email=u.email, filename="doc.txt").first()

        # Request download OTP (creates pending challenge)
        self.assertEqual(c.get(f"/download/{u.email}/doc.txt").status_code, 202)
        ch = StepUpChallenge.query.filter_by(user_id=u.id, intent="download").first()
        self.assertIsNotNone(ch)
        self.assertEqual(ch.status, "pending")

        # Risk jumps to 80 -> lock + invalidate sessions + revoke challenges
        old_v = u.auth_version or 0
        apply_risk_delta(u, 80, reason="Simulated risk spike")
        reloaded = db.session.get(User, u.id)
        self.assertTrue(reloaded.account_locked)
        self.assertGreater(reloaded.auth_version, old_v)

        ch_after = db.session.get(StepUpChallenge, ch.id)
        self.assertEqual(ch_after.status, "revoked")

        # Old session cookie is rejected immediately
        self.assertIn(c.get(f"/files/{u.email}").status_code, (401, 403))

    def test_04_normal_upload_and_download_do_not_increase_risk(self):
        u = self._create_user("normal@test.local", risk_score=0)
        self._login_session(self.client, u)
        self.assertEqual(self._upload_file(self.client, "ok.txt", b"payload").status_code, 200)
        self.assertEqual(db.session.get(User, u.id).risk_score, 0)

        self.assertEqual(self.client.get(f"/download/{u.email}/ok.txt").status_code, 202)
        otp = self._last_otp_for(u.email)
        self.assertEqual(
            self.client.post("/verify_stepup_otp", json={"intent": "download", "otp": otp}).status_code,
            200,
        )
        dl = self.client.get(f"/download/{u.email}/ok.txt")
        self.assertEqual(dl.status_code, 200)
        self.assertEqual(dl.data, b"payload")
        self.assertEqual(db.session.get(User, u.id).risk_score, 0)

    def test_05_account_recovery_resets_safely_and_sends_email(self):
        u = self._create_user("recov@test.local", risk_score=167, account_locked=True)
        old_version = u.auth_version or 0
        self.client.post("/unlock", json={"email": u.email})
        otp = self._last_otp_for(u.email)
        self.assertIsNotNone(otp)

        r = self.client.post("/verify_otp", json={"email": u.email, "otp": otp, "mode": "unlock"})
        self.assertEqual(r.status_code, 200)
        reloaded = db.session.get(User, u.id)
        self.assertFalse(reloaded.account_locked)
        self.assertLess(reloaded.risk_score, 80)
        self.assertGreater(reloaded.auth_version, old_version)
        self.assertTrue(any("Recovered" in m["subject"] for m in self.sent_emails if m["to"] == u.email))

    def test_06_risk_score_clamped_at_100_for_new_increments(self):
        u = self._create_user("clamp@test.local", risk_score=70)
        _, _, new_score = apply_risk_delta(u, 60, reason="Big jump")
        self.assertEqual(new_score, 100)
        self.assertEqual(db.session.get(User, u.id).risk_score, 100)

    def test_07_risk_lock_does_not_auto_expire_or_bypass_by_login(self):
        u = self._create_user("noauto@test.local", risk_score=85, account_locked=False)
        apply_risk_delta(u, 0, reason="Enforce")
        r = self.client.post("/login", json={"email": u.email, "password": "StrongPassword123!"})
        self.assertEqual(r.status_code, 403)
        self.assertTrue(r.get_json().get("unlock_required"))

    # ============================================================
    # DOWNLOAD MFA, SINGLE-USE, CONCURRENCY & SMTP FAILURE
    # ============================================================

    def test_08_download_without_otp_never_delivers_file(self):
        u = self._create_user("mfa@test.local")
        self._login_session(self.client, u)
        self._upload_file(self.client, "p.pdf", b"PDF-SECRET-BYTES")

        r = self.client.get(f"/download/{u.email}/p.pdf")
        self.assertEqual(r.status_code, 202)
        self.assertNotIn(b"PDF-SECRET-BYTES", r.data)
        self.assertTrue(r.get_json()["download_otp_required"])
        # DEV_MODE is False -> OTP must NEVER be exposed in response
        self.assertNotIn("otp", r.get_json())
        self.assertEqual(self.client.get("/dev/otp").status_code, 404)

    def test_09_wrong_and_expired_download_otp_denied(self):
        u = self._create_user("mfa2@test.local")
        self._login_session(self.client, u)
        self._upload_file(self.client, "q.txt", b"Q-DATA")
        self.assertEqual(self.client.get(f"/download/{u.email}/q.txt").status_code, 202)
        otp = self._last_otp_for(u.email)

        # Wrong OTP
        bad = "000000" if otp != "000000" else "999999"
        r_bad = self.client.post("/verify_stepup_otp", json={"intent": "download", "otp": bad})
        self.assertEqual(r_bad.status_code, 401)

        # Expire challenge
        ch = StepUpChallenge.query.filter_by(user_id=u.id, intent="download").first()
        ch.otp_expiry = datetime.utcnow() - timedelta(seconds=5)
        db.session.commit()
        r_exp = self.client.post("/verify_stepup_otp", json={"intent": "download", "otp": otp})
        self.assertEqual(r_exp.status_code, 401)
        self.assertIn("expired", r_exp.get_json()["message"].lower())

    def test_10_otp_and_authorization_cannot_be_reused(self):
        u = self._create_user("reuse@test.local")
        self._login_session(self.client, u)
        self._upload_file(self.client, "once.txt", b"ONCE-DATA")
        self.assertEqual(self.client.get(f"/download/{u.email}/once.txt").status_code, 202)
        otp = self._last_otp_for(u.email)

        self.assertEqual(
            self.client.post("/verify_stepup_otp", json={"intent": "download", "otp": otp}).status_code,
            200,
        )
        # Replaying same OTP fails
        self.assertEqual(
            self.client.post("/verify_stepup_otp", json={"intent": "download", "otp": otp}).status_code,
            400,
        )
        # First download succeeds
        r1 = self.client.get(f"/download/{u.email}/once.txt")
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.data, b"ONCE-DATA")
        # Second download requires a brand-new OTP (returns 202, no file bytes)
        r2 = self.client.get(f"/download/{u.email}/once.txt")
        self.assertEqual(r2.status_code, 202)
        self.assertNotIn(b"ONCE-DATA", r2.data)

    def test_11_concurrent_single_use_authorization_allows_only_one(self):
        from security import authorize_stepup_challenge, consume_download_authorization, create_stepup_challenge
        u = self._create_user("conc@test.local")
        f = File(
            email=u.email,
            filename="race.txt",
            s3_prefix="raceprefix",
            fragment_count=1,
            sha256_hash="a" * 64,
            file_size=10,
            file_type=".txt",
        )
        db.session.add(f)
        db.session.commit()

        uid = u.id
        fid = f.id
        ch, _, _ = create_stepup_challenge(u, "download", file_id=fid, filename="race.txt", session_id="sid-race")
        token = authorize_stepup_challenge(ch)

        results = []
        res_lock = threading.Lock()
        barrier = threading.Barrier(5)

        def worker():
            with self.app.app_context():
                barrier.wait()
                ok = consume_download_authorization(uid, fid, "race.txt", "sid-race", token)
                with res_lock:
                    results.append(ok)

        threads = [threading.Thread(target=worker) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(results.count(True), 1, f"Expected exactly 1 winner, got {results}")
        self.assertEqual(results.count(False), 4)

    def test_12_smtp_failure_blocks_download_otp(self):
        u = self._create_user("smtpfail@test.local")
        self._login_session(self.client, u)
        self._upload_file(self.client, "mail.txt", b"BLOCK-ON-SMTP")

        self.smtp_should_fail = True
        r = self.client.get(f"/download/{u.email}/mail.txt")
        self.assertEqual(r.status_code, 500)
        self.assertNotIn(b"BLOCK-ON-SMTP", r.data)
        self.assertIsNotNone(
            AuditLog.query.filter_by(email=u.email, action="OTP Delivery Failed (Download)").first()
        )
        ch = StepUpChallenge.query.filter_by(user_id=u.id, intent="download").first()
        self.assertEqual(ch.status, "revoked")

    # ============================================================
    # ADMIN GRANULAR PERMISSIONS & CSRF
    # ============================================================

    def test_13_permission_profiles_enforced_strictly(self):
        admin = self._create_user("admin@test.local", is_admin=True)
        u = self._create_user("perm@test.local", profile="upload_only")
        ac = self.app.test_client()
        uc = self.app.test_client()
        self._login_session(ac, admin, sid="s-adm", csrf="csrf-adm")
        self._login_session(uc, u, sid="s-usr", csrf="csrf-usr")

        # Upload Only: upload allowed, download & delete denied
        self.assertEqual(self._upload_file(uc, "u.txt", b"u-data").status_code, 200)
        f = File.query.filter_by(email=u.email, filename="u.txt").first()
        self.assertEqual(uc.get(f"/download/{u.email}/u.txt").status_code, 403)
        self.assertEqual(uc.post(f"/files/{f.id}/delete").status_code, 403)

        # Admin changes to Download Only -> upload denied, download allowed, delete denied
        r = ac.post(
            f"/admin/users/{u.id}/permissions",
            json={"file_access_profile": "download_only"},
            headers={"X-CSRF-Token": "csrf-adm"},
        )
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self._upload_file(uc, "u2.txt", b"x").status_code, 403)
        self.assertEqual(uc.get(f"/download/{u.email}/u.txt").status_code, 202)
        self.assertEqual(uc.post(f"/files/{f.id}/delete").status_code, 403)
        # Verify role NOT promoted
        self.assertFalse(db.session.get(User, u.id).is_admin)
        # Email sent
        self.assertTrue(any("Permissions Updated" in m["subject"] for m in self.sent_emails if m["to"] == u.email))

        # Admin changes to Upload and Download -> delete denied
        ac.post(
            f"/admin/users/{u.id}/permissions",
            json={"file_access_profile": "upload_download"},
            headers={"X-CSRF-Token": "csrf-adm"},
        )
        self.assertEqual(uc.post(f"/files/{f.id}/delete").status_code, 403)

        # Admin changes to No Access -> verify on fresh risk score (all ops denied)
        reloaded_u = db.session.get(User, u.id)
        reloaded_u.risk_score = 0
        db.session.commit()
        ac.post(
            f"/admin/users/{u.id}/permissions",
            json={"file_access_profile": "no_access"},
            headers={"X-CSRF-Token": "csrf-adm"},
        )
        self.assertEqual(self._upload_file(uc, "u3.txt", b"x").status_code, 403)
        self.assertEqual(uc.get(f"/download/{u.email}/u.txt").status_code, 403)
        self.assertEqual(uc.post(f"/files/{f.id}/delete").status_code, 403)
        # 6th total denied attempt in real life would lock at >= 80 — verified above
        self.assertEqual(db.session.get(User, u.id).risk_score, 45)

    def test_14_normal_user_cannot_change_permissions_and_csrf_enforced(self):
        admin = self._create_user("adm2@test.local", is_admin=True)
        u = self._create_user("norm2@test.local", profile="no_access")
        ac = self.app.test_client()
        uc = self.app.test_client()
        self._login_session(ac, admin, sid="s-a2", csrf="csrf-a2")
        self._login_session(uc, u, sid="s-u2", csrf="csrf-u2")

        # Normal user denied
        r_user = uc.post(
            f"/admin/users/{u.id}/permissions",
            json={"file_access_profile": "full_access"},
            headers={"X-CSRF-Token": "csrf-u2"},
        )
        self.assertEqual(r_user.status_code, 403)

        # Admin WITHOUT CSRF token denied
        r_nocsrf = ac.post(
            f"/admin/users/{u.id}/permissions",
            json={"file_access_profile": "full_access"},
        )
        self.assertEqual(r_nocsrf.status_code, 403)
        self.assertEqual(db.session.get(User, u.id).file_access_profile, "no_access")

    def test_15_permission_revoked_during_otp_verification_denies_operation(self):
        admin = self._create_user("adm3@test.local", is_admin=True)
        u = self._create_user("rev@test.local", profile="full_access")
        ac = self.app.test_client()
        uc = self.app.test_client()
        self._login_session(ac, admin, sid="s-a3", csrf="csrf-a3")
        self._login_session(uc, u, sid="s-u3", csrf="csrf-u3")

        self._upload_file(uc, "mid.txt", b"MID-DATA")
        self.assertEqual(uc.get(f"/download/{u.email}/mid.txt").status_code, 202)
        otp = self._last_otp_for(u.email)

        # Admin revokes download permission mid-flight
        r = ac.post(
            f"/admin/users/{u.id}/permissions",
            json={"file_access_profile": "upload_only"},
            headers={"X-CSRF-Token": "csrf-a3"},
        )
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["revoked_challenges"], 1)

        # User submitting valid OTP is DENIED
        r_ver = uc.post("/verify_stepup_otp", json={"intent": "download", "otp": otp})
        self.assertEqual(r_ver.status_code, 403)

    # ============================================================
    # RATE LIMITING & PROXY-SAFE IP
    # ============================================================

    def test_16_rate_limit_returns_429_and_creates_audit_entry(self):
        u = self._create_user("rl@test.local")
        # Login limit is 5/min
        statuses = []
        for _ in range(6):
            r = self.client.post("/login", json={"email": u.email, "password": "StrongPassword123!"})
            statuses.append(r.status_code)
        self.assertIn(429, statuses)
        self.assertIsNotNone(
            AuditLog.query.filter_by(action="IP Rate Limit Exceeded").first()
        )

    def test_17_untrusted_xff_ignored_and_trusted_proxy_supported(self):
        Config.TRUST_PROXY_HEADERS = False
        with self.app.test_request_context("/", headers={"X-Forwarded-For": "1.2.3.4"}, environ_base={"REMOTE_ADDR": "10.0.0.5"}):
            self.assertEqual(get_client_ip(), "10.0.0.5")

        Config.TRUST_PROXY_HEADERS = True
        Config.TRUSTED_PROXY_COUNT = 1
        try:
            with self.app.test_request_context("/", headers={"X-Forwarded-For": "9.9.9.9, 203.0.113.7"}, environ_base={"REMOTE_ADDR": "127.0.0.1"}):
                self.assertEqual(get_client_ip(), "203.0.113.7")
        finally:
            Config.TRUST_PROXY_HEADERS = False

    # ============================================================
    # SUSPICIOUS BULK FILE ACCESS (>10 DISTINCT FILES / 60s)
    # ============================================================

    def test_18_bulk_file_access_limit_blocks_11th_distinct_file(self):
        u = self._create_user("bulk@test.local")
        self._login_session(self.client, u)

        # Upload 11 distinct files
        files = []
        for i in range(11):
            r = self._upload_file(self.client, f"bulk_{i}.txt", f"data-{i}".encode())
            self.assertEqual(r.status_code, 200)
            files.append(File.query.filter_by(email=u.email, filename=f"bulk_{i}.txt").first())

        # Download first 10 distinct files -> all allowed
        # (reset per-minute OTP endpoint limiter to isolate bulk-access policy test)
        for i in range(10):
            limiter.reset()
            self.assertEqual(self.client.get(f"/download/{u.email}/bulk_{i}.txt").status_code, 202)
            otp = self._last_otp_for(u.email)
            self.assertEqual(
                self.client.post("/verify_stepup_otp", json={"intent": "download", "otp": otp}).status_code,
                200,
            )
            r_dl = self.client.get(f"/download/{u.email}/bulk_{i}.txt")
            self.assertEqual(r_dl.status_code, 200)

        # 11th distinct file within 60s -> blocked (429), risk increased, audited, emailed
        limiter.reset()
        self.assertEqual(self.client.get(f"/download/{u.email}/bulk_10.txt").status_code, 202)
        otp11 = self._last_otp_for(u.email)
        self.assertEqual(
            self.client.post("/verify_stepup_otp", json={"intent": "download", "otp": otp11}).status_code,
            200,
        )
        r_bulk = self.client.get(f"/download/{u.email}/bulk_10.txt")
        self.assertEqual(r_bulk.status_code, 429)
        self.assertGreater(db.session.get(User, u.id).risk_score, 0)
        self.assertIsNotNone(
            AuditLog.query.filter_by(email=u.email, action="Suspicious Bulk File Access Detected").first()
        )
        self.assertTrue(any("Bulk File Access" in m["subject"] for m in self.sent_emails if m["to"] == u.email))

    # ============================================================
    # TAMPERING & CROSS-USER OWNERSHIP
    # ============================================================

    def test_19_cross_user_access_denied_and_tampering_blocked(self):
        ua = self._create_user("owner@test.local")
        ub = self._create_user("attacker@test.local")
        ca = self.app.test_client()
        cb = self.app.test_client()
        self._login_session(ca, ua, sid="s-oa")
        self._login_session(cb, ub, sid="s-ob")

        self._upload_file(ca, "priv.txt", b"PRIVATE-OWNER-CONTENT")
        rec = File.query.filter_by(email=ua.email, filename="priv.txt").first()

        # Cross-user download by filename, by file ID, and delete -> all 403
        self.assertEqual(cb.get(f"/download/{ua.email}/priv.txt").status_code, 403)
        self.assertEqual(cb.get(f"/download/file/{rec.id}").status_code, 403)
        self.assertEqual(cb.post(f"/files/{rec.id}/delete").status_code, 403)
        self.assertGreaterEqual(db.session.get(User, ub.id).risk_score, 75)

        # Tamper with encrypted fragment on disk -> owner download blocked & alerted
        frag_path = os.path.join(_TMP_UPLOADS, f"{rec.s3_prefix}.enc.part0")
        with open(frag_path, "r+b") as fh:
            data = bytearray(fh.read())
            data[-5] ^= 0xFF
            fh.seek(0)
            fh.write(data)

        self.assertEqual(ca.get(f"/download/{ua.email}/priv.txt").status_code, 202)
        otp = self._last_otp_for(ua.email)
        self.assertEqual(
            ca.post("/verify_stepup_otp", json={"intent": "download", "otp": otp}).status_code,
            200,
        )
        r_tamp = ca.get(f"/download/{ua.email}/priv.txt")
        self.assertEqual(r_tamp.status_code, 403)
        self.assertTrue(any("Integrity Alert" in m["subject"] for m in self.sent_emails if m["to"] == ua.email))

    # ============================================================
    # AUDIT METADATA INTEGRITY & LEGACY MIGRATION SAFETY
    # ============================================================

    def test_20_audit_chain_and_metadata_tamper_detection(self):
        audit.log_activity(
            "meta@test.local",
            "Admin Permissions Updated",
            filename="User:x@test.local",
            status="Success",
            reason="Initial reason",
            actor_email="admin@test.local",
            details={"old": "full_access", "new": "upload_only"},
        )
        ok, broken = audit.verify_chain()
        self.assertTrue(ok)
        self.assertIsNone(broken)

        row = AuditLog.query.order_by(AuditLog.id.desc()).first()
        row.reason = "Tampered reason"
        db.session.commit()
        ok2, broken2 = audit.verify_chain()
        self.assertFalse(ok2)
        self.assertEqual(broken2, row.id)

    def test_21_legacy_database_migration_preserves_records_and_locks_high_risk(self):
        mig_db = os.path.join(_TMP_DIR, "legacy_mig.db")
        conn = sqlite3.connect(mig_db)
        conn.execute(
            "CREATE TABLE user (id INTEGER PRIMARY KEY, email VARCHAR(120) UNIQUE, "
            "password VARCHAR(200), risk_score INTEGER DEFAULT 0, "
            "failed_attempts INTEGER DEFAULT 0, account_locked BOOLEAN DEFAULT 0, "
            "lock_time DATETIME, login_count INTEGER DEFAULT 0, last_login DATETIME, "
            "last_logout DATETIME)"
        )
        conn.execute(
            "INSERT INTO user (email, password, risk_score, account_locked) "
            "VALUES ('legacy_ok@test.local', 'hash1', 10, 0), "
            "('legacy_hi@test.local', 'hash2', 167, 0)"
        )
        conn.commit()
        conn.close()

        from flask import Flask
        tmp_app = Flask(__name__)
        tmp_app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + mig_db.replace("\\", "/")
        tmp_app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
        from models import SQLAlchemy
        # Run migrate_database via isolated app engine swap
        orig_uri = self.app.config["SQLALCHEMY_DATABASE_URI"]
        conn = sqlite3.connect(mig_db)
        cols = [r[1] for r in conn.execute("PRAGMA table_info(user)").fetchall()]
        conn.close()
        self.assertNotIn("file_access_profile", cols)
        # Re-use migration function in a subprocess against isolated DB
        import subprocess, sys
        script = (
            "import os; "
            f"os.environ['DATABASE_URL']='sqlite:///{mig_db.replace(chr(92), '/')}'; "
            "from app import create_app; from models import User; "
            "app=create_app(); "
            "ctx=app.app_context(); ctx.push(); "
            "u1=User.query.filter_by(email='legacy_ok@test.local').first(); "
            "u2=User.query.filter_by(email='legacy_hi@test.local').first(); "
            "assert u1 is not None and u2 is not None; "
            "assert u1.file_access_profile == 'full_access'; "
            "assert not u1.account_locked; "
            "assert u2.risk_score == 167 and u2.account_locked; "
            "print('MIGRATION_OK')"
        )
        res = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=True)
        self.assertIn("MIGRATION_OK", res.stdout)

    # ============================================================
    # UI PRESERVATION & AUDIT WATERMARK REMOVAL
    # ============================================================

    def test_22_ui_preserved_and_admin_controls_rendered(self):
        admin = self._create_user("uiadmin@test.local", is_admin=True)
        self._login_session(self.client, admin, sid="s-ui", csrf="csrf-ui")

        # Login page
        r_home = self.client.get("/")
        self.assertEqual(r_home.status_code, 200)
        self.assertIn(b"Zero Trust", r_home.data)

        # Admin users page contains compact File Access selector & Save button
        r_users = self.client.get("/admin/users")
        self.assertEqual(r_users.status_code, 200)
        self.assertIn(b"File Access", r_users.data)
        self.assertIn(b"Upload Only", r_users.data)
        self.assertIn(b"Download Only", r_users.data)
        self.assertIn(b"Upload and Download", r_users.data)
        self.assertIn(b"Full Access", r_users.data)
        self.assertIn(b"No Access", r_users.data)

        # Admin logs page has NO watermark text
        r_logs = self.client.get("/admin/logs")
        self.assertEqual(r_logs.status_code, 200)
        self.assertNotIn(b"Displaying all columns simultaneously", r_logs.data)
        self.assertIn(b"Previous Hash", r_logs.data)
        self.assertIn(b"Current Hash", r_logs.data)
        self.assertIn(b"Timestamp", r_logs.data)


if __name__ == "__main__":
    unittest.main(verbosity=2)
