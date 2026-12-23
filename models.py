import hashlib
import hmac
from datetime import datetime, timedelta

from flask_bcrypt import Bcrypt
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import inspect, text

db = SQLAlchemy()
bcrypt = Bcrypt()


# ============================================================
# USER MODEL
# ============================================================

class User(db.Model):

    __tablename__ = "user"

    id = db.Column(db.Integer, primary_key=True)

    email = db.Column(db.String(120), unique=True, nullable=False)

    password = db.Column(db.String(200), nullable=False)

    # ---------------- Security ----------------

    risk_score = db.Column(db.Integer, default=0)

    failed_attempts = db.Column(db.Integer, default=0)

    account_locked = db.Column(db.Boolean, default=False)

    lock_time = db.Column(db.DateTime, nullable=True)

    # Locked until this timestamp (30 minutes by default).
    locked_until = db.Column(db.DateTime, nullable=True)

    # Reason and initiator for current lock (risk_policy, brute_force, admin, etc.).
    lock_reason = db.Column(db.String(255), nullable=True)

    locked_by = db.Column(db.String(120), nullable=True)

    last_risk_event_at = db.Column(db.DateTime, nullable=True)

    # ---------------- MFA ----------------

    otp = db.Column(db.String(64), nullable=True)

    otp_expiry = db.Column(db.DateTime, nullable=True)

    otp_created_at = db.Column(db.DateTime, nullable=True)

    otp_attempts = db.Column(db.Integer, default=0)

    otp_resends = db.Column(db.Integer, default=0)

    mfa_enabled = db.Column(db.Boolean, default=True)

    # ---------------- Account Unlock (email OTP) ----------------

    unlock_otp = db.Column(db.String(64), nullable=True)

    unlock_expiry = db.Column(db.DateTime, nullable=True)

    unlock_otp_created_at = db.Column(db.DateTime, nullable=True)

    unlock_otp_attempts = db.Column(db.Integer, default=0)

    unlock_otp_resends = db.Column(db.Integer, default=0)

    # ---------------- Step-Up OTP (sensitive operations) ----------------
    # Every sensitive operation (Download / Delete / Password Change)
    # requires its own Email OTP. Only the SHA-256 hash is stored.
    # Each operation keeps independent attempts + resend counters.

    download_otp_hash = db.Column(db.String(64), nullable=True)

    download_otp_created_at = db.Column(db.DateTime, nullable=True)

    download_otp_expiry = db.Column(db.DateTime, nullable=True)

    download_otp_attempts = db.Column(db.Integer, default=0)

    download_otp_resends = db.Column(db.Integer, default=0)

    delete_otp_hash = db.Column(db.String(64), nullable=True)

    delete_otp_created_at = db.Column(db.DateTime, nullable=True)

    delete_otp_expiry = db.Column(db.DateTime, nullable=True)

    delete_otp_attempts = db.Column(db.Integer, default=0)

    delete_otp_resends = db.Column(db.Integer, default=0)

    password_otp_hash = db.Column(db.String(64), nullable=True)

    password_otp_created_at = db.Column(db.DateTime, nullable=True)

    password_otp_expiry = db.Column(db.DateTime, nullable=True)

    password_otp_attempts = db.Column(db.Integer, default=0)

    password_otp_resends = db.Column(db.Integer, default=0)

    # ---------------- Session Invalidation ----------------
    # Incremented on password change. Any session whose recorded
    # auth_version is older than this value is destroyed, which logs
    # out ALL active sessions of the user.

    auth_version = db.Column(db.Integer, default=0)

    # ---------------- Email Verification ----------------

    email_verified = db.Column(db.Boolean, default=False)

    # ---------------- Zero Trust Context ----------------

    last_login_ip = db.Column(db.String(50), nullable=True)

    last_device = db.Column(db.String(300), nullable=True)

    # ---------------- Roles & Status ----------------

    is_admin = db.Column(db.Boolean, default=False)

    role = db.Column(db.String(50), default="user")

    role_updated_at = db.Column(db.DateTime, nullable=True)

    role_updated_by = db.Column(db.String(120), nullable=True)

    # Granular file-operation access profile managed by admins:
    # upload_only | download_only | upload_download | full_access | no_access
    file_access_profile = db.Column(db.String(32), default="full_access", nullable=False)

    permissions_updated_at = db.Column(db.DateTime, nullable=True)

    permissions_updated_by = db.Column(db.String(120), nullable=True)

    account_status = db.Column(db.String(20), default="active")

    suspended_at = db.Column(db.DateTime, nullable=True)

    suspended_by = db.Column(db.String(120), nullable=True)

    suspension_reason = db.Column(db.String(255), nullable=True)

    deactivated_at = db.Column(db.DateTime, nullable=True)

    deactivated_by = db.Column(db.String(120), nullable=True)

    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    # ---------------- Dashboard Statistics ----------------

    login_count = db.Column(db.Integer, default=0)

    last_login = db.Column(db.DateTime, nullable=True)

    last_logout = db.Column(db.DateTime, nullable=True)

    password_changed_at = db.Column(db.DateTime, nullable=True)

    # -------------------------------------------------------

    def set_password(self, password):
        self.password = bcrypt.generate_password_hash(
            password
        ).decode("utf-8")

    def check_password(self, password):
        return bcrypt.check_password_hash(
            self.password,
            password
        )

    def set_otp(self, otp_plain, ttl_seconds=300):
        """Stores only the SHA-256 hash of the OTP, never plaintext."""
        self.otp = hashlib.sha256(
            otp_plain.encode("utf-8")
        ).hexdigest()
        self.otp_expiry = datetime.utcnow() + timedelta(
            seconds=ttl_seconds
        )

    def verify_otp(self, otp_plain):
        if not self.otp or not self.otp_expiry:
            return False
        if datetime.utcnow() > self.otp_expiry:
            return False
        candidate = hashlib.sha256(
            otp_plain.encode("utf-8")
        ).hexdigest()
        return hmac.compare_digest(candidate, self.otp)

    def otp_expired(self):
        """True when a stored OTP exists but its expiry has passed."""
        return (
            self.otp is not None
            and self.otp_expiry is not None
            and datetime.utcnow() > self.otp_expiry
        )

    def clear_otp(self):
        self.otp = None
        self.otp_expiry = None
        self.otp_created_at = None
        self.otp_attempts = 0
        self.otp_resends = 0

    def set_unlock_otp(self, otp_plain, ttl_seconds=600):
        """Stores only the SHA-256 hash of the unlock OTP."""
        now = datetime.utcnow()
        self.unlock_otp = hashlib.sha256(
            otp_plain.encode("utf-8")
        ).hexdigest()
        self.unlock_otp_created_at = now
        self.unlock_expiry = now + timedelta(
            seconds=ttl_seconds
        )
        self.unlock_otp_attempts = 0

    def verify_unlock_otp(self, otp_plain):
        if not self.unlock_otp or not self.unlock_expiry:
            return False
        if datetime.utcnow() > self.unlock_expiry:
            return False
        candidate = hashlib.sha256(
            otp_plain.encode("utf-8")
        ).hexdigest()
        return hmac.compare_digest(candidate, self.unlock_otp)

    def unlock_otp_expired(self):
        """True when a stored unlock OTP has passed its expiry."""
        return (
            self.unlock_otp is not None
            and self.unlock_expiry is not None
            and datetime.utcnow() > self.unlock_expiry
        )

    def clear_unlock_otp(self):
        self.unlock_otp = None
        self.unlock_expiry = None
        self.unlock_otp_created_at = None
        self.unlock_otp_attempts = 0
        self.unlock_otp_resends = 0

    # ---------------- Step-Up OTP (shared helpers) ----------------
    # kind is one of: "download", "delete", "password".
    # Plaintext OTP is never stored - only the SHA-256 hash.

    def set_stepup_otp(self, kind, otp_plain, ttl_seconds=300):
        """Stores a SHA-256 hashed OTP for a step-up operation.
        Attempts are reset (fresh OTP = fresh attempts); the resend
        counter is managed by the caller (see issue_stepup_otp)."""
        now = datetime.utcnow()
        setattr(self, f"{kind}_otp_hash", hashlib.sha256(
            otp_plain.encode("utf-8")
        ).hexdigest())
        setattr(self, f"{kind}_otp_created_at", now)
        setattr(self, f"{kind}_otp_expiry", now + timedelta(
            seconds=ttl_seconds
        ))
        setattr(self, f"{kind}_otp_attempts", 0)

    def verify_stepup_otp(self, kind, otp_plain):
        otp_hash = getattr(self, f"{kind}_otp_hash", None)
        expiry = getattr(self, f"{kind}_otp_expiry", None)
        if not otp_hash or not expiry:
            return False
        if datetime.utcnow() > expiry:
            return False
        candidate = hashlib.sha256(
            otp_plain.encode("utf-8")
        ).hexdigest()
        return hmac.compare_digest(candidate, otp_hash)

    def stepup_otp_expired(self, kind):
        """True when a stored step-up OTP has passed its expiry."""
        otp_hash = getattr(self, f"{kind}_otp_hash", None)
        expiry = getattr(self, f"{kind}_otp_expiry", None)
        return (
            otp_hash is not None
            and expiry is not None
            and datetime.utcnow() > expiry
        )

    def clear_stepup_otp(self, kind):
        setattr(self, f"{kind}_otp_hash", None)
        setattr(self, f"{kind}_otp_created_at", None)
        setattr(self, f"{kind}_otp_expiry", None)
        setattr(self, f"{kind}_otp_attempts", 0)
        setattr(self, f"{kind}_otp_resends", 0)

    def stepup_otp_attempts(self, kind):
        return getattr(self, f"{kind}_otp_attempts", 0) or 0

    def increment_stepup_otp_attempts(self, kind):
        setattr(
            self,
            f"{kind}_otp_attempts",
            (getattr(self, f"{kind}_otp_attempts", 0) or 0) + 1,
        )

    def stepup_otp_resends(self, kind):
        return getattr(self, f"{kind}_otp_resends", 0) or 0

    def increment_stepup_otp_resends(self, kind):
        setattr(
            self,
            f"{kind}_otp_resends",
            (getattr(self, f"{kind}_otp_resends", 0) or 0) + 1,
        )

    def bump_auth_version(self):
        """Invalidates every active session for this user."""
        self.auth_version = (self.auth_version or 0) + 1

    def __repr__(self):
        return f"<User {self.email}>"


# ============================================================
# FILE MODEL
# Stores metadata for encrypted, fragmented cloud files.
# ============================================================

class File(db.Model):

    __tablename__ = "file"

    id = db.Column(db.Integer, primary_key=True)

    email = db.Column(db.String(120), nullable=False, index=True)

    filename = db.Column(db.String(255), nullable=False)

    s3_prefix = db.Column(db.String(255), nullable=False, unique=True)

    fragment_count = db.Column(db.Integer, default=1)

    sha256_hash = db.Column(db.String(64), nullable=False)

    file_size = db.Column(db.Integer, default=0)

    file_type = db.Column(db.String(50), nullable=True)

    upload_time = db.Column(
        db.DateTime,
        default=datetime.utcnow
    )

    def fragment_keys(self):
        return [
            f"{self.s3_prefix}.enc.part{i}"
            for i in range(self.fragment_count)
        ]

    def __repr__(self):
        return f"<File {self.filename} by {self.email}>"


# ============================================================
# AUDIT LOG MODEL
# Immutable hash-chained audit trail.
# previous_hash + current_hash make tampering detectable.
# ============================================================

class AuditLog(db.Model):

    __tablename__ = "audit_log"

    id = db.Column(db.Integer, primary_key=True)

    user_id = db.Column(db.Integer, nullable=True)

    email = db.Column(db.String(120), nullable=False)

    action = db.Column(db.String(100), nullable=False)

    filename = db.Column(db.String(255), nullable=True)

    file_type = db.Column(db.String(50), nullable=True)

    file_size = db.Column(db.Integer, nullable=True)

    ip_address = db.Column(db.String(50), nullable=False)

    device = db.Column(db.String(300), nullable=True)

    status = db.Column(
        db.String(50),
        default="Success"
    )

    risk_score = db.Column(
        db.Integer,
        default=0
    )

    risk_level = db.Column(
        db.String(20),
        default="Low"
    )

    timestamp = db.Column(
        db.DateTime,
        default=datetime.utcnow
    )

    # ---------------- Extended Security Metadata ----------------

    reason = db.Column(db.String(255), nullable=True)

    actor_email = db.Column(db.String(120), nullable=True)

    details = db.Column(db.Text, nullable=True)

    metadata_hash = db.Column(db.String(64), nullable=True)

    # ---------------- Hash Chain ----------------

    previous_hash = db.Column(
        db.String(64),
        default="GENESIS",
        nullable=False
    )

    current_hash = db.Column(
        db.String(64),
        default="",
        nullable=False
    )

    def __repr__(self):
        return (
            f"<AuditLog "
            f"{self.email} | "
            f"{self.action} | "
            f"{self.timestamp}>"
        )


# ============================================================
# SERVER-SIDE STEP-UP OTP CHALLENGE & SINGLE-USE AUTHORIZATION
# Binds each OTP challenge to user, file, session, and operation.
# Prevents replay, cross-file reuse, and concurrent double use.
# ============================================================

class StepUpChallenge(db.Model):

    __tablename__ = "stepup_challenge"

    id = db.Column(db.String(36), primary_key=True)

    user_id = db.Column(db.Integer, nullable=False, index=True)

    email = db.Column(db.String(120), nullable=False, index=True)

    session_id = db.Column(db.String(64), nullable=False, index=True)

    intent = db.Column(db.String(20), nullable=False)

    file_id = db.Column(db.Integer, nullable=True, index=True)

    filename = db.Column(db.String(255), nullable=True)

    otp_hash = db.Column(db.String(64), nullable=True)

    otp_expiry = db.Column(db.DateTime, nullable=True)

    attempts = db.Column(db.Integer, default=0)

    resends = db.Column(db.Integer, default=0)

    auth_token_hash = db.Column(db.String(64), nullable=True, index=True)

    auth_expiry = db.Column(db.DateTime, nullable=True)

    status = db.Column(db.String(20), default="pending", nullable=False, index=True)

    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    authorized_at = db.Column(db.DateTime, nullable=True)

    used_at = db.Column(db.DateTime, nullable=True)

    revoked_at = db.Column(db.DateTime, nullable=True)

    revoked_reason = db.Column(db.String(255), nullable=True)

    def set_otp(self, otp_plain, ttl_seconds=300):
        self.otp_hash = hashlib.sha256(otp_plain.encode("utf-8")).hexdigest()
        self.otp_expiry = datetime.utcnow() + timedelta(seconds=ttl_seconds)
        self.attempts = 0

    def is_expired(self):
        return bool(self.otp_expiry and datetime.utcnow() > self.otp_expiry)

    def verify_otp(self, otp_plain):
        if not self.otp_hash or not self.otp_expiry:
            return False
        if self.is_expired():
            return False
        candidate = hashlib.sha256(otp_plain.encode("utf-8")).hexdigest()
        return hmac.compare_digest(candidate, self.otp_hash)

    def __repr__(self):
        return f"<StepUpChallenge {self.id} {self.intent} {self.status}>"


# ============================================================
# FILE ACCESS EVENT MODEL (Rolling-Window Bulk Access Detection)
# ============================================================

class FileAccessEvent(db.Model):

    __tablename__ = "file_access_event"

    id = db.Column(db.Integer, primary_key=True)

    user_id = db.Column(db.Integer, nullable=False, index=True)

    email = db.Column(db.String(120), nullable=False, index=True)

    file_id = db.Column(db.Integer, nullable=False, index=True)

    filename = db.Column(db.String(255), nullable=True)

    action = db.Column(db.String(50), default="download", nullable=False)

    ip_address = db.Column(db.String(50), nullable=True)

    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)

    def __repr__(self):
        return f"<FileAccessEvent user={self.user_id} file={self.file_id} {self.created_at}>"


# ============================================================
# DATABASE MIGRATION
# Upgrades an existing SQLite database with the new columns.
# Idempotent - safe to run on every startup.
# ============================================================

def migrate_database():
    """Adds missing columns/tables to an existing database."""

    inspector = inspect(db.engine)
    tables = set(inspector.get_table_names())

    def add_column(table, column_sql):
        with db.engine.begin() as conn:
            conn.execute(
                text(f"ALTER TABLE {table} ADD COLUMN {column_sql}")
            )

    # ---- User table ----
    if "user" in tables:
        user_cols = {
            col["name"] for col in inspector.get_columns("user")
        }
        user_additions = {
            "otp": "otp VARCHAR(64)",
            "otp_expiry": "otp_expiry DATETIME",
            "otp_created_at": "otp_created_at DATETIME",
            "otp_attempts": "otp_attempts INTEGER DEFAULT 0",
            "otp_resends": "otp_resends INTEGER DEFAULT 0",
            "mfa_enabled": "mfa_enabled BOOLEAN DEFAULT 1",
            # Existing users are treated as already verified.
            "email_verified": "email_verified BOOLEAN DEFAULT 1",
            "last_login_ip": "last_login_ip VARCHAR(50)",
            "last_device": "last_device VARCHAR(300)",
            "is_admin": "is_admin BOOLEAN DEFAULT 0",
            "password_changed_at": "password_changed_at DATETIME",
            "locked_until": "locked_until DATETIME",
            "unlock_otp": "unlock_otp VARCHAR(64)",
            "unlock_expiry": "unlock_expiry DATETIME",
            "unlock_otp_created_at": "unlock_otp_created_at DATETIME",
            "unlock_otp_attempts": "unlock_otp_attempts INTEGER DEFAULT 0",
            "unlock_otp_resends": "unlock_otp_resends INTEGER DEFAULT 0",
            "download_otp_hash": "download_otp_hash VARCHAR(64)",
            "download_otp_created_at": "download_otp_created_at DATETIME",
            "download_otp_expiry": "download_otp_expiry DATETIME",
            "download_otp_attempts": "download_otp_attempts INTEGER DEFAULT 0",
            "download_otp_resends": "download_otp_resends INTEGER DEFAULT 0",
            "delete_otp_hash": "delete_otp_hash VARCHAR(64)",
            "delete_otp_created_at": "delete_otp_created_at DATETIME",
            "delete_otp_expiry": "delete_otp_expiry DATETIME",
            "delete_otp_attempts": "delete_otp_attempts INTEGER DEFAULT 0",
            "delete_otp_resends": "delete_otp_resends INTEGER DEFAULT 0",
            "password_otp_hash": "password_otp_hash VARCHAR(64)",
            "password_otp_created_at": "password_otp_created_at DATETIME",
            "password_otp_expiry": "password_otp_expiry DATETIME",
            "password_otp_attempts": "password_otp_attempts INTEGER DEFAULT 0",
            "password_otp_resends": "password_otp_resends INTEGER DEFAULT 0",
            "auth_version": "auth_version INTEGER DEFAULT 0",
            "role": "role VARCHAR(50) DEFAULT 'user'",
            "role_updated_at": "role_updated_at DATETIME",
            "role_updated_by": "role_updated_by VARCHAR(120)",
            "account_status": "account_status VARCHAR(20) DEFAULT 'active'",
            "suspended_at": "suspended_at DATETIME",
            "suspended_by": "suspended_by VARCHAR(120)",
            "suspension_reason": "suspension_reason VARCHAR(255)",
            "deactivated_at": "deactivated_at DATETIME",
            "deactivated_by": "deactivated_by VARCHAR(120)",
            "created_at": "created_at DATETIME",
            "lock_reason": "lock_reason VARCHAR(255)",
            "locked_by": "locked_by VARCHAR(120)",
            "last_risk_event_at": "last_risk_event_at DATETIME",
            "file_access_profile": "file_access_profile VARCHAR(32) DEFAULT 'full_access'",
            "permissions_updated_at": "permissions_updated_at DATETIME",
            "permissions_updated_by": "permissions_updated_by VARCHAR(120)",
        }
        for col, sql in user_additions.items():
            if col not in user_cols:
                add_column("user", sql)

    # ---- AuditLog table ----
    if "audit_log" in tables:
        log_cols = {
            col["name"] for col in inspector.get_columns("audit_log")
        }
        if "user_id" not in log_cols:
            add_column(
                "audit_log",
                "user_id INTEGER",
            )
        if "reason" not in log_cols:
            add_column(
                "audit_log",
                "reason VARCHAR(255)",
            )
        if "actor_email" not in log_cols:
            add_column(
                "audit_log",
                "actor_email VARCHAR(120)",
            )
        if "details" not in log_cols:
            add_column(
                "audit_log",
                "details TEXT",
            )
        if "metadata_hash" not in log_cols:
            add_column(
                "audit_log",
                "metadata_hash VARCHAR(64)",
            )
        if "previous_hash" not in log_cols:
            add_column(
                "audit_log",
                "previous_hash VARCHAR(64) DEFAULT 'GENESIS'",
            )
        if "current_hash" not in log_cols:
            add_column(
                "audit_log",
                "current_hash VARCHAR(64) DEFAULT ''",
            )

    # Create any missing tables (e.g. File)
    db.create_all()

    # ---- Backfill the audit hash chain for existing logs ----
    logs = AuditLog.query.order_by(AuditLog.id.asc()).all()
    prev = "GENESIS"
    changed = False
    for log in logs:
        if not log.current_hash:
            canonical = "|".join([
                str(prev),
                str(log.timestamp),
                str(log.email),
                str(log.action),
                str(log.ip_address),
                str(log.device),
                str(log.status),
                str(log.filename or ""),
            ])
            log.previous_hash = prev
            log.current_hash = hashlib.sha256(
                canonical.encode("utf-8")
            ).hexdigest()
            prev = log.current_hash
            changed = True
        else:
            prev = log.current_hash

    if changed:
        db.session.commit()

    # ---- Synchronize roles, permissions, status, and high-risk locks ----
    from config import Config

    existing_users = User.query.all()
    users_changed = False
    for u in existing_users:
        if not u.account_status:
            u.account_status = "active"
            users_changed = True
        if not u.role:
            u.role = "admin" if u.is_admin else "user"
            users_changed = True
        elif u.is_admin and u.role != "admin":
            u.role = "admin"
            users_changed = True
        if not u.file_access_profile:
            u.file_access_profile = "full_access"
            users_changed = True
        if not u.created_at:
            u.created_at = datetime.utcnow()
            users_changed = True
        # Safely lock existing accounts whose persisted risk_score >= threshold
        # WITHOUT lowering their score or granting access.
        if (u.risk_score or 0) >= Config.RISK_HIGH_THRESHOLD and not u.account_locked:
            u.account_locked = True
            u.lock_time = u.lock_time or datetime.utcnow()
            u.locked_until = None  # Risk lock does not auto-expire until recovery
            u.lock_reason = u.lock_reason or "Risk score at or above configured threshold"
            u.locked_by = u.locked_by or "system:risk_policy"
            users_changed = True
    if users_changed:
        db.session.commit()
