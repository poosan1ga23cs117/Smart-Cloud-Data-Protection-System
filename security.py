"""
================================================================
SECURITY MODULE
================================================================
- Flask-Limiter (proxy-safe IP + account rate limiting)
- Centralized Risk Based Authentication & immediate lock engine
- Granular file-access permission profiles (RBAC)
- Server-side Step-Up OTP challenge & single-use authorization
- Suspicious bulk file-access rolling-window detector
- CSRF protection helpers
- OTP generation + hashing helpers
- Security response headers
================================================================
"""

import hashlib
import hmac
import ipaddress
import logging
import secrets
import threading
import uuid
from datetime import datetime, timedelta

from flask import current_app, has_request_context, request, session
from flask_limiter import Limiter
from sqlalchemy import text

from config import Config
from models import FileAccessEvent, StepUpChallenge, User, db

logger = logging.getLogger("security")

# ============================================================
# CONSTANTS & CONFIG ACCESSORS
# ============================================================

RISK_HIGH_THRESHOLD = Config.RISK_HIGH_THRESHOLD
RISK_MEDIUM_THRESHOLD = Config.RISK_MEDIUM_THRESHOLD

_risk_lock = threading.Lock()
_bulk_lock = threading.Lock()
_challenge_lock = threading.Lock()


def get_high_risk_threshold():
    return int(getattr(Config, "RISK_HIGH_THRESHOLD", 80))


def get_medium_risk_threshold():
    return int(getattr(Config, "RISK_MEDIUM_THRESHOLD", 40))


def get_max_risk_score():
    return int(getattr(Config, "RISK_MAX_SCORE", 100))


def get_min_risk_score():
    return int(getattr(Config, "RISK_MIN_SCORE", 0))


# ============================================================
# GRANULAR FILE ACCESS PERMISSION PROFILES
# ============================================================

FILE_ACCESS_PROFILES = {
    "upload_only": {
        "label": "Upload Only",
        "upload": True,
        "download": False,
        "delete": False,
    },
    "download_only": {
        "label": "Download Only",
        "upload": False,
        "download": True,
        "delete": False,
    },
    "upload_download": {
        "label": "Upload and Download",
        "upload": True,
        "download": True,
        "delete": False,
    },
    "full_access": {
        "label": "Full Access",
        "upload": True,
        "download": True,
        "delete": True,
    },
    "no_access": {
        "label": "No Access",
        "upload": False,
        "download": False,
        "delete": False,
    },
}

PERMISSION_DENIED_MESSAGE = (
    "Access restricted. Your administrator has not granted permission "
    "for this operation."
)


def normalize_access_profile(profile):
    key = (profile or "").strip().lower()
    if key in FILE_ACCESS_PROFILES:
        return key
    return None


def get_file_permissions(user):
    """Returns effective file-operation permissions for a user."""
    profile = getattr(user, "file_access_profile", None) or "full_access"
    if profile not in FILE_ACCESS_PROFILES:
        profile = "no_access"
    spec = FILE_ACCESS_PROFILES[profile]
    return {
        "profile": profile,
        "label": spec["label"],
        "upload": bool(spec["upload"]),
        "download": bool(spec["download"]),
        "delete": bool(spec["delete"]),
    }


def has_file_permission(user, operation):
    """True when user is permitted to perform upload/download/delete."""
    if not user or operation not in ("upload", "download", "delete"):
        return False
    perms = get_file_permissions(user)
    return bool(perms.get(operation, False))


# ============================================================
# CLIENT CONTEXT HELPERS (PROXY-SAFE)
# ============================================================

def _valid_ip(candidate):
    try:
        ipaddress.ip_address(candidate)
        return candidate
    except ValueError:
        return None


def get_client_ip():
    """Returns the client IP address.

    Untrusted X-Forwarded-For headers are IGNORED unless
    Config.TRUST_PROXY_HEADERS is explicitly True (e.g. behind Nginx
    on AWS EC2). When trusted, selects the rightmost client hop beyond
    Config.TRUSTED_PROXY_COUNT proxies to prevent spoofing.
    """
    if not has_request_context():
        return "Unknown"

    if getattr(Config, "TRUST_PROXY_HEADERS", False):
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            parts = [p.strip() for p in forwarded.split(",") if p.strip()]
            hops = max(1, int(getattr(Config, "TRUSTED_PROXY_COUNT", 1)))
            idx = len(parts) - hops
            if idx < 0:
                idx = 0
            valid = _valid_ip(parts[idx])
            if valid:
                return valid

    return request.remote_addr or "Unknown"


def account_rate_limit_key():
    """Rate limit key combining authenticated identity when available."""
    if has_request_context():
        email = session.get("email")
        if email:
            return f"acct:{email.lower()}"
        return f"ip:{get_client_ip()}"
    return "global"


# ============================================================
# RATE LIMITER (proxy-safe IP based; Redis-ready via Config)
# ============================================================

limiter = Limiter(
    key_func=get_client_ip,
    storage_uri=Config.RATELIMIT_STORAGE_URI,
    headers_enabled=Config.RATELIMIT_HEADERS_ENABLED,
)


# ============================================================
# CSRF PROTECTION HELPERS
# ============================================================

def ensure_csrf_token():
    """Returns a per-session CSRF token, creating one if absent."""
    if not has_request_context():
        return ""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
        session.modified = True
    return token


def validate_csrf_token():
    """Validates CSRF token from header, form, or JSON body.

    Respects Flask's WTF_CSRF_ENABLED (default from Config.CSRF_ENABLED).
    """
    if not has_request_context():
        return True
    try:
        enabled = current_app.config.get(
            "WTF_CSRF_ENABLED",
            getattr(Config, "CSRF_ENABLED", True),
        )
    except RuntimeError:
        enabled = getattr(Config, "CSRF_ENABLED", True)

    if not enabled:
        return True

    expected = session.get("_csrf_token")
    if not expected:
        return False

    provided = request.headers.get("X-CSRF-Token", "").strip()
    if not provided:
        provided = (request.form.get("csrf_token") or "").strip()
    if not provided and request.is_json:
        data = request.get_json(silent=True) or {}
        provided = str(data.get("csrf_token") or "").strip()

    if not provided:
        return False
    return hmac.compare_digest(provided, expected)


# ============================================================
# SESSION BINDING HELPER
# ============================================================

def get_or_create_session_id():
    """Returns a unique server-side binding ID for the current session."""
    if not has_request_context():
        return ""
    sid = session.get("sid")
    if not sid:
        sid = secrets.token_hex(24)
        session["sid"] = sid
        session.modified = True
    return sid


# ============================================================
# RISK BASED AUTHENTICATION ENGINE
# ============================================================

def get_risk_level(score):
    """Returns risk level based on risk score."""
    score = score or 0
    if score >= get_high_risk_threshold():
        return "High"
    if score >= get_medium_risk_threshold():
        return "Medium"
    return "Low"


def decide_auth_policy(score):
    """Converts a risk score into an authentication decision:
        Low    -> "allow"  (password verified, optional MFA)
        Medium -> "mfa"    (MFA is mandatory)
        High   -> "block"  (login is refused + account locked)
    """
    level = get_risk_level(score)
    if level == "High":
        return "block"
    if level == "Medium":
        return "mfa"
    return "allow"


def sensitive_operation_blocked(user):
    """Risk gate for sensitive operations (upload / download / delete /
    password change / file listing).

    Returns (blocked: bool, reason: str|None).
    """
    score = user.risk_score or 0
    if score >= get_high_risk_threshold():
        return True, (
            "Operation blocked due to high risk. "
            "Your account has been locked for security."
        )
    return False, None


def revoke_user_challenges(user_id, intents=None, reason="Security policy enforcement"):
    """Immediately revokes pending/authorized server-side Step-Up challenges."""
    if not user_id:
        return 0
    q = StepUpChallenge.query.filter(
        StepUpChallenge.user_id == user_id,
        StepUpChallenge.status.in_(["pending", "authorized"]),
    )
    if intents:
        q = q.filter(StepUpChallenge.intent.in_(list(intents)))
    now = datetime.utcnow()
    count = 0
    for ch in q.all():
        ch.status = "revoked"
        ch.revoked_at = now
        ch.revoked_reason = reason
        ch.auth_token_hash = None
        count += 1
    if count:
        db.session.flush()
    return count


def _clear_legacy_otps(user):
    """Clears legacy step-up OTP fields on User when locking an account."""
    for kind in ("download", "delete", "password"):
        user.clear_stepup_otp(kind)


def lock_account(
    user,
    duration_minutes=None,
    reason="Security policy lock",
    locked_by="system:security",
    invalidate_sessions=True,
    clear_challenges=True,
    auto_expire=True,
):
    """Locks the user account, invalidating active sessions and challenges.

    High-risk and administrative locks should pass auto_expire=False so
    they cannot expire automatically while risk remains at or above the
    threshold or until authorized recovery completes.
    """
    now = datetime.utcnow()
    user.account_locked = True
    user.lock_time = now
    if auto_expire:
        minutes = duration_minutes or Config.LOCK_DURATION_MINUTES
        user.locked_until = now + timedelta(minutes=minutes)
    else:
        user.locked_until = None
    user.lock_reason = reason
    user.locked_by = locked_by
    if invalidate_sessions:
        user.bump_auth_version()
    if clear_challenges:
        _clear_legacy_otps(user)
        revoke_user_challenges(user.id, reason=reason)


def enforce_risk_policy(user, reason=None, source_event=None, send_email=True):
    """Centralized risk threshold enforcement.

    Whenever a user's risk_score >= Config.RISK_HIGH_THRESHOLD:
      - Immediately locks the account (no auto-expiry)
      - Invalidates all active sessions (bumps auth_version)
      - Revokes all pending OTPs and single-use authorizations
      - Persists lock state atomically (thread-safe against duplicate alerts)
      - Records audit entries and emails the user once per lock transition

    Returns (blocked: bool, message: str|None).
    """
    if not user:
        return True, "User not found."

    threshold = get_high_risk_threshold()
    score = user.risk_score or 0
    if score < threshold:
        return False, None

    lock_reason = reason or (
        f"Risk score ({score}) reached or exceeded threshold ({threshold})"
    )

    with _risk_lock:
        db.session.refresh(user)
        score = user.risk_score or 0
        if score < threshold:
            return False, None

        already_risk_locked = bool(
            user.account_locked
            and user.locked_until is None
            and (user.lock_reason or "").lower().startswith("risk")
            or (
                user.account_locked
                and (user.locked_by or "") == "system:risk_policy"
            )
        )

        if not already_risk_locked:
            lock_account(
                user,
                reason=lock_reason,
                locked_by="system:risk_policy",
                invalidate_sessions=True,
                clear_challenges=True,
                auto_expire=False,
            )
            db.session.commit()
            logger.warning(
                "[RISK ENGINE] Risk threshold reached (score=%s >= %s) - account locked and active sessions invalidated (user_id=%s)",
                score,
                threshold,
                user.id,
            )
        else:
            # Ensure pending challenges stay revoked even if already locked.
            revoked = revoke_user_challenges(user.id, reason=lock_reason)
            if revoked:
                db.session.commit()

    if not already_risk_locked:
        import audit as audit_mod
        from email_service import (
            alert_account_locked,
            alert_risk_threshold_reached,
        )

        ts = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
        ip = get_client_ip()
        device = get_device()
        browser = get_browser()

        audit_mod.log_activity(
            email=user.email,
            action="Risk Threshold Reached",
            filename=source_event or "",
            status="Blocked",
            user_id=user.id,
            risk_score=score,
            reason=lock_reason,
        )
        audit_mod.log_activity(
            email=user.email,
            action="Account Locked (High Risk)",
            filename=source_event or "",
            status="Blocked",
            user_id=user.id,
            risk_score=score,
            reason=lock_reason,
        )
        audit_mod.log_activity(
            email=user.email,
            action="Active Sessions Invalidated",
            filename=source_event or "",
            status="Success",
            user_id=user.id,
            risk_score=score,
            reason="Automatic lock due to high risk score",
        )

        if send_email:
            alert_risk_threshold_reached(
                to_email=user.email,
                risk_score=score,
                threshold=threshold,
                reason=lock_reason,
                ip=ip,
                device=device,
                browser=browser,
                timestamp=ts,
            )
            alert_account_locked(
                to_email=user.email,
                attempts=user.failed_attempts or 0,
                locked_until="Until authorized recovery",
                reason=lock_reason,
                risk_score=score,
                threshold=threshold,
                ip=ip,
                device=device,
                browser=browser,
                timestamp=ts,
            )

    return True, (
        "Account locked due to high risk score. "
        "Please complete email OTP recovery or contact an administrator."
    )


def apply_risk_delta(user, delta, reason, source_event=None, send_email=True):
    """Safely updates user.risk_score and immediately enforces lock policy.

    - Bounds new updates to [RISK_MIN_SCORE, RISK_MAX_SCORE] (0..100).
    - Existing legacy DB records > 100 are NEVER silently lowered on a
      positive risk event, preventing accidental access restoration.
    """
    if not user:
        return True, "User not found.", 0

    current = user.risk_score or 0
    max_score = get_max_risk_score()
    min_score = get_min_risk_score()

    if delta >= 0:
        if current > max_score:
            new_score = current  # Keep legacy high score strictly above threshold
        else:
            new_score = min(max_score, max(min_score, current + delta))
    else:
        new_score = max(min_score, min(max_score, current + delta))

    user.risk_score = new_score
    user.last_risk_event_at = datetime.utcnow()
    db.session.commit()

    blocked, msg = enforce_risk_policy(
        user,
        reason=reason if new_score >= get_high_risk_threshold() else None,
        source_event=source_event,
        send_email=send_email,
    )
    return blocked, msg, new_score


# ============================================================
# OTP & SERVER-SIDE STEP-UP CHALLENGES
# ============================================================

def generate_otp():
    """Returns a cryptographically secure 6-digit OTP."""
    return f"{secrets.randbelow(1_000_000):06d}"


def hash_otp(otp):
    """SHA-256 of the OTP - plaintext is never stored."""
    return hashlib.sha256(otp.encode("utf-8")).hexdigest()


def issue_stepup_otp(user, kind, ttl_seconds=None, reset_resends=True):
    """Legacy-compatible helper storing hashed Step-Up OTP on User."""
    ttl = ttl_seconds or Config.OTP_TTL_SECONDS
    otp = generate_otp()
    user.set_stepup_otp(kind, otp, ttl)
    if reset_resends:
        setattr(user, f"{kind}_otp_resends", 0)
    db.session.commit()
    return otp


def create_stepup_challenge(
    user,
    intent,
    file_id=None,
    filename=None,
    session_id=None,
    ttl_seconds=None,
):
    """Creates a server-side Step-Up OTP challenge bound to user, file,
    session, and operation. Enforces attempt-limit continuity so new
    requests cannot bypass OTP_MAX_ATTEMPTS inside the active window.

    Returns (challenge|None, otp_plain|None, error_message|None).
    """
    ttl = ttl_seconds or Config.OTP_TTL_SECONDS
    sid = session_id or get_or_create_session_id()
    now = datetime.utcnow()

    # Prevent bypassing attempt limit by starting duplicate challenges
    recent_failed = StepUpChallenge.query.filter(
        StepUpChallenge.user_id == user.id,
        StepUpChallenge.intent == intent,
        StepUpChallenge.file_id == file_id,
        StepUpChallenge.status == "failed",
        StepUpChallenge.created_at >= now - timedelta(seconds=ttl),
    ).order_by(StepUpChallenge.created_at.desc()).first()
    if recent_failed and (recent_failed.attempts or 0) >= Config.OTP_MAX_ATTEMPTS:
        return None, None, (
            "Too many invalid OTP attempts for this operation. "
            "Please wait before trying again."
        )

    # Revoke any earlier pending/authorized challenges for the same tuple
    prev = StepUpChallenge.query.filter(
        StepUpChallenge.user_id == user.id,
        StepUpChallenge.intent == intent,
        StepUpChallenge.file_id == file_id,
        StepUpChallenge.session_id == sid,
        StepUpChallenge.status.in_(["pending", "authorized"]),
    ).all()
    for p in prev:
        p.status = "revoked"
        p.revoked_at = now
        p.revoked_reason = "Superseded by newer challenge"
        p.auth_token_hash = None

    otp = generate_otp()
    challenge = StepUpChallenge(
        id=str(uuid.uuid4()),
        user_id=user.id,
        email=user.email,
        session_id=sid,
        intent=intent,
        file_id=file_id,
        filename=filename,
        status="pending",
        attempts=0,
        resends=0,
        created_at=now,
    )
    challenge.set_otp(otp, ttl)
    db.session.add(challenge)

    # Keep legacy user fields synced
    user.set_stepup_otp(intent, otp, ttl)
    setattr(user, f"{intent}_otp_resends", 0)
    db.session.commit()
    return challenge, otp, None


def authorize_stepup_challenge(challenge):
    """Transitions a verified challenge to a short-lived single-use
    authorization token. Returns the plaintext token (stored in session)."""
    token = secrets.token_urlsafe(32)
    token_hash = hash_otp(token)
    now = datetime.utcnow()
    ttl = int(getattr(Config, "STEPUP_AUTH_TTL_SECONDS", 60))
    challenge.auth_token_hash = token_hash
    challenge.auth_expiry = now + timedelta(seconds=ttl)
    challenge.authorized_at = now
    challenge.status = "authorized"
    challenge.otp_hash = None  # OTP cannot be replayed
    db.session.commit()
    return token


def consume_download_authorization(user_id, file_id, filename, session_id, auth_token):
    """Atomically consumes a single-use download authorization.

    Uses a single conditional UPDATE so concurrent requests with the same
    cookie/token can NEVER download twice.
    Returns True if THIS request acquired the authorization, else False.
    """
    if not auth_token or not session_id or not user_id or not file_id:
        return False
    token_hash = hash_otp(auth_token)
    now = datetime.utcnow()
    with _challenge_lock:
        result = db.session.execute(
            text(
                "UPDATE stepup_challenge "
                "SET status = 'used', used_at = :now, auth_token_hash = NULL "
                "WHERE user_id = :uid "
                "AND intent = 'download' "
                "AND file_id = :fid "
                "AND filename = :fname "
                "AND session_id = :sid "
                "AND auth_token_hash = :thash "
                "AND status = 'authorized' "
                "AND auth_expiry >= :now"
            ),
            {
                "now": now,
                "uid": user_id,
                "fid": file_id,
                "fname": filename,
                "sid": session_id,
                "thash": token_hash,
            },
        )
        db.session.commit()
        return result.rowcount == 1


def consume_stepup_authorization(user_id, challenge_id, intent, session_id, auth_token):
    """Atomically consumes a single-use non-file step-up authorization (e.g. password_reset)."""
    if not auth_token or not session_id or not user_id or not challenge_id:
        return False
    token_hash = hash_otp(auth_token)
    now = datetime.utcnow()
    with _challenge_lock:
        result = db.session.execute(
            text(
                "UPDATE stepup_challenge "
                "SET status = 'used', used_at = :now, auth_token_hash = NULL "
                "WHERE id = :cid "
                "AND user_id = :uid "
                "AND intent = :intent "
                "AND session_id = :sid "
                "AND auth_token_hash = :thash "
                "AND status = 'authorized' "
                "AND auth_expiry >= :now"
            ),
            {
                "now": now,
                "cid": challenge_id,
                "uid": user_id,
                "intent": intent,
                "sid": session_id,
                "thash": token_hash,
            },
        )
        db.session.commit()
        return result.rowcount == 1


# ============================================================
# SUSPICIOUS BULK FILE ACCESS DETECTOR
# ============================================================

def check_and_record_bulk_access(user, file_id, filename, ip_address=None):
    """Checks rolling-window distinct file download limit for a user.

    Returns (allowed: bool, distinct_count: int, max_allowed: int, window_seconds: int).
    """
    max_files = int(getattr(Config, "BULK_ACCESS_MAX_FILES", 10))
    window = int(getattr(Config, "BULK_ACCESS_WINDOW_SECONDS", 60))
    now = datetime.utcnow()
    cutoff = now - timedelta(seconds=window)

    with _bulk_lock:
        recent = FileAccessEvent.query.filter(
            FileAccessEvent.user_id == user.id,
            FileAccessEvent.action == "download",
            FileAccessEvent.created_at >= cutoff,
        ).all()
        distinct_ids = {ev.file_id for ev in recent}

        if file_id not in distinct_ids and len(distinct_ids) >= max_files:
            return False, len(distinct_ids), max_files, window

        ev = FileAccessEvent(
            user_id=user.id,
            email=user.email,
            file_id=file_id,
            filename=filename,
            action="download",
            ip_address=ip_address or get_client_ip(),
            created_at=now,
        )
        db.session.add(ev)
        db.session.commit()
        return True, len(distinct_ids | {file_id}), max_files, window


# ============================================================
# ACCOUNT LOCK CHECK
# ============================================================

def is_account_locked(user):
    """Returns True if the account is locked.

    High-risk accounts (risk_score >= RISK_HIGH_THRESHOLD) are ALWAYS
    locked and NEVER auto-unlock until authorized recovery lowers risk.
    Administrative / policy locks with locked_until=None also never
    auto-expire.
    """
    if not user:
        return True

    score = user.risk_score or 0
    if score >= get_high_risk_threshold():
        if not user.account_locked:
            enforce_risk_policy(
                user,
                reason=f"Risk score ({score}) at or above threshold ({get_high_risk_threshold()})",
            )
        return True

    if not user.account_locked:
        return False

    # Risk-policy or admin locks without an expiry do not auto-unlock.
    if user.locked_until is None:
        return True

    if datetime.utcnow() >= user.locked_until:
        # Only auto-expire pure brute-force locks below the high risk threshold.
        if (user.locked_by or "") in ("", "system:brute_force"):
            user.account_locked = False
            user.failed_attempts = 0
            user.lock_time = None
            user.locked_until = None
            user.lock_reason = None
            user.locked_by = None
            db.session.commit()
            return False
        return True

    return True


def get_device():
    """Returns the device / User-Agent string."""
    if has_request_context():
        return request.headers.get("User-Agent", "Unknown")
    return "Unknown"


def get_browser():
    """Best-effort browser name parsed from the User-Agent."""
    ua = get_device().lower()
    if "edg/" in ua or "edge/" in ua:
        return "Edge"
    if "chrome/" in ua:
        return "Chrome"
    if "firefox/" in ua:
        return "Firefox"
    if "safari/" in ua:
        return "Safari"
    if "opera" in ua or "opr/" in ua:
        return "Opera"
    if "curl" in ua or "wget" in ua or "python" in ua:
        return "CLI / API client"
    return "Unknown"


def get_os():
    """Best-effort OS name parsed from the User-Agent."""
    ua = get_device().lower()
    if "windows" in ua:
        return "Windows"
    if "android" in ua:
        return "Android"
    if "iphone" in ua or "ipad" in ua or "ios" in ua:
        return "iOS"
    if "mac os" in ua or "macintosh" in ua:
        return "macOS"
    if "linux" in ua:
        return "Linux"
    return "Unknown"


def get_location():
    """Best-effort location. Returns 'Unknown' when geo lookup is
    not configured (no external geolocation service in this project)."""
    return "Unknown"


def promote_admin_if_needed(user):
    """Promotes users listed in ADMIN_EMAILS to admin role."""
    if not user.is_admin and user.email in Config.ADMIN_EMAILS:
        user.is_admin = True
        user.role = "admin"
        db.session.commit()
        return True
    return False


# ============================================================
# SECURITY RESPONSE HEADERS
# ============================================================

def apply_security_headers(response):
    """Adds OWASP-recommended security headers to every response."""
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    secure = (
        request.is_secure
        or (
            getattr(Config, "TRUST_PROXY_HEADERS", False)
            and request.headers.get("X-Forwarded-Proto", "").lower() == "https"
        )
        or Config.SESSION_COOKIE_SECURE
    )
    if secure:
        response.headers["Strict-Transport-Security"] = (
            "max-age=31536000; includeSubDomains"
        )
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Permissions-Policy"] = (
        "geolocation=(), camera=(), microphone=()"
    )
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'"
    )
    return response
