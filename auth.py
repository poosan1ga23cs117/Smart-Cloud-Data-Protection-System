"""
================================================================
AUTH BLUEPRINT
================================================================
- Registration with first-time email OTP verification
- Password-only login for LOW risk accounts
- Email OTP verification for MEDIUM risk accounts
- Login blocked + account locked for HIGH risk accounts (>= 80)
- Account lock after MAX_FAILED_ATTEMPTS failed logins OR high risk
- Account unlock via a separate unlock OTP (10 minute validity)
- Safe recovery policy: old sessions remain invalid, risk lowered
  strictly below HIGH threshold (Medium Risk), recovery alert sent
- Server-side Step-Up OTP challenge for password change
- OTP attempt limit (max 3) and resend limit (max 3)
- Strict SMTP delivery verification (never claims sent on failure)
================================================================
"""

import logging
import secrets
from datetime import datetime

from flask import (
    Blueprint,
    jsonify,
    redirect,
    render_template,
    request,
    session,
)

import audit
from config import Config
from email_service import (
    OTP_SEND_FAILURE,
    alert_account_locked,
    alert_account_recovered,
    alert_high_risk,
    alert_high_risk_operation,
    alert_multiple_failed,
    alert_multiple_otp_failures,
    alert_new_device,
    alert_password_changed,
    alert_password_reset,
    alert_registration_verified,
    alert_risk_mfa,
    deliver_otp,
    dev_otp_visible,
    otp_message,
    send_otp,
    send_password_change_otp,
    send_password_reset_otp,
    send_unlock_otp,
)
from models import StepUpChallenge, User, bcrypt, db
from security import (
    account_rate_limit_key,
    apply_risk_delta,
    authorize_stepup_challenge,
    consume_stepup_authorization,
    create_stepup_challenge,
    enforce_risk_policy,
    ensure_csrf_token,
    generate_otp,
    get_browser,
    get_client_ip,
    get_device,
    get_high_risk_threshold,
    get_location,
    get_medium_risk_threshold,
    get_or_create_session_id,
    get_os,
    get_risk_level,
    is_account_locked,
    limiter,
    lock_account,
    promote_admin_if_needed,
    revoke_user_challenges,
)

auth_bp = Blueprint("auth", __name__)
logger = logging.getLogger("auth")

MAX_FAILED_ATTEMPTS = Config.MAX_FAILED_ATTEMPTS


def _utc_str():
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")


def _set_lock(user, reason="Brute-force lockout", locked_by="system:brute_force", auto_expire=True):
    """Locks the account, invalidating active sessions and challenges."""
    lock_account(
        user,
        reason=reason,
        locked_by=locked_by,
        invalidate_sessions=True,
        clear_challenges=True,
        auto_expire=auto_expire,
    )


def _clear_lock(user):
    user.account_locked = False
    user.lock_time = None
    user.locked_until = None
    user.lock_reason = None
    user.locked_by = None
    user.failed_attempts = 0


def _complete_login(user, email):
    """Registers a fresh session + audit + new-device alert for a login."""
    prev_ip = user.last_login_ip
    prev_device = user.last_device

    user.failed_attempts = 0
    if (user.risk_score or 0) < get_high_risk_threshold():
        user.risk_score = max(0, (user.risk_score or 0) - 5)
    user.login_count = (user.login_count or 0) + 1
    user.last_login = datetime.utcnow()
    user.last_login_ip = get_client_ip()
    user.last_device = get_device()
    db.session.commit()

    session.clear()
    session.permanent = True
    session["email"] = email
    session["mfa_verified"] = True
    session["auth_version"] = user.auth_version or 0
    session["sid"] = secrets.token_hex(24)
    ensure_csrf_token()
    now_ts = datetime.utcnow().timestamp()
    session["login_time"] = now_ts
    session["last_activity"] = now_ts

    audit.log_activity(
        email=email,
        action="Login Successful",
        status="Success",
        user_id=user.id,
        risk_score=user.risk_score,
    )
    logger.info(
        "[AUTH] User authentication successful (user_id=%s, risk_score=%s)",
        user.id,
        user.risk_score or 0,
    )

    is_new_device = (
        prev_device is None
        or prev_device != user.last_device
        or (prev_ip is not None and prev_ip != user.last_login_ip)
    )
    if is_new_device:
        alert_new_device(
            email,
            user.last_device,
            get_browser(),
            get_os(),
            user.last_login_ip,
            user.last_login.strftime("%Y-%m-%d %H:%M:%S UTC"),
        )


def _issue_otp(user, intent):
    """Stores a fresh login/register OTP and records pending intent."""
    otp = generate_otp()
    user.set_otp(otp, Config.OTP_TTL_SECONDS)
    user.otp_created_at = datetime.utcnow()
    user.otp_attempts = 0
    user.otp_resends = 0
    db.session.commit()

    session["pending_mfa"] = user.email
    session["pending_intent"] = intent
    if dev_otp_visible():
        session["pending_otp_plaintext"] = otp
    else:
        session.pop("pending_otp_plaintext", None)
    return otp


def _issue_unlock_otp(user):
    """Stores a fresh account-unlock OTP (10 minute validity)."""
    otp = generate_otp()
    user.set_unlock_otp(otp, Config.UNLOCK_OTP_TTL_SECONDS)
    db.session.commit()

    session["pending_mfa"] = user.email
    session["pending_intent"] = "unlock"
    if dev_otp_visible():
        session["pending_unlock_otp_plaintext"] = otp
    else:
        session.pop("pending_unlock_otp_plaintext", None)
    return otp


# ============================================================
# REGISTER (with first-time email OTP verification)
# ============================================================

@auth_bp.post("/register")
@limiter.limit("3 per minute")
def register():
    data = request.get_json(silent=True) or {}

    email = str(data.get("email", "")).strip().lower()
    password = data.get("password")

    if not email or not password:
        return jsonify({
            "message": "Email and Password are required."
        }), 400

    if len(password) < 8:
        return jsonify({
            "message": "Password must be at least 8 characters."
        }), 400

    existing_user = User.query.filter_by(email=email).first()

    if existing_user:
        audit.log_activity(
            email=email,
            action="Registration Failed",
            status="Failed",
            reason="User already exists",
        )
        return jsonify({
            "message": "User already exists."
        }), 409

    user = User(
        email=email,
        risk_score=0,
        failed_attempts=0,
        account_locked=False,
        lock_time=None,
        mfa_enabled=True,
        email_verified=False,
        is_admin=email in Config.ADMIN_EMAILS,
        role="admin" if email in Config.ADMIN_EMAILS else "user",
        file_access_profile="full_access",
        login_count=0,
        last_login=None,
    )

    user.set_password(password)
    db.session.add(user)
    db.session.commit()

    audit.log_activity(
        email=email,
        action="User Registered",
        status="Success",
        user_id=user.id,
        risk_score=0,
    )

    # First-time verification: OTP sent to the email.
    otp = _issue_otp(user, "register")
    if not deliver_otp(send_otp, email, otp):
        audit.log_activity(
            email=email,
            action="OTP Delivery Failed (Registration)",
            status="Failed",
            user_id=user.id,
            reason="SMTP delivery failed",
        )
        return jsonify({
            "message": OTP_SEND_FAILURE,
        }), 500

    audit.log_activity(
        email=email,
        action="OTP Sent (Registration)",
        status="Success",
        user_id=user.id,
    )

    return jsonify({
        "message": otp_message(
            "Registration successful. An OTP was sent to your "
            "email for first-time verification."
        ),
        "email": email,
        "verification_required": True,
    })


# ============================================================
# LOGIN
#   LOW    -> password only
#   MEDIUM -> password + email OTP
#   HIGH   -> blocked + locked + alert
# ============================================================

@auth_bp.post("/login")
@limiter.limit("5 per minute")
def login():
    data = request.get_json(silent=True) or {}

    email = str(data.get("email", "")).strip().lower()
    password = data.get("password")

    if not email or not password:
        return jsonify({
            "message": "Email and Password are required."
        }), 400

    user = User.query.filter_by(email=email).first()

    # ---------------- User not found ----------------
    if not user:
        audit.log_activity(
            email=email,
            action="Login Failed",
            status="Failed",
            reason="User not found",
        )
        return jsonify({
            "message": "User not found."
        }), 404

    # ---------------- Account status check (do not expose without valid credentials) ----------------
    status = getattr(user, "account_status", "active")
    if status in ("suspended", "deactivated"):
        if not user.check_password(password):
            audit.log_activity(
                email=email,
                action="Login Failed",
                status="Failed",
                user_id=user.id,
                risk_score=user.risk_score,
                reason="Invalid credentials on restricted account",
            )
            return jsonify({
                "message": "Invalid email or password."
            }), 401

        if status == "suspended":
            logger.warning("[AUTH] Suspended account login blocked (user_id=%s)", user.id)
            audit.log_activity(
                email=email,
                action="Suspended Account Login Blocked",
                status="Blocked",
                user_id=user.id,
                risk_score=user.risk_score,
                reason="Account suspended by administrator",
            )
            return jsonify({
                "account_suspended": True,
                "title": "ACCOUNT SUSPENDED",
                "message": (
                    "Your account has been suspended by the administrator. "
                    "You are currently not permitted to access Smart Cloud services."
                ),
                "account_status": "Suspended",
                "access_status": "Restricted",
                "recovery": (
                    "Please contact your administrator to restore access. "
                    "Only an authorized administrator can reactivate your account."
                ),
            }), 403

        audit.log_activity(
            email=email,
            action="Deactivated Account Login Blocked",
            status="Blocked",
            user_id=user.id,
            risk_score=user.risk_score,
            reason="Account deactivated",
        )
        return jsonify({
            "message": "Account has been deactivated. Access denied."
        }), 403

    # ---------------- Email must be verified first ----------------
    if not user.email_verified:
        otp = _issue_otp(user, "register")
        if not deliver_otp(send_otp, email, otp):
            audit.log_activity(
                email=email,
                action="OTP Delivery Failed (Verification)",
                status="Failed",
                user_id=user.id,
                reason="SMTP delivery failed",
            )
            return jsonify({
                "message": OTP_SEND_FAILURE,
            }), 500
        audit.log_activity(
            email=email,
            action="OTP Sent (Verification)",
            status="Success",
            user_id=user.id,
        )
        return jsonify({
            "message": otp_message(
                "Your email is not verified yet. "
                "An OTP was sent for verification."
            ),
            "email": email,
            "verification_required": True,
        }), 403

    # ---------------- Locked / High-Risk account -> unlock via OTP ----------------
    if is_account_locked(user):
        audit.log_activity(
            email=email,
            action="Login Attempt While Locked",
            status="Blocked",
            user_id=user.id,
            risk_score=user.risk_score,
            reason=user.lock_reason or "Account locked",
        )
        otp = _issue_unlock_otp(user)
        if not deliver_otp(send_unlock_otp, email, otp):
            audit.log_activity(
                email=email,
                action="OTP Delivery Failed (Unlock)",
                status="Failed",
                user_id=user.id,
                reason="SMTP delivery failed",
            )
            return jsonify({
                "message": OTP_SEND_FAILURE,
                "unlock_required": True,
            }), 500
        audit.log_activity(
            email=email,
            action="Unlock OTP Sent",
            status="Success",
            user_id=user.id,
        )
        return jsonify({
            "message": otp_message(
                "Your account is locked. An OTP was sent to unlock it."
            ),
            "email": email,
            "unlock_required": True,
        }), 403

    # ---------------- Password check ----------------
    if not user.check_password(password):
        user.failed_attempts = (user.failed_attempts or 0) + 1
        db.session.commit()

        locked_by_risk, _, new_score = apply_risk_delta(
            user,
            Config.RISK_WRONG_PASSWORD_DELTA,
            reason=f"Repeated incorrect passwords ({user.failed_attempts} attempts)",
            source_event="login",
        )

        audit.log_activity(
            email=email,
            action="Wrong Password",
            status="Failed",
            user_id=user.id,
            risk_score=new_score,
            reason=f"Failed login attempt {user.failed_attempts}",
        )

        if locked_by_risk or user.failed_attempts >= MAX_FAILED_ATTEMPTS:
            if not user.account_locked:
                _set_lock(
                    user,
                    reason=f"Locked after {MAX_FAILED_ATTEMPTS} failed login attempts",
                    locked_by="system:brute_force",
                    auto_expire=True,
                )
                db.session.commit()
                logger.warning(
                    "[ACCOUNT LOCK] Account locked after failed attempts (user_id=%s, attempts=%s, risk_score=%s)",
                    user.id,
                    user.failed_attempts,
                    user.risk_score,
                )
                audit.log_activity(
                    email=email,
                    action="Account Locked",
                    status="Blocked",
                    user_id=user.id,
                    risk_score=user.risk_score,
                    reason=user.lock_reason,
                )
                alert_account_locked(
                    email,
                    attempts=user.failed_attempts,
                    locked_until=(
                        user.locked_until.strftime("%Y-%m-%d %H:%M:%S UTC")
                        if user.locked_until
                        else "Until authorized recovery"
                    ),
                    reason=user.lock_reason,
                    risk_score=user.risk_score,
                    threshold=get_high_risk_threshold(),
                    ip=get_client_ip(),
                    device=get_device(),
                    browser=get_browser(),
                    timestamp=_utc_str(),
                )

            otp = _issue_unlock_otp(user)
            if not deliver_otp(send_unlock_otp, email, otp):
                audit.log_activity(
                    email=email,
                    action="OTP Delivery Failed (Unlock)",
                    status="Failed",
                    user_id=user.id,
                    reason="SMTP delivery failed",
                )
                return jsonify({
                    "message": OTP_SEND_FAILURE,
                    "unlock_required": True,
                }), 500

            lock_msg = (
                "Account locked due to high risk score. "
                "An OTP was sent to unlock it."
                if locked_by_risk
                else (
                    f"Account locked after {MAX_FAILED_ATTEMPTS} "
                    "failed attempts. An OTP was sent to unlock it."
                )
            )
            return jsonify({
                "message": otp_message(lock_msg),
                "email": email,
                "unlock_required": True,
                "risk_score": user.risk_score,
                "risk_level": get_risk_level(user.risk_score),
            }), 403

        if user.failed_attempts >= 2:
            alert_multiple_failed(email, user.failed_attempts)

        return jsonify({
            "message": "Wrong Password",
            "remaining_attempts": max(0, MAX_FAILED_ATTEMPTS - user.failed_attempts),
            "risk_score": user.risk_score,
            "risk_level": get_risk_level(user.risk_score),
        }), 401

    # ---------------- Password correct: risk based decision ----------------
    blocked, _ = enforce_risk_policy(
        user,
        reason=f"High risk login attempt (score={user.risk_score})",
        source_event="login",
    )
    if blocked:
        audit.log_activity(
            email=email,
            action="High Risk Login Blocked",
            status="Blocked",
            user_id=user.id,
            risk_score=user.risk_score,
            reason="Risk score at or above threshold",
        )
        alert_high_risk(
            email,
            get_client_ip(),
            get_browser(),
            get_os(),
            get_location(),
            _utc_str(),
            user.risk_score,
        )

        otp = _issue_unlock_otp(user)
        if not deliver_otp(send_unlock_otp, email, otp):
            audit.log_activity(
                email=email,
                action="OTP Delivery Failed (Unlock)",
                status="Failed",
                user_id=user.id,
                reason="SMTP delivery failed",
            )
            return jsonify({
                "message": OTP_SEND_FAILURE,
                "unlock_required": True,
            }), 500

        return jsonify({
            "message": otp_message(
                "Login blocked due to high risk. The account was locked. "
                "An OTP was sent to unlock it."
            ),
            "email": email,
            "unlock_required": True,
        }), 403

    if (user.risk_score or 0) >= get_medium_risk_threshold():
        # MEDIUM risk -> require email OTP to complete the login.
        otp = _issue_otp(user, "login")
        if not deliver_otp(send_otp, email, otp):
            audit.log_activity(
                email=email,
                action="OTP Delivery Failed (Login)",
                status="Failed",
                user_id=user.id,
                reason="SMTP delivery failed",
            )
            return jsonify({
                "message": OTP_SEND_FAILURE,
            }), 500

        alert_risk_mfa(email, get_client_ip(), get_device(), user.risk_score)
        logger.info("[MFA] Login OTP required (user_id=%s, risk_score=%s)", user.id, user.risk_score or 0)
        audit.log_activity(
            email=email,
            action="Login OTP Sent",
            status="Success",
            user_id=user.id,
            risk_score=user.risk_score,
        )

        return jsonify({
            "message": otp_message(
                "For your security, an OTP was sent to verify this login."
            ),
            "email": email,
            "otp_required": True,
        }), 202

    promote_admin_if_needed(user)
    _complete_login(user, email)

    return jsonify({
        "message": "Login Successful",
        "email": email,
        "risk_score": user.risk_score,
        "risk_level": get_risk_level(user.risk_score),
        "login_count": user.login_count,
    })


# ============================================================
# UNLOCK ACCOUNT (explicit endpoint for the login page)
# ============================================================

@auth_bp.post("/unlock")
@limiter.limit("5 per minute")
def unlock_account():
    data = request.get_json(silent=True) or {}

    email = str(data.get("email", "")).strip().lower()

    if not email:
        return jsonify({
            "message": "Email is required."
        }), 400

    user = User.query.filter_by(email=email).first()

    if not user:
        return jsonify({
            "message": "User not found."
        }), 404

    # Suspension/deactivation takes precedence over ordinary unlock
    if getattr(user, "account_status", "active") != "active":
        return jsonify({
            "message": (
                f"Account is {user.account_status}. "
                "Ordinary unlock cannot bypass an administrative restriction."
            )
        }), 403

    if not is_account_locked(user):
        return jsonify({
            "message": "Your account is not locked."
        }), 400

    otp = _issue_unlock_otp(user)
    if not deliver_otp(send_unlock_otp, email, otp):
        audit.log_activity(
            email=email,
            action="OTP Delivery Failed (Unlock)",
            status="Failed",
            user_id=user.id,
            reason="SMTP delivery failed",
        )
        return jsonify({
            "message": OTP_SEND_FAILURE,
        }), 500

    audit.log_activity(
        email=email,
        action="Unlock OTP Sent",
        status="Success",
        user_id=user.id,
    )

    return jsonify({
        "message": otp_message(
            "An OTP was sent to your email to unlock your account."
        ),
        "email": email,
        "unlock_required": True,
    })


# ============================================================
# OTP VERIFICATION PAGE
# ============================================================

@auth_bp.get("/verify_otp")
def verify_otp_page():
    email = request.args.get("email") or session.get("pending_mfa", "")
    mode = (
        request.args.get("mode")
        or session.get("pending_intent", "login")
    )
    ttl = (
        Config.UNLOCK_OTP_TTL_SECONDS
        if mode == "unlock"
        else Config.OTP_TTL_SECONDS
    )
    return render_template(
        "verify_otp.html",
        email=email,
        mode=mode,
        otp_ttl_seconds=ttl,
        dev_mode=dev_otp_visible(),
    )


# ============================================================
# VERIFY OTP (register / login / unlock)
# ============================================================

@auth_bp.post("/verify_otp")
@limiter.limit("5 per minute")
def verify_otp():
    data = request.get_json(silent=True) or {}

    email = (
        data.get("email")
        or session.get("pending_mfa", "")
    ).strip().lower()
    otp = str(data.get("otp", "")).strip()
    mode = data.get("mode") or session.get("pending_intent", "login")

    if session.get("pending_mfa") != email:
        return jsonify({
            "message": "No OTP request found. Please login again."
        }), 400

    user = User.query.filter_by(email=email).first()

    if not user:
        return jsonify({
            "message": "User not found."
        }), 404

    if getattr(user, "account_status", "active") != "active":
        return jsonify({
            "message": f"Account is {user.account_status}. Access denied."
        }), 403

    # ---------------- UNLOCK mode ----------------
    if mode == "unlock":
        if user.unlock_otp_expired():
            user.unlock_otp = None
            user.unlock_expiry = None
            db.session.commit()
            audit.log_activity(
                email=email,
                action="Unlock OTP Expired",
                status="Failed",
                user_id=user.id,
                reason="Unlock OTP expired",
            )
            return jsonify({
                "message": "The unlock OTP expired. Please request a new OTP.",
                "email": email,
            }), 401

        if (user.unlock_otp_attempts or 0) >= Config.OTP_MAX_ATTEMPTS:
            audit.log_activity(
                email=email,
                action="Unlock OTP Verification Failed",
                status="Blocked",
                user_id=user.id,
                reason="Maximum unlock OTP attempts exceeded",
            )
            return jsonify({
                "message": (
                    "Too many invalid unlock OTP attempts. "
                    "Please request a new OTP or contact an administrator."
                ),
            }), 429

        if not user.verify_unlock_otp(otp):
            user.unlock_otp_attempts = (user.unlock_otp_attempts or 0) + 1
            db.session.commit()
            audit.log_activity(
                email=email,
                action="Unlock OTP Verification Failed",
                status="Failed",
                user_id=user.id,
                reason=f"Invalid unlock OTP (attempt {user.unlock_otp_attempts})",
            )
            if user.unlock_otp_attempts >= Config.OTP_MAX_ATTEMPTS:
                user.unlock_otp = None
                user.unlock_expiry = None
                db.session.commit()
                alert_multiple_otp_failures(email, "account unlock")
                return jsonify({
                    "message": (
                        "Too many invalid attempts. Please request a new unlock OTP "
                        "or contact an administrator."
                    ),
                    "email": email,
                }), 401
            return jsonify({
                "message": "Invalid or expired OTP.",
                "remaining_attempts":
                    max(0, Config.OTP_MAX_ATTEMPTS - user.unlock_otp_attempts),
            }), 401

        # Verified recovery policy:
        # - Clear lock and OTP
        # - Bump auth_version so all previously invalidated sessions stay dead
        # - Safely reset risk strictly below high threshold (Medium Risk = 50)
        #   so subsequent logins still enforce MFA until trust rebuilds
        old_score = user.risk_score or 0
        recovery_score = min(
            Config.RISK_RECOVERY_SCORE,
            max(0, min(old_score, Config.RISK_MAX_SCORE) - 40),
        )
        if recovery_score >= get_high_risk_threshold():
            recovery_score = max(0, get_high_risk_threshold() - 1)

        user.clear_unlock_otp()
        _clear_lock(user)
        user.risk_score = recovery_score
        user.bump_auth_version()
        revoke_user_challenges(user.id, reason="Account recovered via OTP")
        db.session.commit()

        audit.log_activity(
            email=email,
            action="Account Recovered",
            status="Success",
            user_id=user.id,
            risk_score=user.risk_score,
            reason="Verified email OTP account recovery",
            details={"old_risk_score": old_score, "new_risk_score": user.risk_score},
        )
        audit.log_activity(
            email=email,
            action="Account Unlocked via OTP",
            status="Success",
            user_id=user.id,
            risk_score=user.risk_score,
        )
        alert_account_recovered(
            email,
            method="Email OTP Recovery",
            risk_score=user.risk_score,
            ip=get_client_ip(),
            browser=get_browser(),
            timestamp=_utc_str(),
        )

        _complete_login(user, email)

        return jsonify({
            "message": "Account recovered and unlocked. Welcome back!",
            "email": email,
            "risk_score": user.risk_score,
            "risk_level": get_risk_level(user.risk_score),
        })

    # ---------------- REGISTER / LOGIN modes ----------------
    if user.otp_expired():
        user.otp = None
        user.otp_expiry = None
        db.session.commit()
        audit.log_activity(
            email=email,
            action="OTP Expired",
            status="Failed",
            user_id=user.id,
            reason="OTP expired",
        )
        return jsonify({
            "message": "The OTP expired. Please request a new OTP.",
            "email": email,
        }), 401

    if (user.otp_attempts or 0) >= Config.OTP_MAX_ATTEMPTS:
        return jsonify({
            "message": "Too many invalid OTP attempts. Please request a new OTP.",
        }), 429

    if not user.verify_otp(otp):
        user.otp_attempts = (user.otp_attempts or 0) + 1
        db.session.commit()

        locked_by_risk, lock_msg, new_score = apply_risk_delta(
            user,
            Config.RISK_INVALID_OTP_DELTA,
            reason=f"Repeated invalid OTP submissions ({mode})",
            source_event=f"verify_otp:{mode}",
        )

        audit.log_activity(
            email=email,
            action="OTP Verification Failed",
            status="Failed",
            user_id=user.id,
            risk_score=new_score,
            reason=f"Invalid {mode} OTP (attempt {user.otp_attempts})",
        )

        if locked_by_risk:
            user.otp = None
            user.otp_expiry = None
            db.session.commit()
            alert_multiple_otp_failures(email, mode)
            return jsonify({"message": lock_msg}), 403

        if user.otp_attempts >= Config.OTP_MAX_ATTEMPTS:
            user.otp = None
            user.otp_expiry = None
            db.session.commit()
            alert_multiple_otp_failures(email, mode)
            return jsonify({
                "message": (
                    "Too many invalid attempts. Please request a new OTP "
                    "or login again."
                ),
                "email": email,
            }), 401

        return jsonify({
            "message": "Invalid or expired OTP.",
            "remaining_attempts":
                max(0, Config.OTP_MAX_ATTEMPTS - user.otp_attempts),
        }), 401

    # ---------------- OTP verified ----------------
    # High-risk accounts must still go through recovery before logging in.
    if mode != "register" and (user.risk_score or 0) >= get_high_risk_threshold():
        enforce_risk_policy(user, reason="High risk score during OTP verification")
        return jsonify({
            "message": "Account is locked due to high risk. Please complete account recovery."
        }), 403

    user.clear_otp()

    if mode == "register":
        user.email_verified = True
        _clear_lock(user)
        user.risk_score = 0
        db.session.commit()
        audit.log_activity(
            email=email,
            action="Email Verified",
            status="Success",
            user_id=user.id,
        )
        alert_registration_verified(email, ip=get_client_ip(), timestamp=_utc_str())
    else:
        user.risk_score = max(0, (user.risk_score or 0) - 20)
        db.session.commit()
        logger.info("[MFA] Login OTP verified successfully (user_id=%s, risk_score=%s)", user.id, user.risk_score)
        audit.log_activity(
            email=email,
            action="OTP Verified",
            status="Success",
            user_id=user.id,
            risk_score=user.risk_score,
        )

    _complete_login(user, email)

    return jsonify({
        "message": "Verification successful. Welcome!",
        "email": email,
    })


# ============================================================
# RESEND OTP (max OTP_MAX_RESENDS resends)
# ============================================================

@auth_bp.post("/resend_otp")
@limiter.limit("3 per minute")
def resend_otp():
    data = request.get_json(silent=True) or {}

    email = (
        data.get("email")
        or session.get("pending_mfa", "")
    ).strip().lower()

    if session.get("pending_mfa") != email:
        return jsonify({
            "message": "No OTP request found. Please login again."
        }), 400

    user = User.query.filter_by(email=email).first()

    if not user:
        return jsonify({
            "message": "User not found."
        }), 404

    if getattr(user, "account_status", "active") != "active":
        return jsonify({
            "message": f"Account is {user.account_status}. Access denied."
        }), 403

    intent = session.get("pending_intent", "login")

    if intent == "unlock":
        if (user.unlock_otp_resends or 0) >= Config.OTP_MAX_RESENDS:
            audit.log_activity(
                email=email,
                action="Unlock OTP Resend Blocked (Limit Reached)",
                status="Failed",
                user_id=user.id,
                reason="Maximum resend attempts reached",
            )
            return jsonify({
                "message": (
                    "Maximum unlock OTP resend attempts reached. Please wait or contact support."
                )
            }), 429

        otp = generate_otp()
        user.set_unlock_otp(otp, Config.UNLOCK_OTP_TTL_SECONDS)
        user.unlock_otp_resends = (user.unlock_otp_resends or 0) + 1
        db.session.commit()
        if not deliver_otp(send_unlock_otp, email, otp):
            audit.log_activity(
                email=email,
                action="OTP Delivery Failed (Unlock Resend)",
                status="Failed",
                user_id=user.id,
                reason="SMTP delivery failed",
            )
            return jsonify({"message": OTP_SEND_FAILURE}), 500
        if dev_otp_visible():
            session["pending_unlock_otp_plaintext"] = otp
        action = "Unlock OTP Resent"
    else:
        if (user.otp_resends or 0) >= Config.OTP_MAX_RESENDS:
            audit.log_activity(
                email=email,
                action="OTP Resend Blocked (Limit Reached)",
                status="Failed",
                user_id=user.id,
                reason="Maximum resend attempts reached",
            )
            return jsonify({
                "message": (
                    "Maximum resend attempts reached. Please login again "
                    "to request a fresh OTP."
                )
            }), 429

        otp = generate_otp()
        user.set_otp(otp, Config.OTP_TTL_SECONDS)
        user.otp_created_at = datetime.utcnow()
        user.otp_attempts = 0
        user.otp_resends = (user.otp_resends or 0) + 1
        db.session.commit()

        if not deliver_otp(send_otp, email, otp):
            audit.log_activity(
                email=email,
                action="OTP Delivery Failed (Resend)",
                status="Failed",
                user_id=user.id,
                reason="SMTP delivery failed",
            )
            return jsonify({"message": OTP_SEND_FAILURE}), 500
        if dev_otp_visible():
            session["pending_otp_plaintext"] = otp
        action = "OTP Resent"

    audit.log_activity(
        email=email,
        action=action,
        status="Success",
        user_id=user.id,
    )

    return jsonify({
        "message": otp_message("A new OTP has been sent to your email."),
        "otp_ttl_seconds": (
            Config.UNLOCK_OTP_TTL_SECONDS
            if intent == "unlock"
            else Config.OTP_TTL_SECONDS
        ),
    })


# ============================================================
# DEV OTP (local development only: DEV_MODE=true AND DEBUG=true)
# ============================================================

@auth_bp.get("/dev/otp")
def dev_otp():
    if not dev_otp_visible():
        return jsonify({"message": "Not available."}), 404
    return jsonify({
        "otp": session.get("pending_otp_plaintext", ""),
        "unlock_otp": session.get("pending_unlock_otp_plaintext", ""),
        "stepup_otp": session.get("stepup_otp_plaintext", ""),
        "reset_otp": session.get("pending_reset_otp_plaintext", ""),
    })


# ============================================================
# FORGOT PASSWORD (Separate from Unlock Account)
#   Step 1: POST /forgot_password -> non-enumerating OTP issuance
#   Step 2: POST /forgot_password/verify_otp -> single-use auth token
#   Step 3: GET/POST /reset_password -> validate + bcrypt + invalidate all sessions
# ============================================================

@auth_bp.post("/forgot_password")
@limiter.limit("3 per minute")
def forgot_password():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email", "")).strip().lower()

    if not email:
        return jsonify({"message": "Email is required."}), 400

    generic_msg = otp_message(
        "If an eligible account exists for that email, a 6-digit password reset OTP has been sent."
    )
    sid = get_or_create_session_id()
    session["pending_mfa"] = email
    session["pending_intent"] = "password_reset"
    session.pop("pending_reset_otp_plaintext", None)

    user = User.query.filter_by(email=email).first()

    # Do not enumerate accounts or allow suspended/locked/high-risk bypass
    if not user:
        session["pending_password_reset"] = {"email": email, "challenge_id": None}
        session.modified = True
        audit.log_activity(
            email=email,
            action="Password Reset Requested",
            status="Failed",
            reason="Non-existent email (generic response returned)",
        )
        return jsonify({
            "message": generic_msg,
            "email": email,
            "password_reset_required": True,
            "redirect_url": f"/verify_otp?mode=password_reset&email={email}",
        }), 202

    status = getattr(user, "account_status", "active")
    if status != "active" or not user.email_verified or is_account_locked(user) or (user.risk_score or 0) >= get_high_risk_threshold():
        session["pending_password_reset"] = {"email": email, "challenge_id": None}
        session.modified = True
        audit.log_activity(
            email=email,
            action="Password Reset Blocked",
            status="Blocked",
            user_id=user.id,
            risk_score=user.risk_score,
            reason=f"Ineligible account state (status={status}, locked={user.account_locked}, verified={user.email_verified})",
        )
        return jsonify({
            "message": generic_msg,
            "email": email,
            "password_reset_required": True,
            "redirect_url": f"/verify_otp?mode=password_reset&email={email}",
        }), 202

    challenge, otp, err = create_stepup_challenge(
        user,
        intent="password_reset",
        file_id=None,
        filename=None,
        session_id=sid,
    )
    if err:
        audit.log_activity(
            email=email,
            action="Password Reset Blocked (Attempt Limit)",
            status="Blocked",
            user_id=user.id,
            risk_score=user.risk_score,
            reason=err,
        )
        return jsonify({"message": err}), 429

    if not deliver_otp(send_password_reset_otp, email, otp):
        challenge.status = "revoked"
        challenge.revoked_at = datetime.utcnow()
        challenge.revoked_reason = "SMTP delivery failed"
        db.session.commit()
        audit.log_activity(
            email=email,
            action="OTP Delivery Failed (Password Reset)",
            status="Failed",
            user_id=user.id,
            reason="SMTP delivery failed",
        )
        return jsonify({"message": OTP_SEND_FAILURE}), 500

    session["pending_password_reset"] = {
        "email": email,
        "challenge_id": challenge.id,
    }
    if dev_otp_visible():
        session["pending_reset_otp_plaintext"] = otp
    session.modified = True

    audit.log_activity(
        email=email,
        action="Password Reset OTP Sent",
        status="Success",
        user_id=user.id,
        risk_score=user.risk_score,
    )

    return jsonify({
        "message": generic_msg,
        "email": email,
        "password_reset_required": True,
        "otp_ttl_seconds": Config.OTP_TTL_SECONDS,
        "redirect_url": f"/verify_otp?mode=password_reset&email={email}",
    }), 202


@auth_bp.post("/forgot_password/verify_otp")
@limiter.limit("5 per minute")
def verify_password_reset_otp():
    data = request.get_json(silent=True) or {}
    pending = session.get("pending_password_reset") or {}
    email = (data.get("email") or pending.get("email") or "").strip().lower()
    otp = str(data.get("otp", "")).strip()
    sid = session.get("sid", "")

    if not pending or pending.get("email") != email:
        return jsonify({
            "message": "No password reset request found. Please start again."
        }), 400

    user = User.query.filter_by(email=email).first()
    challenge_id = pending.get("challenge_id")
    challenge = (
        StepUpChallenge.query.filter_by(
            id=challenge_id,
            user_id=user.id,
            intent="password_reset",
            session_id=sid,
        ).first()
        if user and challenge_id
        else None
    )

    if not user or not challenge:
        return jsonify({"message": "Invalid or expired OTP."}), 401

    if getattr(user, "account_status", "active") != "active" or is_account_locked(user) or (user.risk_score or 0) >= get_high_risk_threshold():
        challenge.status = "revoked"
        challenge.revoked_at = datetime.utcnow()
        challenge.revoked_reason = "Account restricted during password reset"
        db.session.commit()
        audit.log_activity(
            email=email,
            action="Password Reset Blocked",
            status="Blocked",
            user_id=user.id,
            risk_score=user.risk_score,
            reason="Account suspended, locked, or high-risk",
        )
        return jsonify({
            "message": "Account is restricted. Password reset cannot proceed."
        }), 403

    if challenge.status != "pending":
        return jsonify({
            "message": "OTP challenge is invalid, expired, or already used."
        }), 401

    if challenge.is_expired():
        challenge.status = "expired"
        challenge.otp_hash = None
        db.session.commit()
        audit.log_activity(
            email=email,
            action="Password Reset OTP Expired",
            status="Failed",
            user_id=user.id,
            reason="OTP expired",
        )
        return jsonify({
            "message": "The OTP expired. Please request a new OTP.",
            "email": email,
        }), 401

    if (challenge.attempts or 0) >= Config.OTP_MAX_ATTEMPTS:
        return jsonify({
            "message": "Too many invalid OTP attempts. Please request a new password reset."
        }), 429

    if not challenge.verify_otp(otp):
        challenge.attempts = (challenge.attempts or 0) + 1
        db.session.commit()
        attempts = challenge.attempts

        locked_by_risk, lock_msg, new_score = apply_risk_delta(
            user,
            Config.RISK_INVALID_OTP_DELTA,
            reason="Invalid password reset OTP submission",
            source_event="forgot_password_verify_otp",
        )
        audit.log_activity(
            email=email,
            action="Password Reset OTP Verification Failed",
            status="Failed",
            user_id=user.id,
            risk_score=new_score,
            reason=f"Invalid OTP (attempt {attempts})",
        )
        if locked_by_risk:
            challenge.status = "failed"
            challenge.otp_hash = None
            db.session.commit()
            alert_multiple_otp_failures(email, "password reset")
            return jsonify({"message": lock_msg}), 403
        if attempts >= Config.OTP_MAX_ATTEMPTS:
            challenge.status = "failed"
            challenge.otp_hash = None
            db.session.commit()
            alert_multiple_otp_failures(email, "password reset")
            return jsonify({
                "message": "Too many invalid attempts. Please wait before requesting a new OTP.",
                "email": email,
            }), 401
        return jsonify({
            "message": "Invalid or expired OTP.",
            "remaining_attempts": max(0, Config.OTP_MAX_ATTEMPTS - attempts),
        }), 401

    auth_token = authorize_stepup_challenge(challenge)
    session["password_reset_authorized"] = {
        "email": email,
        "challenge_id": challenge.id,
        "token": auth_token,
    }
    session.pop("pending_password_reset", None)
    session.pop("pending_mfa", None)
    session.pop("pending_intent", None)
    session.pop("pending_reset_otp_plaintext", None)
    session.modified = True

    audit.log_activity(
        email=email,
        action="Password Reset OTP Verified",
        status="Success",
        user_id=user.id,
        risk_score=user.risk_score,
    )

    return jsonify({
        "message": "OTP verified. Please enter your new password.",
        "reset_url": "/reset_password",
    })


@auth_bp.post("/forgot_password/resend_otp")
@limiter.limit("3 per minute")
def resend_password_reset_otp():
    data = request.get_json(silent=True) or {}
    pending = session.get("pending_password_reset") or {}
    email = (data.get("email") or pending.get("email") or "").strip().lower()
    sid = session.get("sid", "")

    if not pending or pending.get("email") != email:
        return jsonify({
            "message": "No password reset request found. Please start again."
        }), 400

    user = User.query.filter_by(email=email).first()
    challenge_id = pending.get("challenge_id")
    challenge = (
        StepUpChallenge.query.filter_by(
            id=challenge_id,
            user_id=user.id,
            intent="password_reset",
            session_id=sid,
            status="pending",
        ).first()
        if user and challenge_id
        else None
    )

    if not user or not challenge:
        return jsonify({
            "message": otp_message("If an eligible account exists for that email, a new OTP has been sent."),
            "otp_ttl_seconds": Config.OTP_TTL_SECONDS,
        }), 200

    if getattr(user, "account_status", "active") != "active" or is_account_locked(user) or (user.risk_score or 0) >= get_high_risk_threshold():
        return jsonify({
            "message": "Account is restricted. Password reset cannot proceed."
        }), 403

    if (challenge.resends or 0) >= Config.OTP_MAX_RESENDS:
        audit.log_activity(
            email=email,
            action="Password Reset OTP Resend Blocked (Limit Reached)",
            status="Failed",
            user_id=user.id,
            reason="Maximum resend attempts reached",
        )
        return jsonify({
            "message": "Maximum resend attempts reached. Please start password recovery again."
        }), 429

    otp = generate_otp()
    challenge.set_otp(otp, Config.OTP_TTL_SECONDS)
    challenge.resends = (challenge.resends or 0) + 1
    db.session.commit()

    if not deliver_otp(send_password_reset_otp, email, otp):
        audit.log_activity(
            email=email,
            action="OTP Delivery Failed (Password Reset Resend)",
            status="Failed",
            user_id=user.id,
            reason="SMTP delivery failed",
        )
        return jsonify({"message": OTP_SEND_FAILURE}), 500

    if dev_otp_visible():
        session["pending_reset_otp_plaintext"] = otp
    else:
        session.pop("pending_reset_otp_plaintext", None)
    session.modified = True

    audit.log_activity(
        email=email,
        action="Password Reset OTP Resent",
        status="Success",
        user_id=user.id,
    )

    return jsonify({
        "message": otp_message("A new OTP has been sent to your email."),
        "otp_ttl_seconds": Config.OTP_TTL_SECONDS,
    })


@auth_bp.get("/reset_password")
def reset_password_page():
    authz = session.get("password_reset_authorized") or {}
    if not authz.get("email") or not authz.get("challenge_id"):
        return redirect("/")
    return render_template("reset_password.html", email=authz.get("email"))


@auth_bp.post("/reset_password")
@limiter.limit("5 per minute")
def reset_password():
    authz = session.get("password_reset_authorized") or {}
    email = (authz.get("email") or "").strip().lower()
    challenge_id = authz.get("challenge_id")
    auth_token = authz.get("token")
    sid = session.get("sid", "")

    if not email or not challenge_id or not auth_token:
        return jsonify({
            "message": "Password reset authorization missing or expired. Please start again."
        }), 400

    data = request.get_json(silent=True) or {}
    new_password = data.get("new_password") or ""
    confirm_password = data.get("confirm_password") or ""

    if not new_password or not confirm_password:
        return jsonify({
            "message": "New and confirm passwords are required."
        }), 400

    if new_password != confirm_password:
        return jsonify({
            "message": "New passwords do not match."
        }), 400

    if len(new_password) < 8:
        return jsonify({
            "message": "New password must be at least 8 characters."
        }), 400

    user = User.query.filter_by(email=email).first()
    if not user:
        return jsonify({"message": "User not found."}), 404

    if getattr(user, "account_status", "active") != "active" or is_account_locked(user) or (user.risk_score or 0) >= get_high_risk_threshold():
        audit.log_activity(
            email=email,
            action="Password Reset Blocked",
            status="Blocked",
            user_id=user.id,
            risk_score=user.risk_score,
            reason="Account suspended, locked, or high-risk",
        )
        return jsonify({
            "message": "Account is restricted. Password reset cannot proceed."
        }), 403

    if user.check_password(new_password):
        return jsonify({
            "message": "New password must be different from the current one."
        }), 400

    # Atomically consume single-use authorization
    if not consume_stepup_authorization(user.id, challenge_id, "password_reset", sid, auth_token):
        session.pop("password_reset_authorized", None)
        session.modified = True
        return jsonify({
            "message": "Password reset authorization expired or already used. Please start again."
        }), 401

    user.set_password(new_password)
    user.password_changed_at = datetime.utcnow()
    user.bump_auth_version()
    revoke_user_challenges(user.id, reason="Password reset completed")
    db.session.commit()

    audit.log_activity(
        email=email,
        action="Password Reset Completed",
        status="Success",
        user_id=user.id,
        risk_score=user.risk_score,
    )
    alert_password_reset(
        email,
        get_client_ip(),
        _utc_str(),
        get_browser(),
        get_os(),
    )

    session.clear()

    return jsonify({
        "message": "Password reset successfully. Please login with your new password.",
        "redirect_url": "/",
        "session_invalidated": True,
    })


# ============================================================
# CHANGE PASSWORD (Step-Up OTP flow)
# ============================================================

@auth_bp.get("/change_password")
def change_password_page():
    if "email" not in session:
        return redirect("/")
    return render_template("change_password.html")


@auth_bp.post("/change_password")
@limiter.limit("5 per minute")
@limiter.limit("10 per minute", key_func=account_rate_limit_key)
def change_password():
    if "email" not in session:
        return jsonify({
            "message": "Session Expired. Please login again."
        }), 401

    email = session["email"]
    user = User.query.filter_by(email=email).first()

    if not user:
        return jsonify({"message": "User not found."}), 404

    if is_account_locked(user):
        audit.log_activity(
            email=email,
            action="Password Change Blocked",
            status="Blocked",
            user_id=user.id,
            risk_score=user.risk_score,
            reason=user.lock_reason or "Account locked",
        )
        return jsonify({"message": "Account is locked."}), 403

    data = request.get_json(silent=True) or {}

    old_password = data.get("old_password")
    new_password = data.get("new_password")
    confirm_password = data.get("confirm_password")

    if not old_password or not new_password or not confirm_password:
        return jsonify({
            "message": "Current, new and confirm passwords are required."
        }), 400

    if new_password != confirm_password:
        return jsonify({
            "message": "New passwords do not match."
        }), 400

    if len(new_password) < 8:
        return jsonify({
            "message": "New password must be at least 8 characters."
        }), 400

    if not user.check_password(old_password):
        locked_by_risk, lock_msg, new_score = apply_risk_delta(
            user,
            Config.RISK_WRONG_PASSWORD_DELTA,
            reason="Incorrect current password during password change",
            source_event="change_password",
        )
        audit.log_activity(
            email=email,
            action="Password Change Failed",
            status="Failed",
            user_id=user.id,
            risk_score=new_score,
            reason="Current password incorrect",
        )
        if locked_by_risk:
            return jsonify({"message": lock_msg}), 403
        return jsonify({
            "message": "Current password is incorrect."
        }), 401

    if user.check_password(new_password):
        return jsonify({
            "message": (
                "New password must be different from the current one."
            )
        }), 400

    # ---------------- Risk gate ----------------
    blocked, reason = enforce_risk_policy(
        user,
        reason="High risk password change attempt",
        source_event="change_password",
    )
    if blocked:
        audit.log_activity(
            email=email,
            action="High Risk Password Change Blocked",
            status="Blocked",
            user_id=user.id,
            risk_score=user.risk_score,
            reason=reason,
        )
        alert_high_risk_operation(
            email,
            "password change",
            None,
            user.risk_score,
        )
        return jsonify({
            "message": reason,
            "risk_score": user.risk_score,
            "risk_level": get_risk_level(user.risk_score),
        }), 403

    # ---------------- Issue server-side Password-Change OTP ----------------
    sid = get_or_create_session_id()
    challenge, otp, err = create_stepup_challenge(
        user,
        intent="password",
        file_id=None,
        filename=None,
        session_id=sid,
    )
    if err:
        return jsonify({"message": err}), 429

    if not deliver_otp(send_password_change_otp, email, otp):
        challenge.status = "revoked"
        challenge.revoked_at = datetime.utcnow()
        challenge.revoked_reason = "SMTP delivery failed"
        db.session.commit()
        audit.log_activity(
            email=email,
            action="OTP Delivery Failed (Password Change)",
            status="Failed",
            user_id=user.id,
            reason="SMTP delivery failed",
        )
        return jsonify({"message": OTP_SEND_FAILURE}), 500

    session["pending_stepup"] = {
        "intent": "password",
        "email": email,
        "challenge_id": challenge.id,
    }
    session["pending_new_password_hash"] = (
        bcrypt.generate_password_hash(new_password).decode("utf-8")
    )
    if dev_otp_visible():
        session["stepup_otp_plaintext"] = otp
    else:
        session.pop("stepup_otp_plaintext", None)
    session.modified = True

    audit.log_activity(
        email=email,
        action="Password Change OTP Sent",
        status="Success",
        user_id=user.id,
    )

    return jsonify({
        "message": otp_message(
            "An OTP was sent to your email to verify the password change."
        ),
        "password_otp_required": True,
        "email": email,
        "otp_ttl_seconds": Config.OTP_TTL_SECONDS,
    }), 202


@auth_bp.post("/verify_password_otp")
@limiter.limit("5 per minute")
def verify_password_otp():
    data = request.get_json(silent=True) or {}

    email = session.get("email", "")
    pending = session.get("pending_stepup") or {}
    intent = data.get("intent") or pending.get("intent", "")

    if not email or intent != "password" or pending.get("intent") != "password":
        return jsonify({
            "message": "No pending password change found."
        }), 400

    user = User.query.filter_by(email=email).first()
    if not user:
        return jsonify({
            "message": "User not found."
        }), 404

    if getattr(user, "account_status", "active") != "active":
        return jsonify({
            "message": f"Account is {user.account_status}. Access denied."
        }), 403

    if is_account_locked(user):
        return jsonify({
            "message": "Account is locked. Password change denied."
        }), 403

    sid = session.get("sid", "")
    challenge_id = pending.get("challenge_id")
    challenge = (
        StepUpChallenge.query.filter_by(
            id=challenge_id,
            user_id=user.id,
            intent="password",
            session_id=sid,
        ).first()
        if challenge_id
        else None
    )
    if not challenge or challenge.status != "pending":
        return jsonify({
            "message": "Password change verification challenge is invalid or expired."
        }), 400

    otp = str(data.get("otp", "")).strip()

    # ---------------- Expired OTP ----------------
    if challenge.is_expired():
        challenge.status = "expired"
        db.session.commit()
        audit.log_activity(
            email=email,
            action="Password Change OTP Expired",
            status="Failed",
            user_id=user.id,
            reason="OTP expired",
        )
        return jsonify({
            "message": "The OTP expired. Please start the password change again.",
            "email": email,
        }), 401

    # ---------------- Wrong OTP ----------------
    if not challenge.verify_otp(otp):
        challenge.attempts = (challenge.attempts or 0) + 1
        user.increment_stepup_otp_attempts("password")
        db.session.commit()
        attempts = challenge.attempts

        locked_by_risk, lock_msg, new_score = apply_risk_delta(
            user,
            Config.RISK_INVALID_OTP_DELTA,
            reason="Invalid password change OTP",
            source_event="verify_password_otp",
        )
        audit.log_activity(
            email=email,
            action="Password Change OTP Verification Failed",
            status="Failed",
            user_id=user.id,
            risk_score=new_score,
            reason=f"Invalid OTP (attempt {attempts})",
        )
        if locked_by_risk:
            return jsonify({"message": lock_msg}), 403
        if attempts >= Config.OTP_MAX_ATTEMPTS:
            challenge.status = "failed"
            challenge.otp_hash = None
            db.session.commit()
            alert_multiple_otp_failures(email, "password change")
            return jsonify({
                "message": (
                    "Too many invalid attempts. Please wait before requesting "
                    "a new OTP."
                ),
                "email": email,
            }), 401
        return jsonify({
            "message": "Invalid or expired OTP.",
            "remaining_attempts": max(0, Config.OTP_MAX_ATTEMPTS - attempts),
        }), 401

    # ---------------- Revalidate risk before applying ----------------
    blocked, reason = enforce_risk_policy(user, reason="High risk password change")
    if blocked:
        return jsonify({"message": reason}), 403

    # ---------------- OTP verified: apply the password change ----------------
    new_hash = session.pop("pending_new_password_hash", None)
    session.pop("pending_stepup", None)
    session.pop("stepup_otp_plaintext", None)
    session.modified = True

    if not new_hash:
        challenge.status = "revoked"
        db.session.commit()
        return jsonify({
            "message": "Session expired. Please start again."
        }), 400

    challenge.status = "used"
    challenge.used_at = datetime.utcnow()
    challenge.otp_hash = None
    user.clear_stepup_otp("password")
    user.password = new_hash
    user.password_changed_at = datetime.utcnow()
    user.bump_auth_version()
    revoke_user_challenges(user.id, reason="Password changed")
    db.session.commit()

    audit.log_activity(
        email=email,
        action="Password Change OTP Verified",
        status="Success",
        user_id=user.id,
    )
    audit.log_activity(
        email=email,
        action="Password Changed",
        status="Success",
        user_id=user.id,
    )
    alert_password_changed(
        email,
        get_client_ip(),
        _utc_str(),
        get_browser(),
        get_os(),
    )

    session.clear()

    return jsonify({
        "message": (
            "Password changed successfully. "
            "Please login with your new password."
        ),
        "session_invalidated": True,
    })


# ============================================================
# LOGOUT
# ============================================================

@auth_bp.get("/logout")
def logout():
    if "email" in session:
        email = session["email"]
        user = User.query.filter_by(email=email).first()
        if user:
            user.last_logout = datetime.utcnow()
            user.bump_auth_version()
            revoke_user_challenges(user.id, reason="User logged out")
            db.session.commit()
        audit.log_activity(
            email=email,
            action="Logout",
            status="Success",
            user_id=user.id if user else None,
        )

    session.clear()
    return redirect("/")
