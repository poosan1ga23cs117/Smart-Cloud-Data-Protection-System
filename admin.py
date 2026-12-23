"""
================================================================
ADMIN BLUEPRINT - ZERO TRUST USER & ACCESS MANAGEMENT MODULE
================================================================
Admin dashboard with:
  - overview statistics (users, logs, locked, high risk, suspended)
  - comprehensive user management with search & filtering
  - granular role & permission assignment (RBAC)
  - session revocation via auth_version invalidation
  - account suspension & activation workflows
  - administrative lock & unlock (with suspension precedence)
  - audited risk score reset with mandatory reason
  - safe account deactivation (last admin safeguard)
  - security event investigation from hash-chained audit logs
================================================================
"""

import logging
from datetime import datetime, timedelta

from flask import (
    Blueprint,
    jsonify,
    redirect,
    render_template,
    request,
    session,
)
from sqlalchemy import or_

import audit
from email_service import (
    alert_account_recovered,
    alert_admin_account_activated,
    alert_admin_account_suspended,
    alert_admin_account_unlocked,
    alert_admin_risk_reset,
    alert_admin_role_changed,
    alert_admin_sessions_revoked,
    alert_permissions_changed,
)
from models import AuditLog, File, User, db
from timezone_utils import to_ist_clean
from security import (
    FILE_ACCESS_PROFILES,
    ensure_csrf_token,
    get_browser,
    get_client_ip,
    get_file_permissions,
    get_high_risk_threshold,
    get_risk_level,
    is_account_locked,
    limiter,
    lock_account,
    normalize_access_profile,
    revoke_user_challenges,
    validate_csrf_token,
)

admin_bp = Blueprint("admin", __name__)
logger = logging.getLogger("admin")

LOGIN_ACTIONS = [
    "Login Successful",
    "Login Failed",
    "Login Attempt While Locked",
    "OTP Verification Failed",
    "High Risk Login Blocked",
    "Logout",
]

# Supported administrative permissions
ADMIN_PERMISSIONS = {
    "admin": {
        "view_users",
        "view_user_details",
        "manage_users",
        "suspend_users",
        "activate_users",
        "assign_roles",
        "revoke_sessions",
        "view_audit_logs",
        "investigate_security_events",
        "manage_security_settings",
        "reset_risk",
    },
    "user": set(),
}


def _require_admin():
    """Verify administrator session, active status, and non-locked state."""
    email = session.get("email")
    if not email:
        return None
    user = User.query.filter_by(email=email).first()
    if (
        not user
        or not (user.is_admin or user.role == "admin")
        or getattr(user, "account_status", "active") != "active"
        or is_account_locked(user)
    ):
        audit.log_activity(
            email=email or "anonymous",
            action="Unauthorized Admin Access Blocked",
            filename=request.path if request else "admin",
            status="Blocked",
            user_id=user.id if user else None,
            risk_score=user.risk_score if user else 0,
            reason="Admin authentication/status/lock check failed",
        )
        return None
    return user


def _ist_now():
    return to_ist_clean(datetime.utcnow())


def _dispatch_admin_email(sent, target, admin, event_label):
    """Records email delivery failure in audit log without reversing the restriction."""
    if not sent:
        audit.log_activity(
            email=target.email,
            action="Email Notification Delivery Failed",
            filename=f"Event:{event_label}",
            status="Failed",
            user_id=target.id,
            risk_score=target.risk_score,
            actor_email=admin.email,
            reason="SMTP delivery failed or disabled",
        )
    return bool(sent)


def _check_csrf():
    if not validate_csrf_token():
        audit.log_activity(
            email=session.get("email") or "anonymous",
            action="CSRF Validation Failed",
            filename=request.path if request else "admin",
            status="Blocked",
            reason="Missing or invalid CSRF token",
        )
        return jsonify({
            "message": "Invalid or missing CSRF token."
        }), 403
    return None


def has_permission(user, perm):
    if not user:
        return False
    role = getattr(user, "role", None) or ("admin" if user.is_admin else "user")
    return perm in ADMIN_PERMISSIONS.get(role, set())


def _count_active_admins():
    return User.query.filter(
        (User.is_admin == True) | (User.role == "admin"),
        User.account_status == "active",
    ).count()


# ============================================================
# ADMIN DASHBOARD
# ============================================================

@admin_bp.get("/admin")
@limiter.limit("60 per minute")
def admin_dashboard():
    admin = _require_admin()
    if not admin:
        return redirect("/")

    total_users = User.query.count()
    total_logs = AuditLog.query.count()
    locked_accounts = User.query.filter_by(account_locked=True).count()
    suspended_accounts = User.query.filter_by(account_status="suspended").count()
    high_risk_users = User.query.filter(User.risk_score >= 80).count()

    recent_logins = (
        AuditLog.query.filter(AuditLog.action.in_(LOGIN_ACTIONS))
        .order_by(AuditLog.timestamp.desc())
        .limit(8)
        .all()
    )

    recent_uploads = (
        AuditLog.query.filter(AuditLog.action.like("File Uploaded%"))
        .order_by(AuditLog.timestamp.desc())
        .limit(8)
        .all()
    )

    recent_downloads = (
        AuditLog.query.filter_by(action="File Downloaded")
        .order_by(AuditLog.timestamp.desc())
        .limit(8)
        .all()
    )

    return render_template(
        "admin_dashboard.html",
        admin=admin,
        total_users=total_users,
        total_logs=total_logs,
        locked_accounts=locked_accounts,
        suspended_accounts=suspended_accounts,
        high_risk_users=high_risk_users,
        recent_logins=recent_logins,
        recent_uploads=recent_uploads,
        recent_downloads=recent_downloads,
    )


# ============================================================
# ADMIN - USER MANAGEMENT (TABLE, SEARCH, FILTER, PAGINATION)
# ============================================================

@admin_bp.get("/admin/users")
@limiter.limit("60 per minute")
def admin_users():
    admin = _require_admin()
    if not admin:
        return redirect("/")

    query = request.args.get("q", "").strip()
    status_filter = request.args.get("filter", "all").strip().lower()
    page = request.args.get("page", 1, type=int)
    per_page = request.args.get("per_page", 20, type=int)

    base = User.query

    # Search filter
    if query:
        search_terms = [User.email.like(f"%{query}%")]
        if query.isdigit():
            search_terms.append(User.id == int(query))
        base = base.filter(or_(*search_terms))

    # Category filters
    if status_filter == "active":
        base = base.filter(User.account_status == "active")
    elif status_filter == "suspended":
        base = base.filter(User.account_status == "suspended")
    elif status_filter == "locked":
        base = base.filter(User.account_locked == True)
    elif status_filter == "admins":
        base = base.filter((User.is_admin == True) | (User.role == "admin"))
    elif status_filter == "users":
        base = base.filter(
            (User.role == "user") | (User.role == None),
            User.is_admin == False,
        )
    elif status_filter == "high_risk":
        base = base.filter(User.risk_score >= 80)

    total_count = base.count()
    users_pagination = base.order_by(User.id.asc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    users = users_pagination.items

    if request.is_json:
        user_list = []
        for u in users:
            perms = get_file_permissions(u)
            user_list.append({
                "id": u.id,
                "email": u.email,
                "role": u.role or ("admin" if u.is_admin else "user"),
                "account_status": getattr(u, "account_status", "active"),
                "file_access_profile": perms["profile"],
                "file_access_label": perms["label"],
                "file_permissions": perms,
                "risk_score": u.risk_score,
                "risk_level": get_risk_level(u.risk_score),
                "failed_attempts": u.failed_attempts,
                "account_locked": bool(u.account_locked),
                "lock_reason": u.lock_reason,
                "mfa_enabled": bool(u.mfa_enabled),
                "last_login": u.last_login.isoformat() if u.last_login else None,
                "created_at": u.created_at.isoformat() if u.created_at else None,
            })
        return jsonify({
            "users": user_list,
            "total": total_count,
            "page": page,
            "pages": users_pagination.pages,
        })

    return render_template(
        "admin_users.html",
        admin=admin,
        users=users,
        search=query,
        current_filter=status_filter,
        pagination=users_pagination,
        get_risk_level=get_risk_level,
        access_profiles=FILE_ACCESS_PROFILES,
        get_file_permissions=get_file_permissions,
        csrf_token=ensure_csrf_token(),
    )


# ============================================================
# ADMIN - USER DETAILS & SECURITY INVESTIGATION
# ============================================================

@admin_bp.get("/admin/users/<int:user_id>")
def admin_user_details(user_id):
    admin = _require_admin()
    if not admin:
        return jsonify({"message": "Access Forbidden: Administrator required."}), 403

    target = User.query.get(user_id)
    if not target:
        return jsonify({"message": "User not found."}), 404

    # Security event history for target user
    recent_events = (
        AuditLog.query.filter_by(email=target.email)
        .order_by(AuditLog.timestamp.desc())
        .limit(20)
        .all()
    )

    event_list = []
    for ev in recent_events:
        event_list.append({
            "id": ev.id,
            "action": ev.action,
            "timestamp": ev.timestamp.isoformat() if ev.timestamp else "",
            "ip_address": ev.ip_address or "Unknown",
            "status": ev.status,
            "filename": ev.filename or "",
        })

    file_count = File.query.filter_by(email=target.email).count()
    perms = get_file_permissions(target)

    return jsonify({
        "id": target.id,
        "email": target.email,
        "role": target.role or ("admin" if target.is_admin else "user"),
        "account_status": getattr(target, "account_status", "active"),
        "file_access_profile": perms["profile"],
        "file_access_label": perms["label"],
        "file_permissions": perms,
        "permissions_updated_at": (
            target.permissions_updated_at.isoformat()
            if target.permissions_updated_at
            else None
        ),
        "permissions_updated_by": target.permissions_updated_by,
        "created_at": target.created_at.isoformat() if target.created_at else None,
        "suspended_at": target.suspended_at.isoformat() if target.suspended_at else None,
        "suspended_by": target.suspended_by,
        "suspension_reason": target.suspension_reason,
        "deactivated_at": target.deactivated_at.isoformat() if target.deactivated_at else None,
        "deactivated_by": target.deactivated_by,
        "risk_score": target.risk_score,
        "risk_level": get_risk_level(target.risk_score),
        "failed_attempts": target.failed_attempts,
        "account_locked": bool(target.account_locked),
        "lock_reason": target.lock_reason,
        "locked_by": target.locked_by,
        "locked_until": target.locked_until.isoformat() if target.locked_until else None,
        "mfa_enabled": bool(target.mfa_enabled),
        "email_verified": bool(target.email_verified),
        "login_count": target.login_count,
        "last_login": target.last_login.isoformat() if target.last_login else None,
        "last_logout": target.last_logout.isoformat() if target.last_logout else None,
        "last_login_ip": target.last_login_ip,
        "last_device": target.last_device,
        "auth_version": target.auth_version or 0,
        "files_stored": file_count,
        "recent_events": event_list,
    })


# ============================================================
# ADMIN - GRANULAR FILE ACCESS PERMISSIONS (RBAC)
# Profiles: upload_only | download_only | upload_download |
#           full_access | no_access
# ============================================================

@admin_bp.post("/admin/users/<int:user_id>/permissions")
def admin_update_permissions(user_id):
    admin = _require_admin()
    if not admin:
        return jsonify({"message": "Access Forbidden: Administrator required."}), 403
    if not has_permission(admin, "manage_users"):
        return jsonify({"message": "Access Forbidden: Missing manage_users permission."}), 403
    csrf_err = _check_csrf()
    if csrf_err:
        return csrf_err

    target = db.session.get(User, user_id)
    if not target:
        return jsonify({"message": "User not found."}), 404

    data = request.get_json(silent=True) or {}
    requested = (
        data.get("file_access_profile")
        or data.get("profile")
        or request.form.get("file_access_profile")
        or request.form.get("profile")
        or ""
    )
    new_profile = normalize_access_profile(requested)
    if not new_profile:
        return jsonify({
            "message": (
                "Invalid permission profile. Allowed: "
                + ", ".join(FILE_ACCESS_PROFILES.keys())
            )
        }), 400

    old_perms = get_file_permissions(target)
    old_profile = old_perms["profile"]

    # Updating file permissions NEVER changes role or promotes to admin
    target.file_access_profile = new_profile
    target.permissions_updated_at = datetime.utcnow()
    target.permissions_updated_by = admin.email

    new_perms = get_file_permissions(target)

    # Immediately revoke pending/authorized challenges for newly denied ops
    revoked_intents = []
    if not new_perms["download"]:
        revoked_intents.append("download")
        target.clear_stepup_otp("download")
    if not new_perms["delete"]:
        revoked_intents.append("delete")
        target.clear_stepup_otp("delete")

    revoked_count = 0
    if revoked_intents:
        revoked_count = revoke_user_challenges(
            target.id,
            intents=revoked_intents,
            reason=f"Permission revoked by {admin.email} ({new_perms['label']})",
        )

    db.session.commit()

    logger.info(
        "[ADMIN] File permissions updated (admin_id=%s, target_user_id=%s, profile=%s)",
        admin.id,
        target.id,
        new_profile,
    )
    audit.log_activity(
        email=admin.email,
        action="Admin Permissions Updated",
        filename=f"User:{target.email}",
        status="Success",
        user_id=admin.id,
        risk_score=admin.risk_score,
        actor_email=admin.email,
        reason=f"Profile changed from {old_perms['label']} to {new_perms['label']}",
        details={
            "target_user_id": target.id,
            "target_email": target.email,
            "previous_profile": old_profile,
            "previous_permissions": {
                k: old_perms[k] for k in ("upload", "download", "delete")
            },
            "new_profile": new_profile,
            "new_permissions": {
                k: new_perms[k] for k in ("upload", "download", "delete")
            },
            "revoked_challenges": revoked_count,
        },
    )

    email_sent = _dispatch_admin_email(
        alert_permissions_changed(
            to_email=target.email,
            admin_email=admin.email,
            old_profile_label=old_perms["label"],
            new_profile_label=new_perms["label"],
            ip=get_client_ip(),
            timestamp=_ist_now(),
        ),
        target,
        admin,
        "Permissions Changed",
    )

    if request.is_json or request.headers.get("Accept") == "application/json":
        return jsonify({
            "message": (
                f"Permissions for {target.email} updated to "
                f"{new_perms['label']}."
            ),
            "file_access_profile": new_profile,
            "file_access_label": new_perms["label"],
            "file_permissions": new_perms,
            "revoked_challenges": revoked_count,
            "email_sent": email_sent,
        })
    return redirect(f"/admin/users?q={target.email}")


# ============================================================
# ADMIN - SUSPEND USER ACCOUNT
# ============================================================

@admin_bp.post("/admin/users/<int:user_id>/suspend")
def admin_suspend_user(user_id):
    admin = _require_admin()
    if not admin:
        return jsonify({"message": "Access Forbidden: Administrator required."}), 403
    csrf_err = _check_csrf()
    if csrf_err:
        return csrf_err

    target = db.session.get(User, user_id)
    if not target:
        return jsonify({"message": "User not found."}), 404

    # Prevent suspending the last active administrator
    if (target.is_admin or target.role == "admin") and _count_active_admins() <= 1:
        return jsonify({
            "message": "Cannot suspend the last active administrator."
        }), 400

    data = request.get_json(silent=True) or {}
    reason = data.get("reason") or request.form.get("reason", "Administrative suspension")

    target.account_status = "suspended"
    target.suspended_at = datetime.utcnow()
    target.suspended_by = admin.email
    target.suspension_reason = reason
    target.bump_auth_version()  # Immediately invalidate all active sessions
    revoke_user_challenges(target.id, reason=f"Suspended by {admin.email}")
    db.session.commit()

    logger.warning(
        "[ADMIN] User account suspended (admin_id=%s, target_user_id=%s)",
        admin.id,
        target.id,
    )
    audit.log_activity(
        email=admin.email,
        action="Admin Account Suspended",
        filename=f"User:{target.email} | Reason:{reason}",
        status="Success",
        user_id=admin.id,
        risk_score=admin.risk_score,
        actor_email=admin.email,
        reason=reason,
    )

    email_sent = _dispatch_admin_email(
        alert_admin_account_suspended(
            to_email=target.email,
            reason=reason,
            timestamp=_ist_now(),
            event_id=target.suspended_at.isoformat() if target.suspended_at else None,
        ),
        target,
        admin,
        "Account Suspended",
    )

    if request.is_json or request.headers.get("Accept") == "application/json":
        msg = (
            f"User {target.email} has been suspended."
            if email_sent
            else f"User {target.email} has been suspended, but the notification email could not be delivered."
        )
        return jsonify({
            "message": msg,
            "account_status": "suspended",
            "email_sent": email_sent,
        })
    return redirect(f"/admin/users?q={target.email}")


# ============================================================
# ADMIN - ACTIVATE / RESTORE USER ACCOUNT
# ============================================================

@admin_bp.post("/admin/users/<int:user_id>/activate")
def admin_activate_user(user_id):
    admin = _require_admin()
    if not admin:
        return jsonify({"message": "Access Forbidden: Administrator required."}), 403
    csrf_err = _check_csrf()
    if csrf_err:
        return csrf_err

    target = db.session.get(User, user_id)
    if not target:
        return jsonify({"message": "User not found."}), 404

    target.account_status = "active"
    target.suspended_at = None
    target.suspended_by = None
    target.suspension_reason = None
    # Note: Target must log in fresh; old sessions remain invalidated
    db.session.commit()

    logger.info(
        "[ADMIN] User account reactivated (admin_id=%s, target_user_id=%s)",
        admin.id,
        target.id,
    )
    audit.log_activity(
        email=admin.email,
        action="Admin Account Activated",
        filename=f"User:{target.email}",
        status="Success",
        user_id=admin.id,
        risk_score=admin.risk_score,
        actor_email=admin.email,
    )

    email_sent = _dispatch_admin_email(
        alert_admin_account_activated(
            to_email=target.email,
            timestamp=_ist_now(),
            event_id=str(target.auth_version or 0) + ":" + _ist_now(),
        ),
        target,
        admin,
        "Account Activated",
    )

    if request.is_json or request.headers.get("Accept") == "application/json":
        msg = (
            f"User {target.email} has been activated."
            if email_sent
            else f"User {target.email} has been activated, but the notification email could not be delivered."
        )
        return jsonify({
            "message": msg,
            "account_status": "active",
            "email_sent": email_sent,
        })
    return redirect(f"/admin/users?q={target.email}")


# ============================================================
# ADMIN - LOCK & UNLOCK (DISTINGUISHED FROM SUSPENSION)
# ============================================================

@admin_bp.post("/admin/users/<int:user_id>/lock")
def admin_lock_user(user_id):
    admin = _require_admin()
    if not admin:
        return jsonify({"message": "Access Forbidden: Administrator required."}), 403
    csrf_err = _check_csrf()
    if csrf_err:
        return csrf_err

    target = db.session.get(User, user_id)
    if not target:
        return jsonify({"message": "User not found."}), 404

    data = request.get_json(silent=True) or {}
    reason = (data.get("reason") or request.form.get("reason", "Locked by administrator")).strip()

    lock_account(
        target,
        reason=reason,
        locked_by=f"admin:{admin.email}",
        invalidate_sessions=True,
        clear_challenges=True,
        auto_expire=False,
    )
    db.session.commit()

    logger.warning(
        "[ADMIN] User account locked (admin_id=%s, target_user_id=%s)",
        admin.id,
        target.id,
    )
    audit.log_activity(
        email=admin.email,
        action="Admin Account Locked",
        filename=f"User:{target.email}",
        status="Success",
        user_id=admin.id,
        risk_score=admin.risk_score,
        actor_email=admin.email,
        reason=reason,
    )

    if request.is_json:
        return jsonify({"message": f"Account for {target.email} has been locked."})
    return redirect(f"/admin/users?q={target.email}")


@admin_bp.post("/admin/unlock/<int:user_id>")
@admin_bp.post("/admin/users/<int:user_id>/unlock")
def admin_unlock(user_id):
    admin = _require_admin()
    if not admin:
        return jsonify({"message": "Access Forbidden: Administrator required."}), 403
    csrf_err = _check_csrf()
    if csrf_err:
        return csrf_err

    target = db.session.get(User, user_id)
    if not target:
        return jsonify({"message": "User not found."}), 404

    # Critical Zero Trust Rule: Unlock must NEVER bypass administrator suspension
    if getattr(target, "account_status", "active") == "suspended":
        return jsonify({
            "message": "Cannot unlock an account that is suspended by an administrator. Activate the account first."
        }), 403

    old_score = target.risk_score or 0
    candidate_score = max(0, old_score - 20)
    if candidate_score >= get_high_risk_threshold():
        return jsonify({
            "message": (
                f"Cannot unlock while risk score ({old_score}) remains at or above "
                f"threshold ({get_high_risk_threshold()}). Reset the risk score with "
                "a justification reason first."
            )
        }), 400

    target.account_locked = False
    target.failed_attempts = 0
    target.lock_time = None
    target.locked_until = None
    target.lock_reason = None
    target.locked_by = None
    target.clear_unlock_otp()
    target.risk_score = candidate_score
    target.bump_auth_version()  # Previously invalidated sessions stay invalid
    revoke_user_challenges(target.id, reason="Account unlocked by administrator")
    db.session.commit()

    logger.info(
        "[ADMIN] User account unlocked (admin_id=%s, target_user_id=%s, risk_score=%s)",
        admin.id,
        target.id,
        target.risk_score,
    )
    audit.log_activity(
        email=admin.email,
        action="Admin Account Unlock",
        filename=target.email,
        status="Success",
        user_id=admin.id,
        risk_score=admin.risk_score,
        actor_email=admin.email,
        details={"old_risk_score": old_score, "new_risk_score": target.risk_score},
    )
    audit.log_activity(
        email=target.email,
        action="Account Recovered",
        status="Success",
        user_id=target.id,
        risk_score=target.risk_score,
        actor_email=admin.email,
        reason="Unlocked by administrator",
    )
    email_sent = _dispatch_admin_email(
        alert_admin_account_unlocked(
            to_email=target.email,
            timestamp=_ist_now(),
        ),
        target,
        admin,
        "Account Unlocked",
    )
    alert_account_recovered(
        target.email,
        method=f"Administrator Approval ({admin.email})",
        risk_score=target.risk_score,
        ip=get_client_ip(),
        browser=get_browser(),
        timestamp=_ist_now(),
    )

    if request.is_json or request.headers.get("Accept") == "application/json":
        return jsonify({
            "message": f"Account for {target.email} unlocked successfully.",
            "email_sent": email_sent,
        })
    return redirect(f"/admin/users?q={target.email}")


# ============================================================
# ADMIN - ROLE ASSIGNMENT & RBAC CONTROL
# ============================================================

@admin_bp.post("/admin/users/<int:user_id>/role")
def admin_change_role(user_id):
    admin = _require_admin()
    if not admin:
        return jsonify({"message": "Access Forbidden: Administrator required."}), 403
    if not has_permission(admin, "assign_roles"):
        return jsonify({"message": "Access Forbidden: Missing assign_roles permission."}), 403
    csrf_err = _check_csrf()
    if csrf_err:
        return csrf_err

    target = db.session.get(User, user_id)
    if not target:
        return jsonify({"message": "User not found."}), 404

    data = request.get_json(silent=True) or {}
    new_role = (data.get("role") or request.form.get("role", "")).strip().lower()

    if new_role not in ["admin", "user"]:
        return jsonify({"message": "Invalid role. Allowed roles: admin, user"}), 400

    old_role = target.role or ("admin" if target.is_admin else "user")

    # Prevent demoting the last active administrator
    if old_role == "admin" and new_role != "admin":
        if _count_active_admins() <= 1:
            return jsonify({
                "message": "Cannot demote the last active administrator."
            }), 400

    target.role = new_role
    target.is_admin = (new_role == "admin")
    target.role_updated_at = datetime.utcnow()
    target.role_updated_by = admin.email
    target.bump_auth_version()  # Immediate role enforcement
    revoke_user_challenges(target.id, reason="Role changed by administrator")
    db.session.commit()

    logger.info(
        "[ADMIN] User role changed (admin_id=%s, target_user_id=%s, new_role=%s)",
        admin.id,
        target.id,
        new_role,
    )
    audit.log_activity(
        email=admin.email,
        action="Admin Role Changed",
        filename=f"User:{target.email} | Old:{old_role} -> New:{new_role}",
        status="Success",
        user_id=admin.id,
        risk_score=admin.risk_score,
        actor_email=admin.email,
        details={"old_role": old_role, "new_role": new_role, "target_email": target.email},
    )

    email_sent = _dispatch_admin_email(
        alert_admin_role_changed(
            to_email=target.email,
            old_role=old_role,
            new_role=new_role,
            timestamp=_ist_now(),
        ),
        target,
        admin,
        "Role Changed",
    )

    if request.is_json or request.headers.get("Accept") == "application/json":
        return jsonify({
            "message": f"Role for {target.email} updated to {new_role}.",
            "role": new_role,
            "email_sent": email_sent,
        })
    return redirect(f"/admin/users?q={target.email}")


# ============================================================
# ADMIN - SESSION REVOCATION
# ============================================================

@admin_bp.post("/admin/users/<int:user_id>/revoke_sessions")
def admin_revoke_sessions(user_id):
    admin = _require_admin()
    if not admin:
        return jsonify({"message": "Access Forbidden: Administrator required."}), 403
    csrf_err = _check_csrf()
    if csrf_err:
        return csrf_err

    target = db.session.get(User, user_id)
    if not target:
        return jsonify({"message": "User not found."}), 404

    target.bump_auth_version()
    revoke_user_challenges(target.id, reason=f"Sessions revoked by {admin.email}")
    db.session.commit()

    logger.warning(
        "[ADMIN] User active sessions revoked (admin_id=%s, target_user_id=%s)",
        admin.id,
        target.id,
    )
    audit.log_activity(
        email=admin.email,
        action="Admin User Sessions Revoked",
        filename=f"User:{target.email}",
        status="Success",
        user_id=admin.id,
        risk_score=admin.risk_score,
        actor_email=admin.email,
    )

    email_sent = _dispatch_admin_email(
        alert_admin_sessions_revoked(
            to_email=target.email,
            timestamp=_ist_now(),
        ),
        target,
        admin,
        "Sessions Revoked",
    )

    if request.is_json or request.headers.get("Accept") == "application/json":
        return jsonify({
            "message": f"All active sessions for {target.email} have been revoked.",
            "auth_version": target.auth_version,
            "email_sent": email_sent,
        })
    return redirect(f"/admin/users?q={target.email}")


# ============================================================
# ADMIN - AUDITED RISK SCORE RESET
# ============================================================

@admin_bp.post("/admin/users/<int:user_id>/reset_risk")
def admin_reset_risk(user_id):
    admin = _require_admin()
    if not admin:
        return jsonify({"message": "Access Forbidden: Administrator required."}), 403
    csrf_err = _check_csrf()
    if csrf_err:
        return csrf_err

    target = db.session.get(User, user_id)
    if not target:
        return jsonify({"message": "User not found."}), 404

    data = request.get_json(silent=True) or {}
    reason = (data.get("reason") or request.form.get("reason", "")).strip()

    if not reason:
        return jsonify({"message": "A justification reason is required to reset risk score."}), 400

    old_score = target.risk_score or 0
    target.risk_score = 0
    target.failed_attempts = 0
    db.session.commit()

    logger.info(
        "[ADMIN] User risk score reset (admin_id=%s, target_user_id=%s, old_score=%s, new_score=0)",
        admin.id,
        target.id,
        old_score,
    )
    audit.log_activity(
        email=admin.email,
        action="Admin Risk Score Reset",
        filename=f"User:{target.email} | OldScore:{old_score} | Reason:{reason}",
        status="Success",
        user_id=admin.id,
        risk_score=admin.risk_score,
        actor_email=admin.email,
        reason=reason,
        details={"old_risk_score": old_score, "new_risk_score": 0, "target_email": target.email},
    )

    email_sent = _dispatch_admin_email(
        alert_admin_risk_reset(
            to_email=target.email,
            old_score=old_score,
            timestamp=_ist_now(),
        ),
        target,
        admin,
        "Risk Score Reset",
    )

    if request.is_json or request.headers.get("Accept") == "application/json":
        return jsonify({
            "message": f"Risk score for {target.email} reset to 0.",
            "old_risk_score": old_score,
            "new_risk_score": 0,
            "email_sent": email_sent,
        })
    return redirect(f"/admin/users?q={target.email}")


# ============================================================
# ADMIN - SAFE ACCOUNT DEACTIVATION (SOFT DELETE)
# ============================================================

@admin_bp.post("/admin/users/<int:user_id>/deactivate")
def admin_deactivate_user(user_id):
    admin = _require_admin()
    if not admin:
        return jsonify({"message": "Access Forbidden: Administrator required."}), 403
    csrf_err = _check_csrf()
    if csrf_err:
        return csrf_err

    target = db.session.get(User, user_id)
    if not target:
        return jsonify({"message": "User not found."}), 404

    # Prevent deactivating the last active administrator
    if (target.is_admin or target.role == "admin") and _count_active_admins() <= 1:
        return jsonify({
            "message": "Cannot deactivate the last active administrator."
        }), 400

    data = request.get_json(silent=True) or {}
    reason = (data.get("reason") or request.form.get("reason", "Account deactivation")).strip()

    target.account_status = "deactivated"
    target.deactivated_at = datetime.utcnow()
    target.deactivated_by = admin.email
    target.bump_auth_version()
    revoke_user_challenges(target.id, reason=f"Deactivated by {admin.email}")
    # User files in DB and S3 are securely preserved
    db.session.commit()

    logger.warning(
        "[ADMIN] User account deactivated (admin_id=%s, target_user_id=%s)",
        admin.id,
        target.id,
    )
    audit.log_activity(
        email=admin.email,
        action="Admin Account Deactivated",
        filename=f"User:{target.email} | Reason:{reason}",
        status="Success",
        user_id=admin.id,
        risk_score=admin.risk_score,
        actor_email=admin.email,
        reason=reason,
    )

    if request.is_json:
        return jsonify({
            "message": f"User {target.email} has been deactivated. Files and records preserved.",
            "account_status": "deactivated",
        })
    return redirect(f"/admin/users?q={target.email}")


# ============================================================
# ADMIN - ALL AUDIT LOGS
# ============================================================

@admin_bp.get("/admin/logs")
def admin_logs():
    admin = _require_admin()
    if not admin:
        return redirect("/")

    query = request.args.get("q", "").strip()
    base = AuditLog.query

    if query:
        base = base.filter(
            or_(
                AuditLog.email.like(f"%{query}%"),
                AuditLog.action.like(f"%{query}%"),
                AuditLog.filename.like(f"%{query}%"),
                AuditLog.ip_address.like(f"%{query}%"),
            )
        )

    logs = base.order_by(AuditLog.timestamp.desc()).limit(500).all()

    return render_template(
        "admin_logs.html",
        admin=admin,
        logs=logs,
        search=query,
    )
