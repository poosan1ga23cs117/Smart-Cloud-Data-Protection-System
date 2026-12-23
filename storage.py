"""
================================================================
STORAGE BLUEPRINT
================================================================
Secure file pipeline with Zero Trust enforcement:

  UPLOAD:
    auth -> active -> unlocked -> risk < 80 -> upload permission
    -> SHA-256 -> AES-256-GCM (unique key) -> HMAC -> fragment -> S3

  DOWNLOAD:
    auth -> active -> unlocked -> risk < 80 -> download permission
    -> strict ownership -> server-side Step-Up OTP challenge
    -> OTP verify (revalidate all checks) -> short-lived single-use
       atomic token -> bulk access check (10 distinct / 60s)
    -> retrieve fragments -> merge -> HMAC + GCM verify -> decrypt
    -> SHA-256 verify -> serve file -> audit + email notification

  DELETE:
    auth -> active -> unlocked -> risk < 80 -> delete permission
    -> strict ownership -> server-side Step-Up OTP challenge
    -> OTP verify (revalidate all checks) -> delete fragments & DB

Ordinary successful uploads and downloads do NOT increase risk score.
If SHA-256/HMAC fails, download is blocked and tampering alerted.
================================================================
"""

import logging
import os
import shutil
import tempfile
import uuid
from datetime import datetime

from flask import (
    Blueprint,
    after_this_request,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
)
from werkzeug.utils import secure_filename

import audit
from config import Config
from crypto import (
    IntegrityError,
    decrypt_file,
    encrypt_file,
    merge_files,
    sha256_file,
    split_file,
)
from email_service import (
    OTP_SEND_FAILURE,
    alert_bulk_file_access,
    alert_file_downloaded,
    alert_file_uploaded,
    alert_high_risk_operation,
    alert_multiple_otp_failures,
    alert_tampering,
    alert_unauthorized_file_access,
    deliver_otp,
    dev_otp_visible,
    otp_message,
    send_delete_otp,
    send_download_otp,
    send_file_deleted,
)
from models import File, StepUpChallenge, User, db
from s3_manager import (
    delete_file as s3_delete,
    download_file as s3_download,
    upload_file as s3_upload,
)
from security import (
    PERMISSION_DENIED_MESSAGE,
    account_rate_limit_key,
    apply_risk_delta,
    authorize_stepup_challenge,
    check_and_record_bulk_access,
    consume_download_authorization,
    create_stepup_challenge,
    enforce_risk_policy,
    get_client_ip,
    get_or_create_session_id,
    get_risk_level,
    has_file_permission,
    is_account_locked,
    limiter,
)
from timezone_utils import to_ist

storage_bp = Blueprint("storage", __name__)
logger = logging.getLogger("storage")


def _utc_str():
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")


def _session_user():
    email = session.get("email")
    if not email:
        return None, (jsonify({
            "message": "Session Expired. Please login again."
        }), 401)
    user = User.query.filter_by(email=email).first()
    if not user:
        session.clear()
        return None, (jsonify({
            "message": "User not found."
        }), 404)
    if getattr(user, "account_status", "active") != "active":
        session.clear()
        return None, (jsonify({
            "message": f"Account is {user.account_status}. Storage operations denied."
        }), 403)
    return user, None


def _check_access_gate(user, operation, filename=None):
    """Centralized gate invoked before EVERY protected storage operation.

    Verifies:
      1. Account lock status (including risk_score >= threshold)
      2. Centralized risk enforcement (locks + invalidates if >= 80)
      3. Granular administrator-assigned file permission (for upload/download/delete)

    Returns (blocked_response|None).
    """
    if is_account_locked(user):
        blocked, lock_msg = enforce_risk_policy(
            user,
            reason=user.lock_reason or f"High risk {operation} blocked",
            source_event=f"{operation}:{filename or ''}",
        )
        action_name = (
            f"High Risk {operation.title()} Blocked"
            if blocked
            else f"{operation.title()} Blocked"
        )
        audit.log_activity(
            email=user.email,
            action=action_name,
            filename=filename,
            status="Blocked",
            user_id=user.id,
            risk_score=user.risk_score,
            reason=user.lock_reason or "Account locked",
        )
        if blocked:
            alert_high_risk_operation(
                user.email,
                operation,
                filename,
                user.risk_score,
            )
            return jsonify({
                "message": lock_msg,
                "risk_score": user.risk_score,
                "risk_level": get_risk_level(user.risk_score),
            }), 403
        return jsonify({
            "message": "Account is locked.",
            "risk_score": user.risk_score,
            "risk_level": get_risk_level(user.risk_score),
        }), 403

    if operation in ("upload", "download", "delete"):
        if not has_file_permission(user, operation):
            locked, _, new_score = apply_risk_delta(
                user,
                Config.RISK_PERMISSION_DENIED_DELTA,
                reason=f"Attempted {operation} without required permission",
                source_event=f"{operation}:{filename or ''}",
            )
            logger.warning(
                "[RBAC] File permission restriction enforced (user_id=%s, operation=%s, profile=%s, risk_score=%s)",
                user.id,
                operation,
                user.file_access_profile,
                new_score,
            )
            audit.log_activity(
                email=user.email,
                action="Permission Restriction Enforced",
                filename=filename,
                status="Blocked",
                user_id=user.id,
                risk_score=new_score,
                reason=f"Profile '{user.file_access_profile}' denies {operation}",
            )
            msg = (
                "Account locked due to repeated unauthorized operations."
                if locked
                else PERMISSION_DENIED_MESSAGE
            )
            return jsonify({
                "message": msg,
                "permission_denied": True,
                "operation": operation,
                "risk_score": new_score,
                "risk_level": get_risk_level(new_score),
            }), 403

    return None


def _is_unsafe_filename(filename):
    """Rejects path traversal and direct fragment object keys."""
    if not filename:
        return True
    if "\x00" in filename or "\\" in filename:
        return True
    if ".." in filename.split("/"):
        return True
    if ".enc.part" in filename:
        return True
    return False


# ============================================================
# UPLOAD FILE
# ============================================================

@storage_bp.post("/upload")
@limiter.limit("20 per minute")
@limiter.limit("30 per minute", key_func=account_rate_limit_key)
def upload():
    user, error = _session_user()
    if error:
        return error

    email = user.email
    logger.info("[UPLOAD] File upload request received (user_id=%s)", user.id)

    # ---------------- Zero Trust gate (lock, risk, permission) ----------------
    gate = _check_access_gate(user, "upload")
    if gate:
        return gate

    logger.info(
        "[ZERO TRUST] Session and access permissions verified (user_id=%s, profile=%s)",
        user.id,
        user.file_access_profile,
    )
    logger.info(
        "[RISK ENGINE] Risk score evaluated: %s (level=%s, user_id=%s)",
        user.risk_score or 0,
        get_risk_level(user.risk_score),
        user.id,
    )

    # ---------------- File validation ----------------
    if "file" not in request.files:
        return jsonify({
            "message": "No file selected."
        }), 400

    file = request.files["file"]

    if not file.filename:
        return jsonify({
            "message": "No file selected."
        }), 400

    filename = secure_filename(file.filename) or "file"
    file_size = file.content_length or 0
    file_type = os.path.splitext(filename)[1]

    temp_dir = tempfile.mkdtemp(dir=Config.UPLOAD_FOLDER)

    try:
        original_path = os.path.join(temp_dir, filename)
        file.save(original_path)
        actual_size = os.path.getsize(original_path)
        if actual_size:
            file_size = actual_size

        # 1) SHA-256 digest of the plaintext (integrity anchor)
        digest = sha256_file(original_path)
        logger.info("[INTEGRITY] SHA-256 fingerprint generated (user_id=%s)", user.id)

        # 2) Encrypt (random per-file key, master key wrap, HMAC)
        encrypted_path = encrypt_file(original_path)

        # 3) Fragment the encrypted file
        parts = split_file(encrypted_path)
        fragment_count = len(parts)

        # 4) Upload fragments to S3 under a unique prefix.
        prefix = uuid.uuid4().hex
        local_fallback = False
        for index, part in enumerate(parts):
            if not s3_upload(part, f"{prefix}.enc.part{index}"):
                local_fallback = True

        if local_fallback:
            logger.info(
                "[CLOUD STORAGE] Encrypted fragments stored in Local Storage (fragments=%d, user_id=%s)",
                fragment_count,
                user.id,
            )
        else:
            logger.info(
                "[CLOUD STORAGE] Encrypted fragments uploaded to Amazon S3 (fragments=%d, user_id=%s)",
                fragment_count,
                user.id,
            )

        # 5) Persist metadata (normal upload does NOT increase risk score!)
        record = File(
            email=email,
            filename=filename,
            s3_prefix=prefix,
            fragment_count=fragment_count,
            sha256_hash=digest,
            file_size=file_size,
            file_type=file_type,
            upload_time=datetime.utcnow(),
        )
        db.session.add(record)
        db.session.commit()

        audit.log_activity(
            email=email,
            action=f"File Uploaded ({'Local' if local_fallback else 'Amazon S3'})",
            filename=filename,
            status="Success",
            user_id=user.id,
            risk_score=user.risk_score,
        )
        logger.info("[AUDIT] File upload activity recorded (file_id=%s, user_id=%s)", record.id, user.id)
        alert_file_uploaded(
            email,
            filename,
            fragment_count,
            _utc_str(),
        )

        logger.info(
            "[UPLOAD] Secure file upload completed successfully (file_id=%s, fragments=%d, storage=%s)",
            record.id,
            fragment_count,
            "local" if local_fallback else "s3",
        )

        if local_fallback:
            upload_message = (
                "AWS storage unavailable. Saving encrypted file locally."
            )
        else:
            upload_message = "File uploaded successfully."

        return jsonify({
            "message": upload_message,
            "file_id": record.id,
            "filename": filename,
            "sha256": digest,
            "fragments": fragment_count,
            "storage": "local" if local_fallback else "s3",
            "risk_score": user.risk_score,
            "risk_level": get_risk_level(user.risk_score),
        })

    except Exception as exc:  # noqa: BLE001
        db.session.rollback()
        logger.error("[UPLOAD] File upload failed (user_id=%s, error=%s)", user.id, type(exc).__name__)
        audit.log_activity(
            email=email,
            action="Upload Failed",
            filename=file.filename or "unknown",
            status="Failed",
            user_id=user.id,
            reason=type(exc).__name__,
        )
        return jsonify({
            "message": "File upload failed."
        }), 500

    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


# ============================================================
# LIST USER FILES
# ============================================================

@storage_bp.get("/files/<email>")
@limiter.limit("60 per minute")
def files(email):
    user, error = _session_user()
    if error:
        return error

    if session["email"] != email:
        locked, _, new_score = apply_risk_delta(
            user,
            Config.RISK_UNAUTHORIZED_ACCESS_DELTA,
            reason=f"Attempted to list files belonging to {email}",
            source_event=f"list:{email}",
        )
        audit.log_activity(
            email=user.email,
            action="Unauthorized File Access Denied",
            filename=f"List:{email}",
            status="Blocked",
            user_id=user.id,
            risk_score=new_score,
            reason="Cross-user file listing attempt",
        )
        alert_unauthorized_file_access(
            user.email,
            filename=f"file list ({email})",
            operation="list",
            ip=get_client_ip(),
            timestamp=_utc_str(),
            risk_score=new_score,
            owner_email=email,
        )
        return jsonify({
            "message": (
                "Account locked due to unauthorized access attempts."
                if locked
                else "Unauthorized Access."
            )
        }), 403

    gate = _check_access_gate(user, "view_files")
    if gate:
        return gate

    try:
        records = File.query.filter_by(email=email).order_by(
            File.upload_time.desc()
        ).all()

        result = [
            {
                "id": r.id,
                "filename": r.filename,
                "size": r.file_size,
                "last_modified": to_ist(r.upload_time),
                "sha256": r.sha256_hash,
                "fragments": r.fragment_count,
            }
            for r in records
        ]

        audit.log_activity(
            email=email,
            action="Viewed File List",
            status="Success",
            user_id=user.id,
            risk_score=user.risk_score,
        )

        return jsonify(result)

    except Exception as exc:  # noqa: BLE001
        audit.log_activity(
            email=email,
            action="View Files Failed",
            status="Failed",
            user_id=user.id,
            reason=type(exc).__name__,
        )
        return jsonify({
            "message": "Failed to retrieve file list."
        }), 500


# ============================================================
# DOWNLOAD FILE (by file ID or owner/filename)
# ============================================================

def _handle_download(user, record, requested_filename):
    email = user.email
    filename = record.filename

    # ---------------- Ownership double check ----------------
    if record.email != email:
        locked, _, new_score = apply_risk_delta(
            user,
            Config.RISK_UNAUTHORIZED_ACCESS_DELTA,
            reason=f"Cross-user download attempt for {filename}",
            source_event=f"download:{filename}",
        )
        logger.warning(
            "[ZERO TRUST] Unauthorized file access blocked (user_id=%s, file_id=%s, risk_score=%s)",
            user.id,
            record.id,
            new_score,
        )
        audit.log_activity(
            email=email,
            action="Cross-User File Access Blocked",
            filename=filename,
            status="Blocked",
            user_id=user.id,
            risk_score=new_score,
            reason="User does not own target file",
        )
        alert_unauthorized_file_access(
            email,
            filename=filename,
            operation="download",
            ip=get_client_ip(),
            timestamp=_utc_str(),
            risk_score=new_score,
            owner_email=record.email,
        )
        return jsonify({
            "message": (
                "Account locked due to unauthorized access attempts."
                if locked
                else "Access Denied: You do not have permission to access this file."
            )
        }), 403

    # ---------------- Step-Up OTP challenge check ----------------
    sid = get_or_create_session_id()
    auth_token = session.get("download_auth_token")
    auth_file_id = session.get("download_authorized_file_id")

    authorized = False
    if auth_token and auth_file_id == record.id:
        authorized = consume_download_authorization(
            user_id=user.id,
            file_id=record.id,
            filename=filename,
            session_id=sid,
            auth_token=auth_token,
        )
        # Clear session references immediately regardless of outcome
        session.pop("download_auth_token", None)
        session.pop("download_authorized", None)
        session.pop("download_authorized_file_id", None)
        session.modified = True

    if not authorized:
        challenge, otp, err = create_stepup_challenge(
            user,
            intent="download",
            file_id=record.id,
            filename=filename,
            session_id=sid,
        )
        if err:
            audit.log_activity(
                email=email,
                action="Download OTP Blocked (Attempt Limit)",
                filename=filename,
                status="Blocked",
                user_id=user.id,
                risk_score=user.risk_score,
                reason=err,
            )
            return jsonify({"message": err}), 429

        if not deliver_otp(send_download_otp, email, otp):
            challenge.status = "revoked"
            challenge.revoked_at = datetime.utcnow()
            challenge.revoked_reason = "SMTP delivery failed"
            db.session.commit()
            audit.log_activity(
                email=email,
                action="OTP Delivery Failed (Download)",
                filename=filename,
                status="Failed",
                user_id=user.id,
                risk_score=user.risk_score,
                reason="SMTP delivery failed",
            )
            return jsonify({"message": OTP_SEND_FAILURE}), 500

        session["pending_stepup"] = {
            "intent": "download",
            "email": email,
            "filename": filename,
            "file_id": record.id,
            "challenge_id": challenge.id,
        }
        if dev_otp_visible():
            session["stepup_otp_plaintext"] = otp
        else:
            session.pop("stepup_otp_plaintext", None)
        session.modified = True

        audit.log_activity(
            email=email,
            action="Download OTP Sent",
            filename=filename,
            status="Success",
            user_id=user.id,
            risk_score=user.risk_score,
        )
        logger.info(
            "[MFA] Download verification OTP requested (user_id=%s, file_id=%s)",
            user.id,
            record.id,
        )
        return jsonify({
            "message": otp_message(
                "For your security, an OTP was sent to authorize this download."
            ),
            "download_otp_required": True,
            "email": email,
            "filename": filename,
            "file_id": record.id,
            "otp_ttl_seconds": Config.OTP_TTL_SECONDS,
        }), 202

    # ---------------- Re-verify gate & bulk access limit ----------------
    gate = _check_access_gate(user, "download", filename=filename)
    if gate:
        return gate

    allowed, distinct_count, max_files, window_s = check_and_record_bulk_access(
        user,
        file_id=record.id,
        filename=filename,
        ip_address=get_client_ip(),
    )
    if not allowed:
        locked, lock_msg, new_score = apply_risk_delta(
            user,
            Config.RISK_BULK_ACCESS_DELTA,
            reason=(
                f"Suspicious bulk file access: attempted >{max_files} "
                f"distinct files within {window_s}s"
            ),
            source_event=f"bulk_download:{filename}",
        )
        logger.warning(
            "[SECURITY] Suspicious bulk file access detected (user_id=%s, distinct_files=%d, window_s=%d, risk_score=%s)",
            user.id,
            distinct_count,
            window_s,
            new_score,
        )
        audit.log_activity(
            email=email,
            action="Suspicious Bulk File Access Detected",
            filename=filename,
            status="Blocked",
            user_id=user.id,
            risk_score=new_score,
            reason=f"{distinct_count} distinct files accessed in {window_s}s (limit {max_files})",
        )
        alert_bulk_file_access(
            email,
            file_count=distinct_count,
            window_seconds=window_s,
            filename=filename,
            ip=get_client_ip(),
            timestamp=_utc_str(),
            risk_score=new_score,
        )
        return jsonify({
            "message": (
                lock_msg
                if locked
                else (
                    f"Suspicious bulk file access detected. Maximum {max_files} "
                    f"distinct files permitted per {window_s} seconds."
                )
            ),
            "bulk_access_blocked": True,
            "risk_score": new_score,
            "risk_level": get_risk_level(new_score),
        }), 429

    # ---------------- Retrieve, merge, decrypt, verify ----------------
    temp_dir = tempfile.mkdtemp(dir=Config.UPLOAD_FOLDER)

    try:
        encrypted_path = os.path.join(temp_dir, f"{record.s3_prefix}.enc")
        part_paths = []
        used_s3 = False
        used_local = False
        for index in range(record.fragment_count):
            part_path = os.path.join(temp_dir, f"part{index}")
            if s3_download(f"{record.s3_prefix}.enc.part{index}", part_path):
                used_s3 = True
            else:
                used_local = True
            part_paths.append(part_path)

        if used_s3 and not used_local:
            logger.info(
                "[CLOUD STORAGE] Encrypted fragments retrieved from Amazon S3 (fragments=%d, file_id=%s)",
                record.fragment_count,
                record.id,
            )
        else:
            logger.info(
                "[CLOUD STORAGE] Encrypted fragments retrieved from Local Storage (fragments=%d, file_id=%s)",
                record.fragment_count,
                record.id,
            )

        merge_files(part_paths, encrypted_path)

        decrypted_path = os.path.join(temp_dir, secure_filename(record.filename) or "file")
        try:
            decrypt_file(encrypted_path, decrypted_path)
        except IntegrityError as exc:
            logger.error(
                "[INTEGRITY] Decryption integrity verification failed (file_id=%s, user_id=%s)",
                record.id,
                user.id,
            )
            audit.log_activity(
                email=email,
                action="Tampering Detected",
                filename=record.filename,
                status="Blocked",
                user_id=user.id,
                risk_score=user.risk_score,
                reason=str(exc),
            )
            alert_tampering(email, record.filename, str(exc))
            return jsonify({
                "message": "Integrity verification failed. Download blocked."
            }), 403

        digest = sha256_file(decrypted_path)
        if digest != record.sha256_hash:
            logger.error(
                "[INTEGRITY] SHA-256 verification failed - hash mismatch (file_id=%s, user_id=%s)",
                record.id,
                user.id,
            )
            audit.log_activity(
                email=email,
                action="Integrity Verification Failed",
                filename=record.filename,
                status="Blocked",
                user_id=user.id,
                risk_score=user.risk_score,
                reason="SHA-256 mismatch",
            )
            alert_tampering(email, record.filename, "SHA-256 mismatch")
            return jsonify({
                "message": "SHA-256 mismatch detected. Download blocked."
            }), 403

        logger.info("[INTEGRITY] SHA-256 verification successful (file_id=%s)", record.id)
        download_name = record.filename

        # Normal successful download does NOT increase risk score!
        audit.log_activity(
            email=email,
            action="File Downloaded",
            filename=download_name,
            status="Success",
            user_id=user.id,
            risk_score=user.risk_score,
        )
        logger.info("[AUDIT] File download activity recorded (file_id=%s, user_id=%s)", record.id, user.id)
        alert_file_downloaded(email, download_name, _utc_str())
        logger.info(
            "[DOWNLOAD] Secure file download completed successfully (file_id=%s, user_id=%s)",
            record.id,
            user.id,
        )

        @after_this_request
        def cleanup(response, _dir=temp_dir):
            shutil.rmtree(_dir, ignore_errors=True)
            return response

        return send_file(
            decrypted_path,
            as_attachment=True,
            download_name=download_name,
        )

    except IntegrityError as exc:
        audit.log_activity(
            email=email,
            action="Tampering Detected",
            filename=filename,
            status="Blocked",
            user_id=user.id,
            reason=str(exc),
        )
        alert_tampering(email, filename, str(exc))
        return jsonify({
            "message": "Integrity verification failed. Download blocked."
        }), 403

    except Exception as exc:  # noqa: BLE001
        audit.log_activity(
            email=email,
            action="Download Failed",
            filename=filename,
            status="Failed",
            user_id=user.id,
            reason=type(exc).__name__,
        )
        return jsonify({
            "message": "File download failed."
        }), 500

    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


@storage_bp.get("/download/<email>/<path:filename>")
@limiter.limit("30 per minute")
@limiter.limit("40 per minute", key_func=account_rate_limit_key)
def download(email, filename):
    user, error = _session_user()
    if error:
        return error

    if session["email"] != email:
        locked, _, new_score = apply_risk_delta(
            user,
            Config.RISK_UNAUTHORIZED_ACCESS_DELTA,
            reason=f"Cross-user download URL attempt: {email}/{filename}",
            source_event=f"download:{filename}",
        )
        logger.warning(
            "[ZERO TRUST] Unauthorized file access blocked (user_id=%s, risk_score=%s)",
            user.id,
            new_score,
        )
        audit.log_activity(
            email=user.email,
            action="Cross-User File Access Blocked",
            filename=filename,
            status="Blocked",
            user_id=user.id,
            risk_score=new_score,
            reason=f"Attempted access to {email}'s URL",
        )
        alert_unauthorized_file_access(
            user.email,
            filename=filename,
            operation="download",
            ip=get_client_ip(),
            timestamp=_utc_str(),
            risk_score=new_score,
            owner_email=email,
        )
        return jsonify({
            "message": (
                "Account locked due to unauthorized access attempts."
                if locked
                else "Unauthorized Access."
            )
        }), 403

    if _is_unsafe_filename(filename):
        audit.log_activity(
            email=email,
            action="Unauthorized File Access Denied",
            filename=filename,
            status="Blocked",
            user_id=user.id,
            reason="Unsafe path or fragment access attempt",
        )
        return jsonify({"message": "Access Denied."}), 403

    # Gate check BEFORE lookup / OTP issuance
    gate = _check_access_gate(user, "download", filename=filename)
    if gate:
        return gate

    record = File.query.filter_by(
        email=email, filename=filename
    ).order_by(File.id.desc()).first()

    if not record:
        other = File.query.filter_by(filename=filename).first()
        if other and other.email != email:
            locked, _, new_score = apply_risk_delta(
                user,
                Config.RISK_UNAUTHORIZED_ACCESS_DELTA,
                reason=f"Cross-user file access attempt: {filename}",
                source_event=f"download:{filename}",
            )
            logger.warning(
                "[ZERO TRUST] Unauthorized cross-user file access blocked (user_id=%s, owner_id=%s, risk_score=%s)",
                user.id,
                other.email,
                new_score,
            )
            audit.log_activity(
                email=email,
                action="Cross-User File Access Blocked",
                filename=filename,
                status="Blocked",
                user_id=user.id,
                risk_score=new_score,
                reason="Attempted download of another user's file",
            )
            alert_unauthorized_file_access(
                email,
                filename=filename,
                operation="download",
                ip=get_client_ip(),
                timestamp=_utc_str(),
                risk_score=new_score,
                owner_email=other.email,
            )
            return jsonify({
                "message": (
                    "Account locked due to unauthorized access attempts."
                    if locked
                    else "Access Denied: You do not have permission to access this file."
                )
            }), 403

        audit.log_activity(
            email=email,
            action="Download Failed (File Not Found)",
            filename=filename,
            status="Failed",
            user_id=user.id,
            risk_score=user.risk_score,
        )
        return jsonify({
            "message": "File not found."
        }), 404

    logger.info("[DOWNLOAD] File download requested (user_id=%s, file_id=%s)", user.id, record.id)
    logger.info(
        "[ZERO TRUST] Identity and access permissions verified (user_id=%s, file_id=%s)",
        user.id,
        record.id,
    )
    logger.info(
        "[RISK ENGINE] Risk score evaluated: %s (level=%s, user_id=%s)",
        user.risk_score or 0,
        get_risk_level(user.risk_score),
        user.id,
    )
    return _handle_download(user, record, filename)


@storage_bp.get("/download/file/<int:file_id>")
@limiter.limit("30 per minute")
@limiter.limit("40 per minute", key_func=account_rate_limit_key)
def download_by_id(file_id):
    user, error = _session_user()
    if error:
        return error

    gate = _check_access_gate(user, "download", filename=f"file_id:{file_id}")
    if gate:
        return gate

    record = db.session.get(File, file_id)
    if not record:
        return jsonify({"message": "File not found."}), 404

    return _handle_download(user, record, record.filename)


# ============================================================
# STEP-UP AUTHENTICATION PAGE
# ============================================================

@storage_bp.get("/verify_stepup")
def verify_stepup_page():
    if "email" not in session:
        return redirect("/")

    intent = request.args.get("intent", "")
    pending = session.get("pending_stepup") or {}

    if not intent:
        intent = pending.get("intent", "")

    email = (
        request.args.get("email")
        or pending.get("email")
        or session.get("email", "")
    )
    filename = request.args.get("filename") or pending.get("filename", "")
    file_id = request.args.get("file_id") or pending.get("file_id", "")

    if intent not in ("download", "delete", "password"):
        return redirect("/dashboard/" + session.get("email", ""))

    return render_template(
        "verify_otp.html",
        email=email,
        mode=f"stepup_{intent}",
        filename=filename,
        file_id=file_id,
        otp_ttl_seconds=Config.OTP_TTL_SECONDS,
        dev_mode=dev_otp_visible(),
    )


# ============================================================
# DELETE FILE (Step-Up OTP challenge, then verified delete)
# ============================================================

@storage_bp.post("/files/<int:file_id>/delete")
@limiter.limit("10 per minute")
@limiter.limit("15 per minute", key_func=account_rate_limit_key)
def delete_file_request(file_id):
    user, error = _session_user()
    if error:
        return error

    email = user.email

    record = db.session.get(File, file_id)
    if not record:
        gate = _check_access_gate(user, "delete", filename=f"file_id:{file_id}")
        if gate:
            return gate
        return jsonify({
            "message": "File not found."
        }), 404

    # ---------------- Ownership check ----------------
    if record.email != email:
        locked, _, new_score = apply_risk_delta(
            user,
            Config.RISK_UNAUTHORIZED_ACCESS_DELTA,
            reason=f"Cross-user delete attempt on {record.filename}",
            source_event=f"delete:{record.filename}",
        )
        audit.log_activity(
            email=email,
            action="Cross-User Delete Blocked",
            filename=record.filename,
            status="Blocked",
            user_id=user.id,
            risk_score=new_score,
            reason="User does not own target file",
        )
        alert_unauthorized_file_access(
            email,
            filename=record.filename,
            operation="delete",
            ip=get_client_ip(),
            timestamp=_utc_str(),
            risk_score=new_score,
            owner_email=record.email,
        )
        return jsonify({
            "message": (
                "Account locked due to unauthorized access attempts."
                if locked
                else "Access Denied: You do not have permission to delete this file."
            )
        }), 403

    # ---------------- Zero Trust gate (lock, risk, permission) ----------------
    gate = _check_access_gate(user, "delete", filename=record.filename)
    if gate:
        return gate

    # ---------------- Issue server-side delete OTP ----------------
    sid = get_or_create_session_id()
    challenge, otp, err = create_stepup_challenge(
        user,
        intent="delete",
        file_id=file_id,
        filename=record.filename,
        session_id=sid,
    )
    if err:
        return jsonify({"message": err}), 429

    if not deliver_otp(send_delete_otp, email, otp, record.filename):
        challenge.status = "revoked"
        challenge.revoked_at = datetime.utcnow()
        challenge.revoked_reason = "SMTP delivery failed"
        db.session.commit()
        audit.log_activity(
            email=email,
            action="OTP Delivery Failed (Delete)",
            filename=record.filename,
            status="Failed",
            user_id=user.id,
            reason="SMTP delivery failed",
        )
        return jsonify({"message": OTP_SEND_FAILURE}), 500

    session["pending_stepup"] = {
        "intent": "delete",
        "email": email,
        "filename": record.filename,
        "file_id": file_id,
        "challenge_id": challenge.id,
    }
    if dev_otp_visible():
        session["stepup_otp_plaintext"] = otp
    else:
        session.pop("stepup_otp_plaintext", None)
    session.modified = True

    audit.log_activity(
        email=email,
        action="Delete OTP Sent",
        filename=record.filename,
        status="Success",
        user_id=user.id,
    )

    return jsonify({
        "message": otp_message(
            "An OTP was sent to authorize the deletion. "
            "The file will be deleted only after verification."
        ),
        "delete_otp_required": True,
        "email": email,
        "filename": record.filename,
        "file_id": file_id,
        "otp_ttl_seconds": Config.OTP_TTL_SECONDS,
    }), 202


# ============================================================
# VERIFY STEP-UP OTP (download / delete)
# ============================================================

@storage_bp.post("/verify_stepup_otp")
@limiter.limit("5 per minute")
def verify_stepup_otp():
    user, error = _session_user()
    if error:
        return error

    email = user.email
    data = request.get_json(silent=True) or {}
    pending = session.get("pending_stepup") or {}
    intent = data.get("intent") or pending.get("intent", "")

    if intent not in ("download", "delete") or pending.get("intent") != intent:
        return jsonify({
            "message": (
                "No pending step-up verification found. "
                "Please start the operation again."
            )
        }), 400

    sid = session.get("sid", "")
    challenge_id = pending.get("challenge_id")
    filename = pending.get("filename", "")
    file_id = pending.get("file_id")
    action_prefix = "Download" if intent == "download" else "Delete"

    # ---------------- Revalidate lock, risk, and permission ----------------
    gate = _check_access_gate(user, intent, filename=filename)
    if gate:
        session.pop("pending_stepup", None)
        session.pop("stepup_otp_plaintext", None)
        session.modified = True
        return gate

    # ---------------- Locate server-side challenge bound to session ----------------
    challenge = (
        StepUpChallenge.query.filter_by(
            id=challenge_id,
            user_id=user.id,
            intent=intent,
            file_id=file_id,
            session_id=sid,
        ).first()
        if challenge_id
        else None
    )
    if not challenge or challenge.status != "pending":
        return jsonify({
            "message": "OTP challenge is invalid, expired, revoked, or already used."
        }), 400

    otp = str(data.get("otp", "")).strip()

    # ---------------- Expired OTP ----------------
    if challenge.is_expired():
        challenge.status = "expired"
        challenge.otp_hash = None
        db.session.commit()
        audit.log_activity(
            email=email,
            action=f"{action_prefix} OTP Expired",
            filename=filename,
            status="Failed",
            user_id=user.id,
            reason="OTP expired",
        )
        return jsonify({
            "message": "The OTP expired. Please start the operation again.",
            "email": email,
        }), 401

    # ---------------- Wrong OTP ----------------
    if not challenge.verify_otp(otp):
        challenge.attempts = (challenge.attempts or 0) + 1
        user.increment_stepup_otp_attempts(intent)
        db.session.commit()
        attempts = challenge.attempts

        locked_by_risk, lock_msg, new_score = apply_risk_delta(
            user,
            Config.RISK_INVALID_OTP_DELTA,
            reason=f"Invalid {intent} OTP submission",
            source_event=f"verify_stepup_otp:{intent}",
        )
        audit.log_activity(
            email=email,
            action=f"{action_prefix} OTP Verification Failed",
            filename=filename,
            status="Failed",
            user_id=user.id,
            risk_score=new_score,
            reason=f"Invalid OTP (attempt {attempts})",
        )
        if locked_by_risk:
            challenge.status = "failed"
            challenge.otp_hash = None
            db.session.commit()
            alert_multiple_otp_failures(email, intent)
            return jsonify({"message": lock_msg}), 403
        if attempts >= Config.OTP_MAX_ATTEMPTS:
            challenge.status = "failed"
            challenge.otp_hash = None
            db.session.commit()
            alert_multiple_otp_failures(email, intent)
            return jsonify({
                "message": (
                    "Too many invalid attempts. Please wait before trying again."
                ),
                "email": email,
            }), 401
        return jsonify({
            "message": "Invalid or expired OTP.",
            "remaining_attempts": max(0, Config.OTP_MAX_ATTEMPTS - attempts),
        }), 401

    # ---------------- Revalidate ownership & record existence ----------------
    record = db.session.get(File, file_id) if file_id else None
    if not record:
        challenge.status = "revoked"
        db.session.commit()
        session.pop("pending_stepup", None)
        session.modified = True
        return jsonify({"message": "File not found."}), 404

    if record.email != email:
        challenge.status = "revoked"
        challenge.revoked_at = datetime.utcnow()
        challenge.revoked_reason = "Ownership check failed"
        db.session.commit()
        session.pop("pending_stepup", None)
        session.modified = True
        locked, _, new_score = apply_risk_delta(
            user,
            Config.RISK_UNAUTHORIZED_ACCESS_DELTA,
            reason=f"Cross-user {intent} attempt during OTP verify",
            source_event=f"{intent}:{record.filename}",
        )
        audit.log_activity(
            email=email,
            action=f"Cross-User {action_prefix} Blocked",
            filename=record.filename,
            status="Blocked",
            user_id=user.id,
            risk_score=new_score,
            reason="Ownership verification failed",
        )
        return jsonify({
            "message": "Access Denied: You do not have permission to access this file."
        }), 403

    # Final gate check immediately before issuing authorization / deleting
    gate = _check_access_gate(user, intent, filename=record.filename)
    if gate:
        challenge.status = "revoked"
        challenge.revoked_at = datetime.utcnow()
        challenge.revoked_reason = "Access gate denied during verification"
        db.session.commit()
        session.pop("pending_stepup", None)
        session.modified = True
        return gate

    user.clear_stepup_otp(intent)

    if intent == "download":
        auth_token = authorize_stepup_challenge(challenge)
        session["download_auth_token"] = auth_token
        session["download_authorized"] = record.filename
        session["download_authorized_file_id"] = record.id
        session.pop("pending_stepup", None)
        session.pop("stepup_otp_plaintext", None)
        session.modified = True
        logger.info("[MFA] OTP verification successful (user_id=%s, intent=download, file_id=%s)", user.id, record.id)
        audit.log_activity(
            email=email,
            action="Download OTP Verified",
            filename=record.filename,
            status="Success",
            user_id=user.id,
        )
        return jsonify({
            "message": "Download authorized. Starting download...",
            "download_url": f"/download/{email}/{record.filename}",
            "file_id": record.id,
        })

    # ---------------- Delete verified: atomically consume & delete ----------------
    challenge.status = "used"
    challenge.used_at = datetime.utcnow()
    challenge.otp_hash = None
    db.session.commit()

    for key in record.fragment_keys():
        try:
            s3_delete(key)
        except Exception:  # noqa: BLE001
            pass

    deleted_name = record.filename
    db.session.delete(record)
    db.session.commit()

    session.pop("pending_stepup", None)
    session.pop("stepup_otp_plaintext", None)
    session.modified = True

    audit.log_activity(
        email=email,
        action="Delete OTP Verified",
        filename=deleted_name,
        status="Success",
        user_id=user.id,
    )
    audit.log_activity(
        email=email,
        action="File Deleted",
        filename=deleted_name,
        status="Success",
        user_id=user.id,
    )
    send_file_deleted(email, deleted_name, _utc_str())

    return jsonify({
        "message": "File deleted successfully.",
        "deleted": True,
        "filename": deleted_name,
    })


# ============================================================
# RESEND STEP-UP OTP (download / delete / password)
# ============================================================

@storage_bp.post("/resend_stepup_otp")
@limiter.limit("3 per minute")
def resend_stepup_otp():
    user, error = _session_user()
    if error:
        return error

    email = user.email
    data = request.get_json(silent=True) or {}
    pending = session.get("pending_stepup") or {}
    intent = data.get("intent") or pending.get("intent", "")

    if not pending or pending.get("intent") != intent:
        return jsonify({
            "message": "No pending step-up verification found."
        }), 400

    if intent not in ("download", "delete", "password"):
        return jsonify({
            "message": "Invalid step-up intent."
        }), 400

    # Recheck lock, risk, and permission before resending
    if intent in ("download", "delete"):
        gate = _check_access_gate(user, intent, filename=pending.get("filename"))
        if gate:
            return gate
    elif is_account_locked(user):
        return jsonify({"message": "Account is locked."}), 403

    sid = session.get("sid", "")
    challenge_id = pending.get("challenge_id")
    challenge = (
        StepUpChallenge.query.filter_by(
            id=challenge_id,
            user_id=user.id,
            intent=intent,
            session_id=sid,
            status="pending",
        ).first()
        if challenge_id
        else None
    )
    if not challenge:
        return jsonify({
            "message": "No active OTP challenge found. Please restart the operation."
        }), 400

    if (challenge.resends or 0) >= Config.OTP_MAX_RESENDS:
        audit.log_activity(
            email=email,
            action="Step-Up OTP Resend Blocked (Limit Reached)",
            filename=pending.get("filename", ""),
            status="Failed",
            user_id=user.id,
            reason="Maximum resend attempts reached",
        )
        return jsonify({
            "message": (
                "Maximum resend attempts reached. Please start the "
                "operation again to request a fresh OTP."
            )
        }), 429

    from security import generate_otp
    otp = generate_otp()
    challenge.set_otp(otp, Config.OTP_TTL_SECONDS)
    challenge.resends = (challenge.resends or 0) + 1
    user.set_stepup_otp(intent, otp, Config.OTP_TTL_SECONDS)
    user.increment_stepup_otp_resends(intent)
    db.session.commit()

    filename = pending.get("filename", "")

    if intent == "download":
        sent = deliver_otp(send_download_otp, email, otp)
        action = "Download OTP Resent"
    elif intent == "delete":
        sent = deliver_otp(send_delete_otp, email, otp, filename)
        action = "Delete OTP Resent"
    else:
        from email_service import send_password_change_otp
        sent = deliver_otp(send_password_change_otp, email, otp)
        action = "Password Change OTP Resent"

    if not sent:
        audit.log_activity(
            email=email,
            action=f"OTP Delivery Failed ({intent.title()} Resend)",
            filename=filename,
            status="Failed",
            user_id=user.id,
            reason="SMTP delivery failed",
        )
        return jsonify({"message": OTP_SEND_FAILURE}), 500

    if dev_otp_visible():
        session["stepup_otp_plaintext"] = otp
    else:
        session.pop("stepup_otp_plaintext", None)
    session.modified = True

    audit.log_activity(
        email=email,
        action=action,
        filename=filename,
        status="Success",
        user_id=user.id,
    )

    return jsonify({
        "message": otp_message("A new OTP has been sent to your email."),
        "otp_ttl_seconds": Config.OTP_TTL_SECONDS,
    })
