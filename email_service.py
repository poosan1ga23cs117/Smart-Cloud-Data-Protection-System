"""
================================================================
EMAIL SERVICE MODULE
================================================================
Gmail SMTP (App Password) delivery for:

  - Email OTP (login verification)       -> "Your OTP Code"
  - Account Lock                          -> "Account Locked"
  - Account Unlock OTP                    -> "Account Unlock Verification"
  - High Risk Login Alert                 -> "High Risk Login Attempt Detected"
  - New Device Login Alert                -> "New Device Login"
  - Multiple Failed Login Warning         -> "Multiple Failed Login Attempts"
  - Password Changed                       -> "Password Changed Successfully"
  - File Uploaded                          -> "File Uploaded Successfully"
  - File Downloaded                        -> "File Downloaded"
  - File Integrity / Tampering Alert       -> "File Integrity Alert"
  - Download Step-Up OTP                   -> "Download Verification OTP"
  - Delete Step-Up OTP                     -> "Delete File Verification OTP"
  - Password Change Step-Up OTP            -> "Password Change Verification OTP"
  - File Deleted Confirmation              -> "File Deleted Successfully"
  - Repeated Operation Attempt Alerts      -> Repeated Download / Delete /
                                               Password Change Attempts
  - Multiple Invalid OTP Attempts          -> "Multiple Invalid OTP Attempts"

All messages use a professional HTML template with the project
logo, the "Smart Cloud Security" brand, a security footer and
clear OTP guidance ("Do not share this OTP", "OTP valid for X").

Configuration comes ONLY from .env (MAIL_SERVER, MAIL_PORT,
MAIL_USE_TLS, MAIL_USERNAME, MAIL_PASSWORD) using a Gmail App
Password. Google OAuth is NOT used.

If MAIL_ENABLED is false, messages are logged to the console so
the system remains fully usable for local demos and testing.
================================================================
"""

import base64
import logging
import os
import re
import smtplib
import threading
import time
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formataddr, parseaddr

from config import Config

logger = logging.getLogger("email_service")

PROJECT_NAME = "Smart Cloud"
_alert_cache = {}
_alert_cache_lock = threading.Lock()


def _should_send_alert(dedup_key, cooldown_seconds=None):
    """Prevents duplicate/flooded notifications for the same security event."""
    if not dedup_key:
        return True
    cooldown = (
        int(cooldown_seconds)
        if cooldown_seconds is not None
        else int(getattr(Config, "ALERT_COOLDOWN_SECONDS", 120))
    )
    if cooldown <= 0:
        return True
    now = time.monotonic()
    with _alert_cache_lock:
        # Opportunistic pruning to keep memory bounded
        if len(_alert_cache) > 2000:
            stale = [k for k, ts in _alert_cache.items() if now - ts > cooldown]
            for k in stale:
                _alert_cache.pop(k, None)
        last = _alert_cache.get(dedup_key)
        if last is not None and (now - last) < cooldown:
            return False
        _alert_cache[dedup_key] = now
        return True


def reset_alert_cooldowns():
    """Clears in-memory alert deduplication cache (for tests)."""
    with _alert_cache_lock:
        _alert_cache.clear()

# Inline SVG cloud logo (self-contained, no external assets needed
# in email clients which often block remote images).
_LOGO_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" width="44" height="44" '
    'viewBox="0 0 24 24" fill="none" stroke="#22D3EE" stroke-width="1.6" '
    'stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9Z"/>'
    '<path d="M2 12h3M4 8l1.5 1.5M4 16l1.5-1.5"/>'
    "</svg>"
)
_LOGO_B64 = base64.b64encode(_LOGO_SVG.encode("utf-8")).decode("ascii")

BRAND = (
    "<img src='data:image/svg+xml;base64,"
    + _LOGO_B64
    + "' alt='logo' width='44' height='44' style='display:inline-block;"
    "vertical-align:middle;margin-right:12px'>"
)


def _html_template(subject, content):
    """Wraps inner content in the branded, professional HTML layout."""
    return f"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{subject} | {PROJECT_NAME}</title>
</head>
<body style="margin:0;padding:0;background-color:#F1F5F9;
font-family:'Segoe UI',Arial,Helvetica,sans-serif;">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0"
       style="background-color:#F1F5F9;padding:24px 12px;">
<tr><td align="center">
<table role="presentation" width="100%" style="max-width:600px;margin:0 auto;
background-color:#FFFFFF;border:1px solid #E2E8F0;border-radius:12px;
overflow:hidden;">
<tr><td style="background:linear-gradient(135deg,#0F172A 0%,#1E3A5F 100%);
padding:22px 28px;">
  <span style="display:inline-block;vertical-align:middle;">{BRAND}</span>
  <span style="color:#FFFFFF;font-size:20px;font-weight:700;
  vertical-align:middle;letter-spacing:0.3px;">{PROJECT_NAME}</span>
  <div style="color:#94A3B8;font-size:12px;margin-top:4px;">
    Zero Trust Cloud Data Protection
  </div>
</td></tr>
<tr><td style="padding:30px 28px;color:#1E293B;font-size:15px;
line-height:1.6;">
  {content}
</td></tr>
<tr><td style="background-color:#F8FAFC;border-top:1px solid #E2E8F0;
padding:18px 28px;color:#64748B;font-size:12px;line-height:1.7;">
  <div style="font-weight:700;color:#334155;">{PROJECT_NAME}</div>
  <div style="margin-top:2px;">Zero Trust Architecture &nbsp;|&nbsp;
  AES-256-GCM Encryption &nbsp;|&nbsp; SHA-256 Integrity &nbsp;|&nbsp;
  Immutable Audit Logs</div>
  <div style="margin-top:8px;color:#94A3B8;">
    If you did not request this email, ignore it or change your password
    immediately. For your security, never share one-time passwords.
  </div>
</td></tr>
</table>
</td></tr>
</table>
</body>
</html>
""".strip()


def _html_escape(value):
    return (
        str(value)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _info_rows(rows):
    """Renders a list of (label, value) tuples as an info table."""
    html = [
        "<table role='presentation' width='100%' cellspacing='0' "
        "cellpadding='0' style='margin:12px 0;'>"
    ]
    for label, value in rows:
        html.append(
            "<tr><td style='padding:5px 0;color:#64748B;width:130px;"
            "font-size:13px;vertical-align:top;'>{}</td>"
            "<td style='padding:5px 0;color:#1E293B;font-size:14px;"
            "font-weight:600;'>{}</td></tr>".format(
                _html_escape(label), _html_escape(value)
            )
        )
    html.append("</table>")
    return "".join(html)


def _otp_box(otp, validity_text):
    """Highlighted OTP code box used in OTP emails."""
    return (
        "<div style='margin:18px 0;padding:18px;border:2px dashed #22D3EE;"
        "background-color:#F0FDFF;border-radius:10px;text-align:center;'>"
        "<div style='font-size:13px;color:#0E7490;letter-spacing:1px;"
        "text-transform:uppercase;margin-bottom:8px;'>"
        "Do not share this OTP</div>"
        f"<div style='font-size:34px;font-weight:800;letter-spacing:10px;"
        f"color:#0F172A;'>{_html_escape(otp)}</div>"
        f"<div style='font-size:12px;color:#64748B;margin-top:8px;'>"
        f"Validity: {validity_text}</div>"
        "</div>"
    )


class EmailService:
    """Thread-safe SMTP mailer."""

    def send(self, to_email, subject, body):
        if not to_email:
            return False

        if not getattr(Config, "MAIL_ENABLED", False) or not Config.MAIL_SERVER:
            # Never log the body - it may contain the OTP.
            logger.info(
                "[MAIL DISABLED] To=%s | Subject=%s",
                to_email,
                subject,
            )
            return False

        try:
            _, envelope_from = parseaddr(Config.MAIL_FROM or "")
            _, username_addr = parseaddr(Config.MAIL_USERNAME or "")
            if not envelope_from or envelope_from == "no-reply@smartcloud.local":
                envelope_from = username_addr or envelope_from or Config.MAIL_FROM
            msg = MIMEMultipart("alternative")
            msg["Subject"] = subject
            msg["From"] = formataddr((PROJECT_NAME, envelope_from))
            msg["To"] = to_email
            plain_text = re.sub(r"<[^>]+>", " ", body)
            plain_text = re.sub(r"\s+", " ", plain_text).strip()
            msg.attach(MIMEText(plain_text, "plain", "utf-8"))
            msg.attach(
                MIMEText(
                    _html_template(subject, body),
                    "html",
                    "utf-8",
                )
            )

            server = smtplib.SMTP(Config.MAIL_SERVER, Config.MAIL_PORT, timeout=15)
            if Config.MAIL_USE_TLS:
                server.starttls()
            if Config.MAIL_USERNAME:
                server.login(Config.MAIL_USERNAME, Config.MAIL_PASSWORD)
            server.sendmail(envelope_from, [to_email], msg.as_string())
            server.quit()
            logger.info("[EMAIL] Security notification sent (Subject=%s)", subject)
            return True
        except Exception as exc:  # noqa: BLE001
            # Log only safe error metadata - never OTP values or SMTP secrets.
            logger.error(
                "[MAIL ERROR] Failed to send email to %s | Subject=%s | Error=%s",
                to_email,
                subject,
                type(exc).__name__,
            )
            return False

    def send_async(self, to_email, subject, body):
        thread = threading.Thread(
            target=self.send,
            args=(to_email, subject, body),
            daemon=True,
        )
        thread.start()


service = EmailService()


# ------------------------------------------------------------
# OTP delivery helpers and messages
# ------------------------------------------------------------

# Production-facing confirmation shown when an OTP is issued.
OTP_SENT_MESSAGE = "A 6-digit OTP has been sent to your registered email."

# Shown when an email OTP cannot be delivered (production only).
OTP_SEND_FAILURE = "Unable to send OTP. Please try again later."


def dev_otp_visible():
    """OTP may be revealed ONLY during local development: DEV_MODE == True
    AND Flask debug mode enabled. In every other environment (EC2 /
    production) the OTP is never displayed anywhere."""
    return bool(
        getattr(Config, "DEV_MODE", False)
        and getattr(Config, "DEBUG", False)
    )


def otp_message(dev_message):
    """User-facing confirmation for an issued OTP.
    Production shows ONLY OTP_SENT_MESSAGE; development keeps the
    contextual message (and may reveal the OTP in the dev box)."""
    return dev_message if dev_otp_visible() else OTP_SENT_MESSAGE


def deliver_otp(send_func, *args):
    """Attempts to deliver an OTP by email.
    Returns True when the OTP reached the user: either the email was sent,
    OR the dev box is available (DEV_MODE + debug).
    In production a failed send returns False so the caller can show
    OTP_SEND_FAILURE and MUST never reveal the OTP as a fallback."""
    return bool(send_func(*args)) or dev_otp_visible()


# ------------------------------------------------------------
# OTP EMAILS
# ------------------------------------------------------------

def send_otp(to_email, otp, ttl_seconds=None):
    ttl = ttl_seconds or getattr(Config, "OTP_TTL_SECONDS", 300)
    minutes = max(1, round(ttl / 60))
    validity = f"OTP valid for {minutes} minute"
    if minutes > 1:
        validity += "s"
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        f"<p>Use the one-time password below to complete your login "
        f"verification.</p>"
        f"{_otp_box(otp, validity)}"
        "<p style='font-size:13px;color:#64748B;'>"
        "Never share this OTP with anyone. Our team will never ask for it.</p>"
        "<p>If you did not attempt to log in, your account may be at risk - "
        "change your password immediately.</p>"
    )
    return service.send(
        to_email, f"[{PROJECT_NAME}] Your Login OTP", body
    )


def send_unlock_otp(to_email, otp, ttl_seconds=None):
    ttl = ttl_seconds or getattr(Config, "UNLOCK_OTP_TTL_SECONDS", 600)
    minutes = max(1, round(ttl / 60))
    validity = f"expires in {minutes} minutes"
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        f"<p>Your account was locked. Use the OTP below to unlock it. "
        f"It {validity}.</p>"
        f"{_otp_box(otp, validity)}"
        "<p style='font-size:13px;color:#64748B;'>"
        "Do not share this OTP with anyone.</p>"
        "<p>If you did not request this unlock, your account may be at "
        "risk - change your password immediately.</p>"
    )
    return service.send(
        to_email, "Account Unlock Verification", body
    )


# ------------------------------------------------------------
# STEP-UP OTP EMAILS (sensitive operations)
# ------------------------------------------------------------

def send_download_otp(to_email, otp, ttl_seconds=None):
    """OTP required before any file download is authorized."""
    ttl = ttl_seconds or getattr(Config, "OTP_TTL_SECONDS", 300)
    minutes = max(1, round(ttl / 60))
    validity = f"OTP valid for {minutes} minute"
    if minutes > 1:
        validity += "s"
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        "<p>A request was made to <b>download a file</b> from your cloud "
        "storage. To confirm this action, enter the one-time password "
        "below.</p>"
        f"{_otp_box(otp, validity)}"
        "<p style='font-size:13px;color:#64748B;'>"
        "Never share this OTP with anyone. Our team will never ask for it.</p>"
        "<p>If you did not request this download, your account may be at "
        "risk - change your password immediately.</p>"
    )
    return service.send(
        to_email, "Download Verification OTP", body
    )


def send_delete_otp(to_email, otp, filename, ttl_seconds=None):
    """OTP required before a file can be permanently deleted."""
    ttl = ttl_seconds or getattr(Config, "OTP_TTL_SECONDS", 300)
    minutes = max(1, round(ttl / 60))
    validity = f"OTP valid for {minutes} minute"
    if minutes > 1:
        validity += "s"
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        f"<p>A request was made to <b>permanently delete</b> the file "
        f"<b>{_html_escape(filename)}</b> from your cloud storage.</p>"
        "<p>Deletion is irreversible. To confirm this action, enter the "
        "one-time password below.</p>"
        f"{_otp_box(otp, validity)}"
        "<p style='font-size:13px;color:#64748B;'>"
        "Never share this OTP with anyone. Our team will never ask for it.</p>"
        "<p>If you did not request this deletion, your account may be at "
        "risk - change your password immediately.</p>"
    )
    return service.send(
        to_email, "Delete File Verification OTP", body
    )


def send_password_change_otp(to_email, otp, ttl_seconds=None):
    """OTP required before the account password can be changed."""
    ttl = ttl_seconds or getattr(Config, "OTP_TTL_SECONDS", 300)
    minutes = max(1, round(ttl / 60))
    validity = f"OTP valid for {minutes} minute"
    if minutes > 1:
        validity += "s"
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        "<p>A request was made to <b>change your account password</b>. "
        "To confirm this action, enter the one-time password below.</p>"
        f"{_otp_box(otp, validity)}"
        "<p style='font-size:13px;color:#64748B;'>"
        "Never share this OTP with anyone. Our team will never ask for it.</p>"
        "<p>If you did not request this change, your account may be at "
        "risk - contact support immediately.</p>"
    )
    return service.send(
        to_email, "Password Change Verification OTP", body
    )


def send_password_reset_otp(to_email, otp, ttl_seconds=None):
    """OTP required to authorize a Forgot Password recovery request."""
    ttl = ttl_seconds or getattr(Config, "OTP_TTL_SECONDS", 300)
    minutes = max(1, round(ttl / 60))
    validity = f"OTP valid for {minutes} minute"
    if minutes > 1:
        validity += "s"
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        "<p>A request was made to <b>reset your account password</b>. "
        "Enter the six-digit one-time password below to verify your identity.</p>"
        f"{_otp_box(otp, validity)}"
        "<p style='font-size:13px;color:#64748B;'>"
        "Never share this OTP with anyone. Our team will never ask for it.</p>"
        "<p>If you did not request a password reset, you can safely ignore "
        "this email — your password will not be changed.</p>"
    )
    return service.send(
        to_email, "Password Reset Verification OTP", body
    )


def alert_password_reset(to_email, ip, timestamp=None, browser=None, os_name=None):
    """Security notification sent after a successful Forgot Password reset."""
    info = _info_rows([
        ("Event Type", "Password Reset Completed"),
        ("Time", timestamp or "N/A"),
        ("IP Address", ip or "Unknown"),
        ("Browser", browser or "Unknown"),
        ("Operating System", os_name or "Unknown"),
        ("Action Taken", "Password updated; all active sessions invalidated"),
    ])
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        "<p>Your <b>Smart Cloud</b> account password was <b>reset</b> using "
        "verified email OTP recovery. All previous sessions and pending "
        "authorizations have been invalidated.</p>"
        f"{info}"
        "<p style='font-size:13px;color:#64748B;'>"
        "If you did not perform this reset, contact your administrator immediately.</p>"
    )
    send_alert(
        to_email,
        "Password Reset Completed",
        body,
    )


def send_alert(to_email, subject, body):
    service.send_async(to_email, subject, body)


def notify_admin(subject, body):
    admin_email = getattr(Config, "ADMIN_EMAIL", "") or ""
    if admin_email:
        service.send_async(admin_email, subject, body)


# ------------------------------------------------------------
# SECURITY ALERTS
# ------------------------------------------------------------

def alert_new_login(to_email, ip, device, timestamp):
    """Generic login notification (kept for compatibility)."""
    info = _info_rows([
        ('Time', timestamp),
        ('IP', ip),
        ('Device', device),
    ])
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        f"<p>A new login to your account was detected.</p>"
        f"{info}"
        "<p style='font-size:13px;color:#64748B;'>"
        "If this was not you, change your password immediately.</p>"
    )
    send_alert(
        to_email,
        f"[{PROJECT_NAME}] New Login Detected",
        body,
    )


def alert_new_device(to_email, device, browser, os_name, ip, timestamp):
    """Sent when a login happens from a new device / IP."""
    info = _info_rows([
        ('Device', device),
        ('Browser', browser),
        ('Operating System', os_name),
        ('IP Address', ip),
        ('Time', timestamp),
    ])
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        f"<p>We detected a login to your account from a <b>new device</b>."
        f"</p>"
        f"{info}"
        "<p style='font-size:13px;color:#64748B;'>"
        "If this was not you, someone may have your password. Change your "
        "password immediately.</p>"
    )
    send_alert(
        to_email,
        "New Device Login",
        body,
    )


def alert_high_risk(to_email, ip, browser, os_name, location, timestamp, score):
    info = _info_rows([
        ('Time', timestamp),
        ('IP Address', ip),
        ('Browser', browser),
        ('Operating System', os_name),
        ('Location', location),
        ('Risk Score', f'{score} (High)'),
    ])
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        "<p>A <b>high-risk login attempt</b> was detected on your account "
        "and <b>blocked</b> by Risk Based Authentication.</p>"
        f"{info}"
        "<p>Your account has been locked and can be opened again only via "
        "OTP verification.</p>"
        "<p style='font-size:13px;color:#64748B;'>"
        "If this was not you, your credentials may be compromised - change "
        "your password immediately.</p>"
    )
    send_alert(
        to_email,
        "High Risk Login Attempt Detected",
        body,
    )
    notify_admin(
        "[ALERT] High Risk Login Attempt Detected",
        f"User  : {to_email}\nIP    : {ip}\nBrowser: {browser}\n"
        f"OS    : {os_name}\nRisk  : {score} (High)\n"
        "The login was blocked and the account locked.",
    )


def alert_high_risk_operation(to_email, operation, filename=None, score=0):
    """Sent when a sensitive operation is blocked for a HIGH risk account."""
    info = _info_rows([
        ('Operation', operation.title()),
        ('Filename', filename or '-'),
        ('Risk Score', f'{score} (High)'),
    ])
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        f"<p>A <b>high-risk {_html_escape(operation)} attempt</b> was "
        "detected on your account and <b>blocked</b> by Risk Based "
        "Authentication.</p>"
        f"{info}"
        "<p>Your account has been locked for security.</p>"
        "<p style='font-size:13px;color:#64748B;'>"
        "If this was not you, your credentials may be compromised - change "
        "your password immediately.</p>"
    )
    send_alert(
        to_email,
        "High Risk Operation Blocked",
        body,
    )
    notify_admin(
        "[ALERT] High Risk Operation Blocked",
        f"User      : {to_email}\nOperation: {operation}\n"
        f"Filename  : {filename or '-'}\nRisk      : {score} (High)\n"
        "The operation was blocked and the account locked.",
    )


def alert_risk_mfa(to_email, ip, device, score):
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        "<p>A login attempt was made from an unusual context with a risk "
        f"score of {score}.</p>"
        f"{_info_rows([('IP', ip), ('Device', device)])}"
        "<p>For your security, an OTP has been sent to complete login.</p>"
        "<p style='font-size:13px;color:#64748B;'>"
        "If this was not you, change your password immediately.</p>"
    )
    send_alert(
        to_email,
        f"[{PROJECT_NAME}] Unusual Login Detected - Verify with OTP",
        body,
    )


def alert_account_locked(
    to_email,
    attempts=0,
    locked_until=None,
    reason=None,
    risk_score=None,
    threshold=None,
    ip=None,
    device=None,
    browser=None,
    timestamp=None,
):
    if not _should_send_alert(f"lock:{to_email}:{reason or 'default'}", 60):
        return
    eff_threshold = threshold if threshold is not None else getattr(Config, "RISK_HIGH_THRESHOLD", 80)
    rows = [
        ("Account Email", to_email),
        ("Reason", reason or f"Account locked after {attempts} failed login attempts"),
    ]
    if risk_score is not None:
        rows.append(("Current Risk Score", f"{risk_score}"))
    rows.append(("Risk Threshold", f"{eff_threshold}"))
    if attempts:
        rows.append(("Failed Attempts", attempts))
    if locked_until:
        rows.append(("Locked Until", locked_until))
    if timestamp:
        rows.append(("Date & Time", timestamp))
    if ip:
        rows.append(("IP Address", ip))
    if browser or device:
        rows.append(("Device / Browser", f"{browser or 'Unknown'} | {device or 'Unknown'}"))
    info = _info_rows(rows)
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        "<p>Your <b>Smart Cloud</b> account has been <b>immediately locked</b> "
        "by our Zero Trust security policy.</p>"
        f"{info}"
        "<p><b>Recovery Instructions:</b> All active sessions and pending file "
        "operations have been invalidated. To recover access, request an email "
        "OTP from the login page (<i>Forgot password? Or account locked?</i>) "
        "or contact an authorized administrator.</p>"
        "<p style='font-size:13px;color:#64748B;'>"
        "If you did not trigger this activity, change your password immediately "
        "after recovering your account.</p>"
    )
    send_alert(
        to_email,
        "Account Locked - Security Alert",
        body,
    )
    notify_admin(
        "[ALERT] Account Locked",
        f"User      : {to_email}\n"
        f"Reason    : {reason or 'Brute-force / security policy'}\n"
        f"Risk Score: {risk_score if risk_score is not None else 'N/A'} "
        f"(Threshold: {eff_threshold})\n"
        f"IP        : {ip or 'Unknown'}\n"
        f"Time      : {timestamp or 'N/A'}",
    )


def alert_multiple_failed(to_email, attempts):
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        f"<p>We detected {attempts} failed login attempts on your account."
        f"</p>"
        "<p>If this was you, double check your password.</p>"
        "<p style='font-size:13px;color:#64748B;'>"
        "If it was not you, someone may be trying to access your account.</p>"
    )
    send_alert(
        to_email,
        f"[{PROJECT_NAME}] Multiple Failed Login Attempts",
        body,
    )


def alert_password_changed(to_email, ip, timestamp=None, browser=None, os_name=None):
    info = _info_rows([
        ('Time', timestamp),
        ('IP Address', ip),
        ('Browser', browser or 'Unknown'),
        ('Operating System', os_name or 'Unknown'),
    ])
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        "<p>Your account password was <b>changed successfully</b>. "
        "All active sessions were logged out for your security.</p>"
        f"{info}"
        "<p style='font-size:13px;color:#64748B;'>"
        "If you did not do this, reset your password immediately.</p>"
    )
    send_alert(
        to_email,
        "Password Changed Successfully",
        body,
    )


# ------------------------------------------------------------
# FILE ACTIVITY ALERTS
# ------------------------------------------------------------

def alert_file_uploaded(to_email, filename, fragments, timestamp=None):
    info = _info_rows([
        ('Filename', filename),
        ('Upload Time', timestamp),
        ('Encryption', 'AES-256-GCM (unique key)'),
        ('Fragments', fragments),
        ('Integrity', 'SHA-256 stored'),
    ])
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        f"<p>Your file <b>{_html_escape(filename)}</b> was uploaded "
        f"securely.</p>"
        f"{info}"
        "<p style='font-size:13px;color:#64748B;'>"
        "The file was encrypted, fragmented and verified before upload.</p>"
    )
    send_alert(
        to_email,
        "File Uploaded Successfully",
        body,
    )


def alert_file_downloaded(to_email, filename, timestamp=None):
    info = _info_rows([
        ('Filename', filename),
        ('Download Time', timestamp),
    ])
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        f"<p>Your file <b>{_html_escape(filename)}</b> was downloaded.</p>"
        f"{info}"
        "<p style='font-size:13px;color:#64748B;'>"
        "SHA-256 integrity was verified before decryption.</p>"
    )
    send_alert(
        to_email,
        "File Downloaded",
        body,
    )


def alert_tampering(to_email, filename, reason):
    info = _info_rows([
        ('Filename', filename),
        ('Reason', reason),
    ])
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        f"<p>A <b>file integrity alert</b> was raised for your file "
        f"<b>{_html_escape(filename)}</b>.</p>"
        f"{info}"
        "<p>The download was <b>blocked</b> because the data may have "
        "been tampered with. The event has been recorded in the audit log."
        "</p>"
        "<p style='font-size:13px;color:#64748B;'>"
        "Contact your administrator if you believe this is an error.</p>"
    )
    send_alert(
        to_email,
        "File Integrity Alert",
        body,
    )
    notify_admin(
        "[ALERT] File Tampering Detected",
        f"File  : {filename}\nReason: {reason}\nOwner : {to_email}\n"
        "The download was blocked and the event was logged.",
    )


def send_file_deleted(to_email, filename, timestamp=None):
    """Confirmation email sent after a file is permanently deleted."""
    info = _info_rows([
        ('Filename', filename),
        ('Deletion Time', timestamp),
    ])
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        f"<p>Your file <b>{_html_escape(filename)}</b> was "
        f"<b>permanently deleted</b> from cloud storage.</p>"
        f"{info}"
        "<p>Encrypted fragments were removed from storage and the file "
        "record was removed from your account.</p>"
        "<p style='font-size:13px;color:#64748B;'>"
        "If you did not do this, your account may be at risk - change "
        "your password immediately.</p>"
    )
    send_alert(
        to_email,
        "File Deleted Successfully",
        body,
    )


# ------------------------------------------------------------
# REPEATED ATTEMPT ALERTS (step-up operations)
# ------------------------------------------------------------

def alert_repeated_download_attempts(to_email):
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        "<p>Multiple download attempts have been made on your account in "
        "a short period of time.</p>"
        "<p>If this was you, a fresh OTP was sent to complete the download.</p>"
        "<p style='font-size:13px;color:#64748B;'>"
        "If it was not you, someone may be trying to access your files. "
        "Change your password immediately.</p>"
    )
    send_alert(
        to_email,
        "Repeated Download Attempts Detected",
        body,
    )
    notify_admin(
        "[ALERT] Repeated Download Attempts",
        f"User : {to_email}\n"
        "Multiple download attempts were detected on this account.",
    )


def alert_repeated_delete_attempts(to_email, filename):
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        f"<p>Multiple <b>deletion attempts</b> were detected for the file "
        f"<b>{_html_escape(filename)}</b>.</p>"
        "<p>Deletion is irreversible. The file has <b>not</b> been deleted "
        "until the OTP is verified successfully.</p>"
        "<p style='font-size:13px;color:#64748B;'>"
        "If it was not you, someone may be trying to delete your files. "
        "Change your password immediately.</p>"
    )
    send_alert(
        to_email,
        "Repeated Delete Attempts Detected",
        body,
    )
    notify_admin(
        "[ALERT] Repeated Delete Attempts",
        f"User : {to_email}\nFile : {filename}\n"
        "Multiple deletion attempts were detected on this account.",
    )


def alert_repeated_password_change_attempts(to_email):
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        "<p>Multiple <b>password change</b> requests were detected on your "
        "account in a short period of time.</p>"
        "<p>Your password has <b>not</b> been changed until the OTP is "
        "verified successfully.</p>"
        "<p style='font-size:13px;color:#64748B;'>"
        "If it was not you, someone may be trying to take over your "
        "account. Contact support immediately.</p>"
    )
    send_alert(
        to_email,
        "Repeated Password Change Attempts Detected",
        body,
    )
    notify_admin(
        "[ALERT] Repeated Password Change Attempts",
        f"User : {to_email}\n"
        "Multiple password change requests were detected on this account.",
    )


def alert_multiple_otp_failures(to_email, operation):
    if not _should_send_alert(f"otpfail:{to_email}:{operation}"):
        return
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        f"<p>Multiple invalid OTP attempts were made for the "
        f"<b>{_html_escape(operation)}</b> operation on your account.</p>"
        "<p>Further attempts have been restricted temporarily for your "
        "protection.</p>"
        "<p style='font-size:13px;color:#64748B;'>"
        "If it was not you, someone may be trying to access your account. "
        "Change your password immediately.</p>"
    )
    send_alert(
        to_email,
        "Multiple Invalid OTP Attempts",
        body,
    )
    notify_admin(
        "[ALERT] Multiple Invalid OTP Attempts",
        f"User : {to_email}\nOperation : {operation}\n"
        "Multiple invalid OTP submissions were detected.",
    )


# ------------------------------------------------------------
# ADDITIONAL ZERO TRUST SECURITY ALERTS
# ------------------------------------------------------------

def alert_registration_verified(to_email, ip=None, timestamp=None):
    info = _info_rows([
        ("Account Email", to_email),
        ("Time", timestamp or "N/A"),
        ("IP Address", ip or "Unknown"),
        ("Status", "Email Verified - Account Active"),
    ])
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        "<p>Your email address has been <b>verified</b> and your Smart Cloud "
        "account is now active with Zero Trust protection enabled.</p>"
        f"{info}"
        "<p style='font-size:13px;color:#64748B;'>"
        "Recommended action: Store sensitive files securely and never share "
        "your password or one-time passwords.</p>"
    )
    send_alert(to_email, "Welcome to Smart Cloud - Email Verified", body)


def alert_risk_threshold_reached(
    to_email,
    risk_score,
    threshold,
    reason,
    ip=None,
    device=None,
    browser=None,
    timestamp=None,
):
    if not _should_send_alert(f"risk_thresh:{to_email}", 60):
        return
    info = _info_rows([
        ("Event Type", "Risk Score Threshold Reached"),
        ("User Email", to_email),
        ("Risk Score", f"{risk_score} (Threshold: {threshold})"),
        ("Reason", reason),
        ("Date & Time", timestamp or "N/A"),
        ("IP Address", ip or "Unknown"),
        ("Device / Browser", f"{browser or 'Unknown'} | {device or 'Unknown'}"),
        ("Action Taken", "Account locked, active sessions & OTPs invalidated"),
        ("Recommended Action", "Complete email OTP recovery or contact admin"),
    ])
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        "<p>Your account's risk score has <b>reached or exceeded</b> the "
        f"configured High Risk threshold ({_html_escape(threshold)}).</p>"
        f"{info}"
    )
    send_alert(to_email, "High Risk Threshold Reached - Account Locked", body)


def alert_account_recovered(
    to_email,
    method="Email OTP Recovery",
    risk_score=None,
    ip=None,
    browser=None,
    timestamp=None,
):
    info = _info_rows([
        ("Event Type", "Account Recovered"),
        ("User Email", to_email),
        ("Recovery Method", method),
        ("Current Risk Score", f"{risk_score}" if risk_score is not None else "N/A"),
        ("Date & Time", timestamp or "N/A"),
        ("IP Address", ip or "Unknown"),
        ("Browser", browser or "Unknown"),
        ("Action Taken", "Account unlocked; prior sessions remain invalidated"),
        ("Recommended Action", "Review recent audit logs and change password if unsure"),
    ])
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        "<p>Your <b>Smart Cloud</b> account has been <b>successfully recovered</b>. "
        "Any previously invalidated sessions remain signed out.</p>"
        f"{info}"
    )
    send_alert(to_email, "Account Recovered Successfully", body)


def alert_rate_limit_exceeded(to_email, ip, endpoint, timestamp=None, risk_score=None):
    key = f"ratelimit:{to_email or ip}:{endpoint}"
    if not _should_send_alert(key):
        return
    rows = [
        ("Event Type", "IP Rate Limit Violation"),
        ("User Email", to_email or "Unauthenticated"),
        ("Endpoint", endpoint),
        ("IP Address", ip or "Unknown"),
        ("Date & Time", timestamp or "N/A"),
        ("Action Taken", "Request blocked (HTTP 429)"),
        ("Recommended Action", "Slow down requests or review suspicious activity"),
    ]
    if risk_score is not None:
        rows.append(("Risk Score", f"{risk_score}"))
    if to_email:
        body = (
            f"<p>Hi {_html_escape(to_email)},</p>"
            "<p>Excessive requests were detected and blocked by rate limiting.</p>"
            f"{_info_rows(rows)}"
        )
        send_alert(to_email, "Rate Limit Exceeded - Security Notice", body)
    notify_admin(
        "[ALERT] IP Rate Limit Violation",
        f"User    : {to_email or 'Unauthenticated'}\n"
        f"IP      : {ip or 'Unknown'}\n"
        f"Endpoint: {endpoint}\n"
        f"Time    : {timestamp or 'N/A'}",
    )


def alert_unauthorized_file_access(
    to_email,
    filename,
    operation,
    ip=None,
    timestamp=None,
    risk_score=None,
    owner_email=None,
):
    if not _should_send_alert(f"unauth:{to_email}:{filename}:{operation}", 60):
        return
    info = _info_rows([
        ("Event Type", "Unauthorized File Access Attempt"),
        ("User Email", to_email),
        ("File Name", filename or "-"),
        ("Operation", operation),
        ("IP Address", ip or "Unknown"),
        ("Date & Time", timestamp or "N/A"),
        ("Risk Score", f"{risk_score}" if risk_score is not None else "N/A"),
        ("Action Taken", "Access denied (HTTP 403) and logged"),
        ("Recommended Action", "Review your account activity and contact admin if unexpected"),
    ])
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        "<p>An <b>unauthorized file access attempt</b> was blocked on your account.</p>"
        f"{info}"
    )
    send_alert(to_email, "Unauthorized File Access Blocked", body)
    if owner_email and owner_email != to_email:
        owner_body = (
            f"<p>Hi {_html_escape(owner_email)},</p>"
            f"<p>An unauthorized user attempted to <b>{_html_escape(operation)}</b> "
            f"your protected file <b>{_html_escape(filename)}</b>. The request was blocked.</p>"
            f"{_info_rows([('Time', timestamp or 'N/A'), ('IP Address', ip or 'Unknown'), ('Action Taken', 'Blocked (HTTP 403)')])}"
        )
        send_alert(owner_email, "Protected File Access Attempt Blocked", owner_body)
    notify_admin(
        "[ALERT] Unauthorized File Access Attempt",
        f"Actor   : {to_email}\nOwner   : {owner_email or 'Unknown'}\n"
        f"File    : {filename}\nOp      : {operation}\n"
        f"IP      : {ip or 'Unknown'}\nRisk    : {risk_score}",
    )


def _send_admin_user_notice(to_email, subject, body, dedup_key):
    """Sends an administrator-triggered security email synchronously so
    delivery failures are accurately detected and audited without reversing
    the committed security restriction.
    """
    if not _should_send_alert(dedup_key, cooldown_seconds=5):
        return True
    return bool(service.send(to_email, subject, body))


def alert_permissions_changed(
    to_email,
    admin_email,
    old_profile_label,
    new_profile_label,
    ip=None,
    timestamp=None,
):
    info = _info_rows([
        ("Security Event", "File Access Permissions Changed"),
        ("Account Email", to_email),
        ("Date & Time (IST)", timestamp or "N/A"),
        ("Action Performed", "Administrator updated file access permissions"),
        ("Previous Permissions", old_profile_label),
        ("Updated Permissions", new_profile_label),
        ("Updated Account Status", "Active"),
        ("Reason", "Administrative access policy update"),
        ("Recommended Next Steps", "Review your allowed operations or contact your administrator"),
    ])
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        "<p>An authorized administrator has updated your cloud file access permissions.</p>"
        f"{info}"
    )
    return _send_admin_user_notice(
        to_email,
        "Account File Permissions Updated",
        body,
        f"adm_perm:{to_email}:{old_profile_label}:{new_profile_label}",
    )


def alert_admin_account_suspended(to_email, reason=None, timestamp=None, event_id=None):
    """Security email sent when an administrator suspends an account."""
    clean_reason = (reason or "Administrative suspension")[:160]
    info = _info_rows([
        ("Security Event", "Account Suspended"),
        ("Account Email", to_email),
        ("Date & Time (IST)", timestamp or "N/A"),
        ("Action Performed", "Account suspended and active sessions terminated"),
        ("Updated Account Status", "Suspended"),
        ("Reason", clean_reason),
        ("Recommended Next Steps", "Contact your administrator to request account reactivation"),
    ])
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        "<p>Your Smart Cloud account has been suspended by an authorized administrator. "
        "All active sessions have been terminated. Your stored files remain protected. "
        "Please contact your administrator to request account reactivation.</p>"
        f"{info}"
    )
    return _send_admin_user_notice(
        to_email,
        "Account Suspended - Security Notice",
        body,
        f"adm_suspend:{to_email}:{event_id or timestamp or ''}",
    )


def alert_admin_account_activated(to_email, timestamp=None, event_id=None):
    """Security email sent when an administrator reactivates a suspended account."""
    info = _info_rows([
        ("Security Event", "Account Reactivated"),
        ("Account Email", to_email),
        ("Date & Time (IST)", timestamp or "N/A"),
        ("Action Performed", "Administrator restored account access"),
        ("Updated Account Status", "Active"),
        ("Reason", "Administrator reactivation approval"),
        ("Recommended Next Steps", "Sign in with your credentials; previous sessions remain invalidated"),
    ])
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        "<p>Your Smart Cloud account has been <b>reactivated</b> by an authorized administrator. "
        "For your security, previously invalidated sessions remain signed out and a fresh login is required.</p>"
        f"{info}"
    )
    return _send_admin_user_notice(
        to_email,
        "Account Reactivated - Security Notice",
        body,
        f"adm_activate:{to_email}:{event_id or timestamp or ''}",
    )


def alert_admin_account_unlocked(to_email, timestamp=None):
    """Security email sent when an administrator unlocks a locked account."""
    info = _info_rows([
        ("Security Event", "Account Unlocked"),
        ("Account Email", to_email),
        ("Date & Time (IST)", timestamp or "N/A"),
        ("Action Performed", "Administrator cleared account lock"),
        ("Updated Account Status", "Active (Unlocked)"),
        ("Reason", "Administrator lock review"),
        ("Recommended Next Steps", "Sign in securely and review your recent audit activity"),
    ])
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        "<p>An authorized administrator has <b>unlocked</b> your Smart Cloud account. "
        "A fresh login is required to access your files.</p>"
        f"{info}"
    )
    return _send_admin_user_notice(
        to_email,
        "Account Unlocked - Security Notice",
        body,
        f"adm_unlock:{to_email}",
    )


def alert_admin_role_changed(to_email, old_role, new_role, timestamp=None):
    """Security email sent when an administrator changes a user's role."""
    info = _info_rows([
        ("Security Event", "Account Role Changed"),
        ("Account Email", to_email),
        ("Date & Time (IST)", timestamp or "N/A"),
        ("Action Performed", "Administrator updated account role"),
        ("Previous Role", str(old_role).title()),
        ("Updated Role", str(new_role).title()),
        ("Updated Account Status", "Active"),
        ("Reason", "Role-Based Access Control update"),
        ("Recommended Next Steps", "Sign in again; active sessions were invalidated for security"),
    ])
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        "<p>An authorized administrator has updated your account role. "
        "All existing sessions were invalidated to enforce the new role immediately.</p>"
        f"{info}"
    )
    return _send_admin_user_notice(
        to_email,
        "Account Role Updated - Security Notice",
        body,
        f"adm_role:{to_email}:{old_role}:{new_role}",
    )


def alert_admin_sessions_revoked(to_email, timestamp=None):
    """Security email sent when an administrator revokes all active sessions."""
    info = _info_rows([
        ("Security Event", "Active Sessions Revoked"),
        ("Account Email", to_email),
        ("Date & Time (IST)", timestamp or "N/A"),
        ("Action Performed", "Administrator invalidated all active sessions and pending OTPs"),
        ("Updated Account Status", "Active (Re-authentication required)"),
        ("Reason", "Administrative session termination"),
        ("Recommended Next Steps", "Sign in again and verify your recent audit logs"),
    ])
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        "<p>All active sessions and pending authorizations for your Smart Cloud account "
        "have been <b>revoked</b> by an authorized administrator.</p>"
        f"{info}"
    )
    return _send_admin_user_notice(
        to_email,
        "Active Sessions Revoked - Security Notice",
        body,
        f"adm_revoke:{to_email}",
    )


def alert_admin_risk_reset(to_email, old_score, timestamp=None):
    """Security email sent when an administrator resets a user's risk score."""
    info = _info_rows([
        ("Security Event", "Risk Score Reset"),
        ("Account Email", to_email),
        ("Date & Time (IST)", timestamp or "N/A"),
        ("Action Performed", f"Risk score reset from {old_score} to 0"),
        ("Updated Account Status", "Active"),
        ("Reason", "Verified after administrator security review"),
        ("Recommended Next Steps", "Continue following Zero Trust security practices"),
    ])
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        "<p>An authorized administrator has reviewed your account security status and "
        "reset your risk score to <b>0 (Low Risk)</b>.</p>"
        f"{info}"
    )
    return _send_admin_user_notice(
        to_email,
        "Account Risk Score Reset - Security Notice",
        body,
        f"adm_risk_reset:{to_email}",
    )


def alert_bulk_file_access(
    to_email,
    file_count,
    window_seconds,
    filename=None,
    ip=None,
    timestamp=None,
    risk_score=None,
):
    if not _should_send_alert(f"bulk:{to_email}", 60):
        return
    info = _info_rows([
        ("Event Type", "Suspicious Bulk File Access Detected"),
        ("User Email", to_email),
        ("Distinct Files Accessed", f"{file_count} within {window_seconds} seconds"),
        ("Triggered On File", filename or "-"),
        ("IP Address", ip or "Unknown"),
        ("Date & Time", timestamp or "N/A"),
        ("Risk Score", f"{risk_score}" if risk_score is not None else "N/A"),
        ("Action Taken", "Further downloads blocked and risk score increased"),
        ("Recommended Action", "Verify this activity was authorized or change your password"),
    ])
    body = (
        f"<p>Hi {_html_escape(to_email)},</p>"
        "<p><b>Suspicious bulk file retrieval</b> was detected on your account "
        "and blocked by Zero Trust security controls.</p>"
        f"{info}"
    )
    send_alert(to_email, "Suspicious Bulk File Access Detected", body)
    notify_admin(
        "[ALERT] Suspicious Bulk File Access",
        f"User  : {to_email}\nFiles : {file_count} in {window_seconds}s\n"
        f"File  : {filename or '-'}\nIP    : {ip or 'Unknown'}\nRisk  : {risk_score}",
    )
