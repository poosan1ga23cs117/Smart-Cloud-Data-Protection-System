"""Display-only IST conversion for naive-UTC datetime objects."""

from datetime import timedelta, timezone

try:
    from zoneinfo import ZoneInfo
    _IST = ZoneInfo("Asia/Kolkata")
except Exception:
    _IST = timezone(timedelta(hours=5, minutes=30), name="IST")



def to_ist(dt):
    """Convert a naive-UTC datetime to IST for display only.

    - None → empty string (no crash in templates)
    - Already tz-aware (UTC) → convert directly
    - Naive (all existing rows) → assume UTC, then convert
    """
    if dt is None:
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(_IST).strftime("%Y-%m-%d %H:%M:%S.%f IST")


def to_ist_date(dt):
    """Display-only IST date (YYYY-MM-DD)."""
    if dt is None:
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(_IST).strftime("%Y-%m-%d")


def to_ist_time(dt):
    """Display-only IST time without fractional seconds (HH:MM:SS IST)."""
    if dt is None:
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(_IST).strftime("%H:%M:%S IST")


def to_ist_clean(dt):
    """Display-only IST datetime without fractional seconds (YYYY-MM-DD HH:MM:SS IST)."""
    if dt is None:
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(_IST).strftime("%Y-%m-%d %H:%M:%S IST")


def mask_email(email):
    """Partially masks an email address for UI privacy (e.g. ka***@gmail.com)."""
    if not email or "@" not in str(email):
        return str(email or "")
    local, domain = str(email).split("@", 1)
    if len(local) <= 1:
        masked_local = "*"
    elif len(local) == 2:
        masked_local = local[0] + "*"
    else:
        masked_local = local[:2] + "*" * min(4, len(local) - 2)
    return f"{masked_local}@{domain}"
