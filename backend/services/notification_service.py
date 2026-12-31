"""In-app and optional SMTP notification service."""

import logging
import smtplib
import ssl
import sys
from email.message import EmailMessage
from typing import Optional

import requests

from backend.extensions import db
from backend.models.planning import Notification
from backend.services.config_service import get_smtp_config
from backend.utils.helpers import mask_email

logger = logging.getLogger(__name__)


def send_smtp_email(to_email: str, subject: str, body: str) -> bool:
    """Send an email via Resend HTTPS API (preferred) or local SMTP STARTTLS; returns True on success."""
    try:
        smtp_cfg = get_smtp_config()
    except RuntimeError:
        return False

    if not to_email:
        return False

    # Prefer Resend HTTPS API (port 443 — works on Render Free Tier)
    if smtp_cfg.get("resend_api_key"):
        raw_from = (smtp_cfg.get("email_from") or "").strip()
        bare_addr = raw_from.split("<", 1)[1].split(">", 1)[0].strip() if ("<" in raw_from and ">" in raw_from) else raw_from
        domain = bare_addr.split("@", 1)[-1].lower() if "@" in bare_addr else ""
        if not domain or domain in ("gmail.com", "googlemail.com", "yahoo.com", "outlook.com", "hotmail.com") or domain.endswith(".local"):
            from_header = "Agentic AI Event Planner <onboarding@resend.dev>"
        elif "<" in raw_from and ">" in raw_from:
            from_header = raw_from
        else:
            from_header = f"Agentic AI Event Planner <{bare_addr}>"
        try:
            resp = requests.post(
                "https://api.resend.com/emails",
                headers={
                    "Authorization": f"Bearer {smtp_cfg['resend_api_key']}",
                    "Content-Type": "application/json",
                },
                json={
                    "from": from_header,
                    "to": [to_email],
                    "subject": subject,
                    "text": body,
                },
                timeout=15,
            )
            return resp.status_code in (200, 201, 202)
        except Exception as exc:
            logger.warning("[RESEND NOTIFICATION ERROR] exception=%s", type(exc).__name__)
            return False

    host = smtp_cfg["host"]
    port = smtp_cfg["port"]
    username = smtp_cfg["username"]
    password = smtp_cfg["password"]
    from_email = smtp_cfg["from_email"] or username
    use_tls = smtp_cfg["use_tls"]

    if not host or not from_email:
        return False

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = from_email
    msg["To"] = to_email
    msg.set_content(body)

    ssl_context = ssl.create_default_context()
    try:
        with smtplib.SMTP(host, port, timeout=10) as server:
            server.ehlo()
            if use_tls or port == 587:
                try:
                    server.starttls(context=ssl_context)
                except TypeError:
                    server.starttls()
                server.ehlo()
            if username and password:
                server.login(username, password)
            server.send_message(msg)
        return True
    except Exception as exc:
        safe_err = str(exc).replace(password, "[REDACTED]") if password else str(exc)
        err_line = (
            f"[SMTP NOTIFICATION ERROR] exception={type(exc).__name__} host={host} port={port} "
            f"user={mask_email(username) if username else '(unset)'} detail={safe_err[:240]}"
        )
        logger.warning(err_line)
        print(err_line, file=sys.stderr, flush=True)
        return False


def create_notification(
    user_id: int,
    title: str,
    message: str,
    category: str = "info",
    event_id: Optional[int] = None,
    user_email: Optional[str] = None,
    send_email: bool = False,
) -> Notification:
    """Persist an in-app notification without creating duplicates for the same event/message."""
    existing = Notification.query.filter_by(
        user_id=user_id,
        event_id=event_id,
        title=title,
        message=message,
    ).first()
    if existing:
        existing.is_read = False
        existing.category = category
        db.session.commit()
        return existing

    email_sent = False
    if send_email and user_email:
        email_sent = send_smtp_email(user_email, f"[Agentic AI Event Planner] {title}", message)

    notif = Notification(
        user_id=user_id,
        event_id=event_id,
        title=title,
        message=message,
        category=category,
        is_read=False,
        email_sent=email_sent,
    )
    db.session.add(notif)
    db.session.commit()
    return notif
