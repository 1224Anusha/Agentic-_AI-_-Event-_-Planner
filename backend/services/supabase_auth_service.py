"""Real Supabase Email OTP, Mobile SMS OTP (Twilio), Direct SMTP OTP, Profile Sync, and Security Service."""

from email.message import EmailMessage
import hashlib
import hmac
import logging
import os
import secrets
import smtplib
import socket
import ssl
import sys
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

import requests
from flask import current_app

from backend.extensions import db
from backend.models.user import AuthAuditLog, OtpChallenge, User
from backend.services.config_service import get_provider_readiness, get_safe_smtp_diagnostics, get_smtp_config
from backend.utils.helpers import mask_email, mask_phone

logger = logging.getLogger(__name__)
_REAL_SMTP_CLASS = smtplib.SMTP


class _IPv4FirstSMTP(smtplib.SMTP):
    """smtplib.SMTP subclass that connects via IPv4 quickly (bounded timeout) to avoid IPv6 Errno 101 and Gunicorn 30s kills."""

    def _get_socket(self, host, port, timeout):
        if timeout is not None and not timeout:
            raise ValueError("Non-blocking socket (timeout=0) is not supported")
        connect_timeout = min(float(timeout), 8.0) if timeout is not None else 8.0
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
        if not infos:
            return super()._get_socket(host, port, connect_timeout)
        last_err: Optional[OSError] = None
        # Try at most the first 2 IPv4 endpoints with a short per-attempt timeout so total time stays well below Gunicorn's 30s limit
        per_try = max(3.0, connect_timeout / min(len(infos), 2))
        for family, socktype, proto, _, sockaddr in infos[:2]:
            sock = None
            try:
                sock = socket.socket(family, socktype, proto)
                sock.settimeout(per_try)
                sock.connect(sockaddr)
                sock.settimeout(timeout)
                return sock
            except OSError as exc:
                last_err = exc
                if sock is not None:
                    sock.close()
        raise last_err or TimeoutError(f"Timed out connecting to {host}:{port}")


def _redact_secrets(text: str, secrets_to_redact: Optional[List[str]] = None) -> str:
    """Remove any accidental secret values (passwords, OTPs, API keys) before writing to Render logs."""
    safe = str(text or "")
    for secret in secrets_to_redact or []:
        if secret and len(secret) >= 4:
            safe = safe.replace(secret, "[REDACTED]")
    return safe[:360]


def _decode_smtp_error(exc: Exception, secrets_to_redact: Optional[List[str]] = None) -> str:
    """Extract a safe, human-readable message from smtplib exceptions without leaking secrets."""
    raw = getattr(exc, "smtp_error", None)
    if isinstance(raw, bytes):
        text = raw.decode("utf-8", errors="replace")
    elif raw is not None:
        text = str(raw)
    else:
        text = str(exc)
    return _redact_secrets(" ".join(text.split()), secrets_to_redact)


def _log_render_smtp(level: str, message: str) -> None:
    """Emit structured, secret-free SMTP logs to both Python logger and flushed stdout/stderr for Render Logs."""
    if level == "error":
        logger.error(message)
        print(message, file=sys.stderr, flush=True)
    elif level == "warning":
        logger.warning(message)
        print(message, file=sys.stderr, flush=True)
    else:
        logger.info(message)
        print(message, file=sys.stdout, flush=True)


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class AuthServiceError(Exception):
    def __init__(self, message: str, status_code: int = 400, extra: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.extra = extra or {}


class ProviderNotConfiguredError(AuthServiceError):
    def __init__(self, message: str, missing_services: Optional[List[str]] = None):
        super().__init__(
            message,
            status_code=503,
            extra={
                "provider_configured": False,
                "missing_services": missing_services or [],
                "setup_command": "python scripts/setup_credentials.py",
            },
        )


def log_auth_audit(
    action: str,
    status: str,
    channel: str = "",
    target: str = "",
    user_id: Optional[int] = None,
    ip_address: str = "",
    detail: str = "",
) -> None:
    """Persist security audit record with masked target (never logs OTPs or secrets)."""
    masked = ""
    if target:
        masked = mask_email(target) if "@" in target else mask_phone(target)
    entry = AuthAuditLog(
        user_id=user_id,
        action=action,
        channel=channel,
        target_masked=masked,
        ip_address=(ip_address or "")[:64],
        status=status[:40],
        detail=(detail or "")[:255],
    )
    db.session.add(entry)
    db.session.commit()


class SupabaseAuthService:
    """Client for Supabase GoTrue Auth + PostgREST profile sync + Twilio delivery verification."""

    TIMEOUT_SECONDS = 12

    def _base_url(self) -> str:
        return str(current_app.config.get("SUPABASE_URL", "")).rstrip("/")

    def _anon_headers(self) -> Dict[str, str]:
        anon = str(current_app.config.get("SUPABASE_ANON_KEY", ""))
        return {
            "apikey": anon,
            "Authorization": f"Bearer {anon}",
            "Content-Type": "application/json",
        }

    def _admin_headers(self) -> Dict[str, str]:
        srv = str(current_app.config.get("SUPABASE_SERVICE_ROLE_KEY", ""))
        return {
            "apikey": srv,
            "Authorization": f"Bearer {srv}",
            "Content-Type": "application/json",
        }

    def ensure_email_provider_ready(self) -> None:
        readiness = get_provider_readiness()
        missing = []
        if not readiness["supabase_auth_configured"]:
            missing.append("Supabase Auth (SUPABASE_URL, SUPABASE_ANON_KEY)")
        if not readiness["smtp_configured"]:
            missing.append("SMTP Email Provider (SMTP_HOST, SMTP_USERNAME, SMTP_PASSWORD)")
        if missing:
            raise ProviderNotConfiguredError(
                "Real Email OTP provider is not configured on this server. Configure: " + ", ".join(missing) + ".",
                missing_services=missing,
            )

    def ensure_sms_provider_ready(self) -> None:
        readiness = get_provider_readiness()
        missing = []
        if not readiness["supabase_auth_configured"]:
            missing.append("Supabase Auth (SUPABASE_URL, SUPABASE_ANON_KEY)")
        if not readiness["twilio_configured"]:
            missing.append("Twilio SMS Provider (TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM_NUMBER)")
        if missing:
            raise ProviderNotConfiguredError(
                "Real Mobile SMS OTP provider is not configured on this server. Configure: " + ", ".join(missing) + ".",
                missing_services=missing,
            )

    def check_send_rate_limit(self, channel: str, target: str, purpose: str, ip_address: str) -> None:
        now = utcnow()
        cooldown_sec = int(current_app.config.get("OTP_RESEND_COOLDOWN_SECONDS", 60))
        hourly_limit = int(current_app.config.get("OTP_RATE_LIMIT_PER_HOUR", 10))

        # 1. Active cooldown / duplicate request protection
        latest = (
            OtpChallenge.query.filter_by(channel=channel, target=target, purpose=purpose)
            .order_by(OtpChallenge.created_at.desc())
            .first()
        )
        if latest and latest.status == "Active" and now < latest.resend_available_at:
            retry_after = max(1, int((latest.resend_available_at - now).total_seconds()))
            raise AuthServiceError(
                f"Please wait {retry_after}s before requesting another {channel.upper()} verification code.",
                status_code=429,
                extra={"retry_after_seconds": retry_after},
            )

        # 2. Per-target & per-IP hourly abuse cap
        one_hour_ago = now - timedelta(hours=1)
        target_count = OtpChallenge.query.filter(
            OtpChallenge.channel == channel,
            OtpChallenge.target == target,
            OtpChallenge.created_at >= one_hour_ago,
        ).count()
        if target_count >= hourly_limit:
            raise AuthServiceError(
                f"Hourly {channel.upper()} OTP request limit reached. Please try again later.",
                status_code=429,
                extra={"retry_after_seconds": max(cooldown_sec, 300)},
            )

        if ip_address:
            ip_count = OtpChallenge.query.filter(
                OtpChallenge.ip_address == ip_address,
                OtpChallenge.created_at >= one_hour_ago,
            ).count()
            if ip_count >= hourly_limit * 2:
                raise AuthServiceError(
                    "Too many verification requests from this network address. Please try again later.",
                    status_code=429,
                    extra={"retry_after_seconds": max(cooldown_sec, 300)},
                )

    def _supersede_active_challenges(self, channel: str, target: str, purpose: str) -> None:
        OtpChallenge.query.filter_by(
            channel=channel, target=target, purpose=purpose, status="Active"
        ).update({"status": "Superseded"})
        db.session.commit()

    def _create_challenge(
        self,
        user_id: Optional[int],
        channel: str,
        target: str,
        purpose: str,
        provider_status: str,
        provider_ref: str,
        ip_address: str,
    ) -> OtpChallenge:
        now = utcnow()
        expiry_sec = int(current_app.config.get("OTP_EXPIRY_SECONDS") or 300)
        cooldown_sec = int(current_app.config.get("OTP_RESEND_COOLDOWN_SECONDS") or 60)
        max_attempts = int(current_app.config.get("OTP_MAX_ATTEMPTS") or 5)

        self._supersede_active_challenges(channel, target, purpose)
        ch = OtpChallenge(
            challenge_uid=uuid.uuid4().hex,
            user_id=user_id,
            channel=channel,
            purpose=purpose,
            target=target,
            provider="supabase_twilio" if channel == "sms" else "supabase_smtp",
            provider_status=provider_status,
            provider_ref=provider_ref[:160],
            attempts_used=0,
            max_attempts=max_attempts,
            status="Active",
            ip_address=(ip_address or "")[:64],
            resend_available_at=now + timedelta(seconds=cooldown_sec),
            expires_at=now + timedelta(seconds=expiry_sec),
        )
        db.session.add(ch)
        db.session.commit()
        return ch

    def send_email_otp(
        self,
        email: str,
        purpose: str = "registration",
        user_id: Optional[int] = None,
        metadata: Optional[Dict[str, Any]] = None,
        ip_address: str = "",
        create_user: bool = True,
    ) -> OtpChallenge:
        self.ensure_email_provider_ready()
        self.check_send_rate_limit("email", email, purpose, ip_address)

        url = f"{self._base_url()}/auth/v1/otp"
        payload: Dict[str, Any] = {
            "email": email,
            "create_user": bool(create_user),
            "data": metadata or {"app_name": "Agentic AI Event Planner"},
        }
        try:
            resp = requests.post(
                url,
                headers=self._anon_headers(),
                json=payload,
                timeout=self.TIMEOUT_SECONDS,
            )
        except requests.RequestException as exc:
            log_auth_audit("email_otp_send", "provider_error", "email", email, user_id, ip_address, str(exc))
            raise AuthServiceError(
                "Could not reach Supabase Email OTP service. Verify SUPABASE_URL and network access.",
                status_code=502,
            )

        if resp.status_code not in (200, 201):
            err_msg = self._extract_error(resp, "Email OTP delivery rejected by provider.")
            log_auth_audit("email_otp_send", "failed", "email", email, user_id, ip_address, err_msg)
            status = 429 if resp.status_code == 429 else 502
            raise AuthServiceError(err_msg, status_code=status)

        body = resp.json() if resp.content else {}
        provider_ref = str(body.get("message_id") or resp.headers.get("x-request-id") or "")
        ch = self._create_challenge(
            user_id=user_id,
            channel="email",
            target=email,
            purpose=purpose,
            provider_status="accepted_by_provider",
            provider_ref=provider_ref,
            ip_address=ip_address,
        )
        log_auth_audit(
            "email_otp_send",
            "accepted",
            "email",
            email,
            user_id,
            ip_address,
            f"Supabase accepted Email OTP challenge {ch.challenge_uid}",
        )
        return ch

    def _find_supabase_uid(self, email: str = "", phone_e164: str = "") -> Optional[str]:
        """Lookup existing Supabase Auth user UID by email or phone when Admin create returns 422."""
        try:
            r = requests.get(
                f"{self._base_url()}/auth/v1/admin/users?page=1&per_page=200",
                headers=self._admin_headers(),
                timeout=self.TIMEOUT_SECONDS,
            )
            if r.status_code != 200:
                return None
            users_list = (r.json() or {}).get("users") or []
            norm_digits = phone_e164.lstrip("+") if phone_e164 else ""
            for u in users_list:
                if email and str(u.get("email") or "").strip().lower() == email.strip().lower():
                    return str(u.get("id") or "")
                u_phone = str(u.get("phone") or "").lstrip("+")
                if norm_digits and u_phone and u_phone == norm_digits:
                    return str(u.get("id") or "")
        except requests.RequestException:
            return None
        return None

    def ensure_supabase_user_for_registration(self, user: User, raw_password: str) -> Optional[str]:
        """Create/sync unverified Supabase Auth user with password server-to-server (never logs/stores plaintext)."""
        readiness = get_provider_readiness()
        if not readiness["supabase_admin_configured"]:
            return None
        auth_payload: Dict[str, Any] = {
            "password": raw_password,
            "user_metadata": {
                "full_name": user.full_name,
                "organization": user.organization or "",
                "verification_method": getattr(user, "verification_method", "dual"),
                "pending_phone": user.phone or "",
            },
        }
        if getattr(user, "has_real_email", True):
            auth_payload["email"] = user.email
            auth_payload["email_confirm"] = bool(user.email_verified)
        if user.phone:
            auth_payload["phone"] = user.phone
            auth_payload["phone_confirm"] = bool(user.phone_verified)

        try:
            resp = requests.post(
                f"{self._base_url()}/auth/v1/admin/users",
                headers=self._admin_headers(),
                json=auth_payload,
                timeout=self.TIMEOUT_SECONDS,
            )
            if resp.status_code in (200, 201):
                uid = str((resp.json() or {}).get("id") or "")
                if uid:
                    user.supabase_user_id = uid
                    db.session.commit()
                    return uid
            if resp.status_code == 422:
                if not user.supabase_user_id:
                    found_uid = self._find_supabase_uid(
                        user.email if getattr(user, "has_real_email", True) else "",
                        user.phone or "",
                    )
                    if found_uid:
                        user.supabase_user_id = found_uid
                        db.session.commit()
                if user.supabase_user_id:
                    put_payload: Dict[str, Any] = {"password": raw_password}
                    if getattr(user, "has_real_email", True):
                        put_payload["email"] = user.email
                    if user.phone:
                        put_payload["phone"] = user.phone
                    requests.put(
                        f"{self._base_url()}/auth/v1/admin/users/{user.supabase_user_id}",
                        headers=self._admin_headers(),
                        json=put_payload,
                        timeout=self.TIMEOUT_SECONDS,
                    )
        except requests.RequestException:
            pass
        return user.supabase_user_id or None

    def attach_phone_to_supabase_user(self, supabase_user_id: str, phone_e164: str) -> None:
        """Attach mobile number to the existing Supabase user to avoid duplicate accounts."""
        if not supabase_user_id or not current_app.config.get("SUPABASE_SERVICE_ROLE_KEY"):
            return
        url = f"{self._base_url()}/auth/v1/admin/users/{supabase_user_id}"
        try:
            resp = requests.put(
                url,
                headers=self._admin_headers(),
                json={"phone": phone_e164, "phone_confirm": False},
                timeout=self.TIMEOUT_SECONDS,
            )
            if resp.status_code >= 400:
                err_msg = self._extract_error(resp, "Unable to associate phone number in Supabase.")
                raise AuthServiceError(err_msg, status_code=400 if resp.status_code < 500 else 502)
        except requests.RequestException:
            raise AuthServiceError("Unable to reach Supabase Admin API while linking mobile number.", status_code=502)

    def send_sms_otp(
        self,
        phone_e164: str,
        purpose: str = "registration",
        user_id: Optional[int] = None,
        supabase_user_id: str = "",
        ip_address: str = "",
    ) -> Tuple[OtpChallenge, Dict[str, Any]]:
        self.ensure_sms_provider_ready()
        self.check_send_rate_limit("sms", phone_e164, purpose, ip_address)

        if supabase_user_id:
            self.attach_phone_to_supabase_user(supabase_user_id, phone_e164)

        url = f"{self._base_url()}/auth/v1/otp"
        payload = {
            "phone": phone_e164,
            "channel": "sms",
            "create_user": not bool(supabase_user_id),
        }
        try:
            resp = requests.post(
                url,
                headers=self._anon_headers(),
                json=payload,
                timeout=self.TIMEOUT_SECONDS,
            )
        except requests.RequestException as exc:
            log_auth_audit("sms_otp_send", "provider_error", "sms", phone_e164, user_id, ip_address, str(exc))
            raise AuthServiceError(
                "Could not reach Supabase/Twilio SMS OTP service. Please verify provider configuration.",
                status_code=502,
            )

        if resp.status_code not in (200, 201):
            err_msg = self._extract_error(resp, "SMS OTP delivery could not be accepted by provider.")
            err_lower = err_msg.lower()
            # If Supabase Auth Phone toggle is disabled on project dashboard ("Unsupported phone provider"),
            # seamlessly dispatch real 6-digit SMS OTP via configured Twilio Verify / Programmable SMS.
            if any(k in err_lower for k in ("unsupported phone", "phone provider", "phone logins are disabled")):
                if get_provider_readiness().get("twilio_configured"):
                    return self.send_inline_twilio_sms_otp(
                        phone_e164=phone_e164,
                        ip_address=ip_address,
                        purpose=purpose,
                        user_id=user_id,
                    )
            log_auth_audit("sms_otp_send", "failed", "sms", phone_e164, user_id, ip_address, err_msg)
            status = 429 if resp.status_code == 429 else 502
            raise AuthServiceError(err_msg, status_code=status)

        body = resp.json() if resp.content else {}
        message_sid = str(body.get("message_id") or "")
        delivery_info = self.fetch_twilio_delivery_status(message_sid) if message_sid.startswith("SM") else {
            "provider_accepted": True,
            "delivery_status": "accepted_by_provider",
            "note": "Provider accepted OTP dispatch request; carrier handset delivery depends on recipient mobile network.",
        }

        ch = self._create_challenge(
            user_id=user_id,
            channel="sms",
            target=phone_e164,
            purpose=purpose,
            provider_status=delivery_info.get("delivery_status", "accepted_by_provider"),
            provider_ref=message_sid,
            ip_address=ip_address,
        )
        log_auth_audit(
            "sms_otp_send",
            "accepted",
            "sms",
            phone_e164,
            user_id,
            ip_address,
            f"Provider accepted SMS OTP challenge {ch.challenge_uid}",
        )
        return ch, delivery_info

    def fetch_twilio_delivery_status(self, message_sid: str) -> Dict[str, Any]:
        """Distinguish provider acceptance from actual carrier handset delivery via Twilio Messages API."""
        sid = str(current_app.config.get("TWILIO_ACCOUNT_SID", ""))
        tok = str(current_app.config.get("TWILIO_AUTH_TOKEN", ""))
        if not sid or not tok or not message_sid.startswith("SM"):
            return {"provider_accepted": True, "delivery_status": "accepted_by_provider"}
        try:
            r = requests.get(
                f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages/{message_sid}.json",
                auth=(sid, tok),
                timeout=6,
            )
            if r.status_code == 200:
                msg = r.json()
                tw_status = str(msg.get("status", "queued")).lower()
                return {
                    "provider_accepted": tw_status not in ("failed", "undelivered", "canceled"),
                    "delivery_status": tw_status,
                    "error_code": msg.get("error_code"),
                    "error_message": msg.get("error_message"),
                }
        except requests.RequestException:
            pass
        return {"provider_accepted": True, "delivery_status": "accepted_by_provider"}

    def verify_otp(
        self,
        channel: str,
        target: str,
        otp_code: str,
        purpose: str,
        supabase_verify_type: str,
        user_id: Optional[int] = None,
        ip_address: str = "",
    ) -> Dict[str, Any]:
        """Verify an OTP via Supabase Auth /auth/v1/verify with expiry & attempt limits."""
        if channel == "email":
            self.ensure_email_provider_ready()
        else:
            self.ensure_sms_provider_ready()

        token = (otp_code or "").strip()
        if not token or len(token) < 4 or len(token) > 12 or not token.isalnum():
            raise AuthServiceError("Enter a valid verification code.", status_code=400)

        ch = (
            OtpChallenge.query.filter_by(channel=channel, target=target, purpose=purpose)
            .filter(OtpChallenge.status.in_(["Active", "Locked", "Expired"]))
            .order_by(OtpChallenge.created_at.desc())
            .first()
        )
        if not ch:
            raise AuthServiceError("No active verification challenge found. Please request a new code.", status_code=400)

        now = utcnow()
        if ch.status == "Expired" or now > ch.expires_at:
            ch.status = "Expired"
            db.session.commit()
            log_auth_audit(f"{channel}_otp_verify", "expired", channel, target, user_id, ip_address)
            raise AuthServiceError("Verification code has expired. Please request a new code.", status_code=400)

        if ch.status == "Locked" or ch.attempts_used >= ch.max_attempts:
            ch.status = "Locked"
            db.session.commit()
            log_auth_audit(f"{channel}_otp_verify", "locked", channel, target, user_id, ip_address)
            raise AuthServiceError(
                "Maximum verification attempts exceeded. Please request a new verification code.",
                status_code=429,
            )

        if channel == "sms" and ch.provider in ("twilio_verify", "twilio_direct"):
            return self.verify_inline_twilio_sms_otp(
                phone_e164=target,
                otp_code=token,
                ip_address=ip_address,
                purpose=purpose,
            )

        if channel == "email" and ch.provider == "smtp_direct":
            return self.verify_inline_smtp_email_otp(
                email=target,
                otp_code=token,
                ip_address=ip_address,
                purpose=purpose,
            )

        url = f"{self._base_url()}/auth/v1/verify"
        payload: Dict[str, Any] = {"type": supabase_verify_type, "token": token}
        if channel == "email":
            payload["email"] = target
        else:
            payload["phone"] = target

        try:
            resp = requests.post(
                url,
                headers=self._anon_headers(),
                json=payload,
                timeout=self.TIMEOUT_SECONDS,
            )
        except requests.RequestException:
            log_auth_audit(f"{channel}_otp_verify", "provider_error", channel, target, user_id, ip_address)
            raise AuthServiceError("Verification provider is temporarily unreachable. Please retry.", status_code=502)

        if resp.status_code not in (200, 201):
            ch.attempts_used += 1
            if ch.attempts_used >= ch.max_attempts:
                ch.status = "Locked"
            db.session.commit()
            rem = max(0, ch.max_attempts - ch.attempts_used)
            raw_err = self._extract_error(resp, "Invalid or expired verification code.").lower()
            if ch.status != "Locked" and ("expired" in raw_err and "invalid" not in raw_err):
                ch.status = "Expired"
                db.session.commit()
                log_auth_audit(f"{channel}_otp_verify", "expired", channel, target, user_id, ip_address)
                raise AuthServiceError("Verification code has expired. Please request a new code.", status_code=400)
            log_auth_audit(f"{channel}_otp_verify", "invalid", channel, target, user_id, ip_address)
            msg = (
                "Maximum verification attempts exceeded. Please request a new code."
                if ch.status == "Locked"
                else f"Invalid verification code. {rem} attempt(s) remaining."
            )
            raise AuthServiceError(msg, status_code=429 if ch.status == "Locked" else 400)

        ch.status = "Verified"
        ch.verified_at = now
        db.session.commit()
        log_auth_audit(f"{channel}_otp_verify", "verified", channel, target, user_id, ip_address)
        return resp.json() if resp.content else {}

    def finalize_supabase_user_and_profile(self, user: User, raw_password: Optional[str] = None) -> Dict[str, Any]:
        """Mark user verified in Supabase Auth, set password, and upsert profile in Supabase Postgres."""
        readiness = get_provider_readiness()
        if not readiness["supabase_admin_configured"]:
            raise ProviderNotConfiguredError(
                "SUPABASE_SERVICE_ROLE_KEY is required to activate and sync verified profiles in Supabase.",
                missing_services=["SUPABASE_SERVICE_ROLE_KEY"],
            )

        uid = user.supabase_user_id
        update_payload: Dict[str, Any] = {
            "user_metadata": {
                "full_name": user.full_name,
                "organization": user.organization or "",
                "phone": user.phone or "",
                "verification_method": getattr(user, "verification_method", "dual"),
                "email_verified": bool(user.email_verified),
                "phone_verified": bool(user.phone_verified),
                "role": user.role or "Event Organizer",
            },
        }
        if getattr(user, "has_real_email", True):
            update_payload["email"] = user.email
            update_payload["email_confirm"] = bool(user.email_verified)
        if user.phone:
            update_payload["phone"] = user.phone
            update_payload["phone_confirm"] = bool(user.phone_verified)
        if raw_password:
            update_payload["password"] = raw_password

        try:
            if uid:
                resp = requests.put(
                    f"{self._base_url()}/auth/v1/admin/users/{uid}",
                    headers=self._admin_headers(),
                    json=update_payload,
                    timeout=self.TIMEOUT_SECONDS,
                )
            else:
                resp = requests.post(
                    f"{self._base_url()}/auth/v1/admin/users",
                    headers=self._admin_headers(),
                    json=update_payload,
                    timeout=self.TIMEOUT_SECONDS,
                )
            if resp.status_code == 422 and not uid:
                uid = self._find_supabase_uid(
                    user.email if getattr(user, "has_real_email", True) else "",
                    user.phone or "",
                )
                if uid:
                    user.supabase_user_id = uid
                    db.session.commit()
                    resp = requests.put(
                        f"{self._base_url()}/auth/v1/admin/users/{uid}",
                        headers=self._admin_headers(),
                        json=update_payload,
                        timeout=self.TIMEOUT_SECONDS,
                    )
            if resp.status_code in (200, 201):
                u_data = resp.json()
                if u_data.get("id"):
                    uid = str(u_data["id"])
                    user.supabase_user_id = uid
                    db.session.commit()
        except requests.RequestException:
            logger.warning("Could not finalize Supabase Admin user record for user_id=%s", user.id)

        # Upsert profile record into Supabase Postgres `profiles` table
        profile_synced = False
        if uid:
            profile_row = {
                "id": uid,
                "local_user_id": user.id,
                "full_name": user.full_name,
                "email": user.email if getattr(user, "has_real_email", True) else "",
                "phone": user.phone or "",
                "organization": user.organization or "",
                "role": user.role or "Event Organizer",
                "email_verified": bool(user.email_verified),
                "phone_verified": bool(user.phone_verified),
                "account_status": user.account_status,
            }
            try:
                p_headers = dict(self._admin_headers())
                p_headers["Prefer"] = "resolution=merge-duplicates,return=minimal"
                p_resp = requests.post(
                    f"{self._base_url()}/rest/v1/profiles",
                    headers=p_headers,
                    json=profile_row,
                    timeout=self.TIMEOUT_SECONDS,
                )
                profile_synced = p_resp.status_code in (200, 201, 204)
            except requests.RequestException:
                profile_synced = False

        return {"supabase_user_id": uid, "profile_synced": profile_synced}

    def authenticate_supabase_password(self, user: User, password: str) -> bool:
        """Verify password via Supabase Auth token endpoint when Supabase is configured."""
        readiness = get_provider_readiness()
        if not readiness["supabase_auth_configured"] or not user.supabase_user_id:
            return user.check_password(password)

        url = f"{self._base_url()}/auth/v1/token?grant_type=password"
        payload = (
            {"email": user.email, "password": password}
            if getattr(user, "has_real_email", True)
            else {"phone": user.phone, "password": password}
        )
        try:
            resp = requests.post(
                url,
                headers=self._anon_headers(),
                json=payload,
                timeout=self.TIMEOUT_SECONDS,
            )
            if resp.status_code == 200:
                return True
        except requests.RequestException:
            # Fall back to verified local PBKDF2 hash check only if Supabase token endpoint is temporarily down
            return user.check_password(password)
        return False

    def reset_password_in_supabase(self, user: User, new_password: str) -> None:
        readiness = get_provider_readiness()
        if not readiness["supabase_admin_configured"] or not user.supabase_user_id:
            return
        try:
            resp = requests.put(
                f"{self._base_url()}/auth/v1/admin/users/{user.supabase_user_id}",
                headers=self._admin_headers(),
                json={"password": new_password},
                timeout=self.TIMEOUT_SECONDS,
            )
            if resp.status_code >= 400:
                raise AuthServiceError(self._extract_error(resp, "Failed to update password in Supabase Auth."), status_code=502)
        except requests.RequestException:
            raise AuthServiceError("Could not reach Supabase Auth to update password.", status_code=502)

    @staticmethod
    def _extract_error(resp: requests.Response, default_msg: str) -> str:
        try:
            data = resp.json()
            msg = data.get("msg") or data.get("error_description") or data.get("message") or data.get("error")
            if msg:
                return str(msg)[:240]
        except Exception:
            pass
        return default_msg

    @staticmethod
    def _inline_otp_digest(challenge_uid: str, otp_code: str) -> str:
        secret = str(current_app.config.get("SECRET_KEY", "otp-key")).encode("utf-8")
        return hmac.new(secret, f"inline:{challenge_uid}:{otp_code}".encode("utf-8"), hashlib.sha256).hexdigest()

    def _send_otp_via_https_provider(
        self,
        smtp_cfg: Dict[str, Any],
        to_email: str,
        subject: str,
        text_body: str,
        html_body: str,
        otp_code: str,
        ip_address: str = "",
    ) -> str:
        """Send Email OTP over HTTPS (port 443) via Resend API (primary), Brevo, or Gmail Apps Script webhook."""
        provider = smtp_cfg["https_provider"]
        from_email = smtp_cfg.get("email_from") or smtp_cfg["from_email"] or smtp_cfg["username"] or ""
        resend_from_header = ""
        if provider == "resend":
            if not smtp_cfg.get("resend_from_can_send"):
                err_msg = smtp_cfg.get("resend_from_error") or (
                    "RESEND_FROM_EMAIL must be configured with a verified Resend domain."
                )
                _log_render_smtp(
                    "error",
                    f"[EMAIL OTP CONFIG ERROR] provider=resend invalid RESEND_FROM_EMAIL to={mask_email(to_email)}",
                )
                raise ProviderNotConfiguredError(err_msg, missing_services=["RESEND_FROM_EMAIL"])
            from_email = smtp_cfg["resend_from_bare"]
            resend_from_header = smtp_cfg["resend_from_header"]
        masked_recipient = mask_email(to_email)
        secrets_to_redact = [
            otp_code,
            smtp_cfg.get("brevo_api_key", ""),
            smtp_cfg.get("resend_api_key", ""),
            smtp_cfg.get("gmail_webhook_secret", ""),
        ]

        active_key_len = smtp_cfg.get("brevo_key_len", 0) if provider == "brevo" else smtp_cfg.get("resend_key_len", 0)
        active_key_ok = smtp_cfg.get("brevo_key_format_ok", False) if provider == "brevo" else smtp_cfg.get("resend_key_format_ok", False)
        _log_render_smtp(
            "info",
            f"[EMAIL OTP HTTPS SEND] provider={provider} from={mask_email(from_email)} to={masked_recipient} "
            f"key_len={active_key_len} key_format_ok={active_key_ok}",
        )

        try:
            if provider == "resend":
                resp = requests.post(
                    "https://api.resend.com/emails",
                    headers={
                        "Authorization": f"Bearer {smtp_cfg['resend_api_key']}",
                        "Content-Type": "application/json",
                    },
                    json={
                        "from": resend_from_header,
                        "to": [to_email],
                        "subject": subject,
                        "text": text_body,
                        "html": html_body,
                    },
                    timeout=15,
                )
            elif provider == "brevo":
                resp = requests.post(
                    "https://api.brevo.com/v3/smtp/email",
                    headers={
                        "api-key": smtp_cfg["brevo_api_key"],
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                    },
                    json={
                        "sender": {"name": "Agentic AI Event Planner", "email": from_email},
                        "to": [{"email": to_email}],
                        "subject": subject,
                        "textContent": text_body,
                        "htmlContent": html_body,
                    },
                    timeout=15,
                )
            elif provider == "gmail_webhook":
                payload: Dict[str, Any] = {
                    "to": to_email,
                    "subject": subject,
                    "text": text_body,
                    "html": html_body,
                }
                if smtp_cfg.get("gmail_webhook_secret"):
                    payload["secret"] = smtp_cfg["gmail_webhook_secret"]
                resp = requests.post(
                    smtp_cfg["gmail_webhook_url"],
                    json=payload,
                    timeout=15,
                )
            else:
                raise AuthServiceError("Unsupported HTTPS email provider configured.", status_code=500)
        except requests.RequestException as exc:
            exc_name = type(exc).__name__
            safe_detail = _redact_secrets(str(exc), secrets_to_redact)
            _log_render_smtp(
                "error",
                f"[EMAIL OTP HTTPS ERROR] provider={provider} exception={exc_name} to={masked_recipient} message={safe_detail}",
            )
            log_auth_audit("inline_email_otp_send", "https_email_error", "email", to_email, None, ip_address, exc_name)
            raise AuthServiceError(
                "Unable to reach the email delivery service over HTTPS. Please try again shortly.",
                status_code=502,
                extra={"error_code": "email_service_unreachable", "provider": provider},
            )

        if resp.status_code not in (200, 201, 202):
            raw_err = self._extract_error(resp, f"{provider.upper()} API rejected the email request (HTTP {resp.status_code}).")
            safe_detail = _redact_secrets(raw_err, secrets_to_redact)
            _log_render_smtp(
                "error",
                f"[EMAIL OTP HTTPS ERROR] provider={provider} status={resp.status_code} to={masked_recipient} "
                f"key_len={smtp_cfg.get('resend_key_len', 0)} key_format_ok={smtp_cfg.get('resend_key_format_ok', False)} "
                f"message={safe_detail}",
            )
            log_auth_audit("inline_email_otp_send", "https_email_rejected", "email", to_email, None, ip_address, f"{provider}:{resp.status_code}")
            if provider == "resend":
                low_detail = safe_detail.lower()
                provider_state = "unavailable"
                if resp.status_code in (400, 422):
                    user_msg = f"Invalid email OTP request parameters: {safe_detail}"
                    err_code = "email_invalid_input"
                    mapped_status = 400
                    provider_state = ""
                elif resp.status_code == 401:
                    user_msg = (
                        "Resend API authentication failed (invalid or revoked API key). "
                        "Create a fresh API key in Resend Dashboard and update RESEND_API_KEY in server environment variables."
                    )
                    err_code = "email_provider_auth_failed"
                    mapped_status = 401
                elif resp.status_code == 403 and ("testing emails" in low_detail or "own email address" in low_detail):
                    user_msg = (
                        "Resend testing restriction: this server is using onboarding@resend.dev, which can only deliver to your own Resend account email. "
                        "Verify a custom domain at resend.com/domains and set RESEND_FROM_EMAIL to email other recipients."
                    )
                    err_code = "resend_testing_restricted"
                    mapped_status = 403
                    provider_state = "testing_restricted"
                elif resp.status_code == 403 and ("verify a domain" in low_detail or "not verified" in low_detail):
                    user_msg = (
                        "Resend domain verification required: your RESEND_FROM_EMAIL domain is not verified at resend.com/domains. "
                        "Complete DNS verification and update RESEND_FROM_EMAIL in Render Environment Variables."
                    )
                    err_code = "resend_domain_not_verified"
                    mapped_status = 403
                    provider_state = "domain_not_verified"
                elif resp.status_code == 403:
                    user_msg = f"Resend permission restriction: {safe_detail}"
                    err_code = "resend_forbidden"
                    mapped_status = 403
                    provider_state = "domain_not_verified"
                elif resp.status_code == 429:
                    user_msg = "Email delivery rate limit reached on Resend. Please wait a moment and try again."
                    err_code = "email_provider_rate_limited"
                    mapped_status = 429
                    provider_state = "testing_restricted"
                else:
                    user_msg = f"Resend email service error (HTTP {resp.status_code}): {safe_detail}"
                    err_code = "email_upstream_error"
                    mapped_status = 502
            elif provider == "brevo":
                provider_state = "unavailable"
                if resp.status_code == 401:
                    user_msg = (
                        "Brevo API authentication failed (HTTP 401: Key not found). Copy the exact active API v3 key "
                        "(starts with 'xkeysib-', not 'xsmtpsib-') from Brevo -> SMTP & API -> API Keys into Render Environment Variables."
                    )
                    err_code = "email_provider_auth_failed"
                    mapped_status = 401
                elif resp.status_code in (400, 422):
                    user_msg = f"Brevo rejected the email request: {safe_detail}"
                    err_code = "email_invalid_input"
                    mapped_status = 400
                    provider_state = ""
                elif resp.status_code == 403:
                    user_msg = f"Brevo account or sender permission restriction (verify sender email {mask_email(from_email)} in Brevo -> Senders & IP): {safe_detail}"
                    err_code = "email_provider_forbidden"
                    mapped_status = 403
                elif resp.status_code == 429:
                    user_msg = "Brevo email rate limit reached. Please wait a moment and try again."
                    err_code = "email_provider_rate_limited"
                    mapped_status = 429
                else:
                    user_msg = f"Email delivery via BREVO failed (HTTP {resp.status_code}): {safe_detail}"
                    err_code = "email_provider_rejected"
                    mapped_status = 502
            else:
                user_msg = f"Email delivery via {provider.upper()} failed (HTTP {resp.status_code}): {safe_detail}"
                err_code = "email_provider_rejected"
                provider_state = "unavailable"
                if resp.status_code in (400, 422):
                    mapped_status = 400
                elif resp.status_code == 401:
                    mapped_status = 401
                elif resp.status_code == 403:
                    mapped_status = 403
                elif resp.status_code == 429:
                    mapped_status = 429
                else:
                    mapped_status = 502

            extra_payload: Dict[str, Any] = {
                "error_code": err_code,
                "provider": provider,
                "upstream_status": resp.status_code,
            }
            if provider_state:
                extra_payload["provider_state"] = provider_state
            raise AuthServiceError(
                user_msg,
                status_code=mapped_status,
                extra=extra_payload,
            )

        if provider == "gmail_webhook":
            ctype = str(getattr(resp, "headers", {}).get("Content-Type", "") or "").lower()
            text_preview = str(getattr(resp, "text", "") or "").lstrip()[:200].lower()
            if "text/html" in ctype or text_preview.startswith("<!doctype html") or text_preview.startswith("<html"):
                _log_render_smtp(
                    "error",
                    "[EMAIL OTP HTTPS ERROR] provider=gmail_webhook returned HTML instead of JSON (check Apps Script deployment access = Anyone)",
                )
                raise AuthServiceError(
                    "Gmail Apps Script webhook returned HTML instead of JSON. In Google Apps Script, deploy as Web App with 'Who has access: Anyone' and paste the /exec URL into GMAIL_WEBHOOK_URL.",
                    status_code=502,
                    extra={"error_code": "https_email_rejected"},
                )
            try:
                body = resp.json() if resp.content else {}
                if isinstance(body, dict) and body.get("ok") is False:
                    err_msg = _redact_secrets(str(body.get("error") or "Webhook rejected email."), secrets_to_redact)
                    _log_render_smtp("error", f"[EMAIL OTP HTTPS ERROR] provider=gmail_webhook message={err_msg}")
                    raise AuthServiceError(f"Gmail webhook error: {err_msg}", status_code=502, extra={"error_code": "https_email_rejected"})
            except ValueError:
                pass

        _log_render_smtp(
            "info",
            f"[EMAIL OTP HTTPS SENT] provider={provider} status={resp.status_code} to={masked_recipient}",
        )
        return f"https_{provider}"

    def send_inline_smtp_email_otp(self, email: str, ip_address: str = "") -> OtpChallenge:
        """Generate CSPRNG 6-digit OTP, send via HTTPS Email API (Render Free Tier) or Gmail SMTP STARTTLS (587)."""
        smtp_cfg = get_smtp_config()
        if not smtp_cfg["ready"]:
            diag = get_safe_smtp_diagnostics()
            _log_render_smtp(
                "error",
                f"[EMAIL OTP CONFIG ERROR] Missing/invalid env vars={smtp_cfg['missing']} "
                f"provider={diag['email_provider']} resend_configured={diag['resend_configured']} "
                f"key_len={diag['resend_key_len']} key_issue={diag['resend_key_issue']} "
                f"email_from={diag['email_from_masked']} source={diag['source']}",
            )
            if smtp_cfg.get("brevo_api_key") and not smtp_cfg.get("brevo_key_format_ok"):
                brevo_issue = smtp_cfg.get("brevo_key_issue", "")
                if brevo_issue == "smtp_key_instead_of_api_key":
                    cfg_msg = "BREVO_API_KEY starts with 'xsmtpsib-' (an SMTP key). Generate a Brevo REST API v3 key starting with 'xkeysib-' in Brevo -> SMTP & API -> API Keys."
                else:
                    cfg_msg = "BREVO_API_KEY is invalid or truncated (must start with 'xkeysib-'). Update BREVO_API_KEY in server environment variables."
            elif smtp_cfg.get("resend_api_key") and not smtp_cfg.get("resend_key_format_ok"):
                issue = smtp_cfg.get("resend_key_issue", "")
                if issue == "masked_or_truncated":
                    cfg_msg = "RESEND_API_KEY appears truncated or masked. Generate a new full API key in Resend and update RESEND_API_KEY in server environment variables."
                else:
                    cfg_msg = "RESEND_API_KEY format is invalid (must be a full Resend key starting with 're_'). Update RESEND_API_KEY in server environment variables."
            elif smtp_cfg.get("smtp_format_error"):
                cfg_msg = smtp_cfg["smtp_format_error"]
            elif smtp_cfg.get("resend_api_key") and not smtp_cfg.get("resend_from_can_send"):
                cfg_msg = smtp_cfg.get("resend_from_error") or (
                    "Configure Gmail SMTP (SMTP_HOST, SMTP_PORT, SMTP_USERNAME, SMTP_PASSWORD, SMTP_FROM_EMAIL) to send Email OTPs."
                )
            else:
                cfg_msg = (
                    "Email OTP service is not configured. Set SMTP_HOST, SMTP_PORT, SMTP_USERNAME, SMTP_PASSWORD, "
                    "and SMTP_FROM_EMAIL (or GMAIL_WEBHOOK_URL / BREVO_API_KEY) in server environment variables."
                )
            raise ProviderNotConfiguredError(
                cfg_msg,
                missing_services=smtp_cfg["missing"],
            )

        self.check_send_rate_limit("email", email, "inline_email", ip_address)

        otp_code = f"{secrets.randbelow(900000) + 100000}"
        now = utcnow()
        expiry_sec = int(current_app.config.get("OTP_EXPIRY_SECONDS") or 300)
        cooldown_sec = int(current_app.config.get("OTP_RESEND_COOLDOWN_SECONDS") or 60)
        max_attempts = int(current_app.config.get("OTP_MAX_ATTEMPTS") or 5)
        challenge_uid = uuid.uuid4().hex
        otp_digest = self._inline_otp_digest(challenge_uid, otp_code)

        host = smtp_cfg["host"]
        port = smtp_cfg["port"]
        username = smtp_cfg["username"]
        password = smtp_cfg["password"]
        from_email = smtp_cfg["from_email"] or username
        use_tls = smtp_cfg["use_tls"]
        masked_user = mask_email(username) if username else "(unset)"
        masked_recipient = mask_email(email)
        secrets_to_redact = [password, otp_code]

        expiry_minutes = max(1, expiry_sec // 60)
        subject = "Agentic AI Event Planner — Email Verification Code (OTP)"
        plain_body = (
            f"Agentic AI Event Planner\n\n"
            f"Your Email Verification Code (OTP) is: {otp_code}\n\n"
            f"Expiration Notice: This code is valid for {expiry_minutes} minutes.\n"
            f"Security Notice: Never share this verification code with anyone. "
            f"If you did not request account verification, please ignore this email.\n"
        )
        html_body = f"""
            <!DOCTYPE html>
            <html lang="en">
            <head><meta charset="UTF-8" /></head>
            <body style="margin:0;padding:24px 12px;background-color:#F1F5F9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;">
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:560px;margin:0 auto;background:#FFFFFF;border-radius:16px;overflow:hidden;border:1px solid #E2E8F0;box-shadow:0 8px 24px rgba(15,23,42,0.08);">
                <tr>
                  <td style="background:linear-gradient(135deg,#0B1F3A,#0E7490);padding:26px 28px;text-align:center;">
                    <div style="display:inline-block;padding:6px 14px;border-radius:999px;background:rgba(255,255,255,0.14);color:#E0F2FE;font-size:12px;font-weight:600;letter-spacing:0.6px;margin-bottom:10px;">
                      EMAIL VERIFICATION
                    </div>
                    <h1 style="margin:0;color:#FFFFFF;font-size:22px;font-weight:700;letter-spacing:-0.2px;">
                      Agentic AI Event Planner
                    </h1>
                  </td>
                </tr>
                <tr>
                  <td style="padding:30px 28px 24px 28px;color:#0F172A;">
                    <p style="margin:0 0 14px 0;font-size:15px;line-height:1.6;color:#334155;">
                      Hello! Use the one-time verification code below to verify your email address and complete your organizer account registration:
                    </p>
                    <div style="margin:22px 0;padding:18px 20px;background:#F0F9FF;border:2px dashed #06B6D4;border-radius:12px;text-align:center;">
                      <div style="font-size:12px;text-transform:uppercase;letter-spacing:1.4px;color:#0369A1;font-weight:600;margin-bottom:6px;">
                        Your 6-Digit Verification Code
                      </div>
                      <div style="font-size:34px;font-weight:800;letter-spacing:10px;color:#0B1F3A;font-family:'Courier New',Courier,monospace;">
                        {otp_code}
                      </div>
                    </div>
                    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#FFFBEB;border:1px solid #FDE68A;border-radius:10px;margin:16px 0;">
                      <tr>
                        <td style="padding:12px 14px;font-size:13.5px;color:#92400E;line-height:1.5;">
                          <strong>Expires in {expiry_minutes} minutes:</strong> For your security, this verification code can only be used once and expires automatically after {expiry_minutes} minutes.
                        </td>
                      </tr>
                    </table>
                    <p style="margin:18px 0 0 0;font-size:13px;line-height:1.6;color:#64748B;border-top:1px solid #E2E8F0;padding-top:14px;">
                      <strong>Security Notice:</strong> Never share this OTP with anyone. Our team will never ask for your verification code. If you did not request this email, you can safely ignore it.
                    </p>
                  </td>
                </tr>
                <tr>
                  <td style="background:#F8FAFC;padding:14px 28px;text-align:center;font-size:12px;color:#94A3B8;border-top:1px solid #E2E8F0;">
                    &copy; Agentic AI Event Planner &bull; Automated Verification Service
                  </td>
                </tr>
              </table>
            </body>
            </html>
            """

        delivery_status = "sent_via_smtp"
        if smtp_cfg["https_provider"]:
            delivery_status = self._send_otp_via_https_provider(
                smtp_cfg=smtp_cfg,
                to_email=email,
                subject=subject,
                text_body=plain_body,
                html_body=html_body,
                otp_code=otp_code,
                ip_address=ip_address,
            )
        else:
            msg = EmailMessage()
            msg["Subject"] = subject
            msg["From"] = f"Agentic AI Event Planner <{from_email}>"
            msg["Reply-To"] = from_email
            msg["To"] = email
            msg.set_content(plain_body)
            msg.add_alternative(html_body, subtype="html")

            _log_render_smtp(
                "info",
                f"[SMTP OTP SEND] Connecting host={host} port={port} starttls={bool(use_tls or port == 587)} "
                f"user={masked_user} from={mask_email(from_email)} to={masked_recipient} "
                f"pw_len={len(password)} source={smtp_cfg['source']}",
            )

            ssl_context = ssl.create_default_context()
            smtp_cls = _IPv4FirstSMTP if smtplib.SMTP is _REAL_SMTP_CLASS else smtplib.SMTP
            smtp_timeout = 8
            try:
                if port == 465 and not use_tls:
                    with smtplib.SMTP_SSL(host, port, timeout=smtp_timeout, context=ssl_context) as server:
                        server.ehlo()
                        server.login(username, password)
                        server.send_message(msg)
                else:
                    with smtp_cls(host, port, timeout=smtp_timeout) as server:
                        server.ehlo()
                        if use_tls or port == 587:
                            try:
                                server.starttls(context=ssl_context)
                            except TypeError:
                                server.starttls()
                            server.ehlo()
                        server.login(username, password)
                        server.send_message(msg)
            except smtplib.SMTPAuthenticationError as exc:
                safe_detail = _decode_smtp_error(exc, secrets_to_redact)
                smtp_code = getattr(exc, "smtp_code", 535)
                _log_render_smtp(
                    "error",
                    f"[SMTP OTP ERROR] exception=SMTPAuthenticationError code={smtp_code} "
                    f"host={host} port={port} user={masked_user} pw_len={len(password)} "
                    f"message={safe_detail}",
                )
                log_auth_audit(
                    "inline_email_otp_send",
                    "smtp_auth_error",
                    "email",
                    email,
                    None,
                    ip_address,
                    f"SMTPAuthenticationError ({smtp_code})",
                )
                raise AuthServiceError(
                    "Gmail SMTP authentication failed. Please verify SMTP_USERNAME and ensure SMTP_PASSWORD "
                    "is a valid 16-character Gmail App Password with 2-Step Verification enabled.",
                    status_code=502,
                    extra={"error_code": "smtp_auth_failed"},
                )
            except smtplib.SMTPRecipientsRefused as exc:
                safe_detail = _decode_smtp_error(exc, secrets_to_redact)
                _log_render_smtp(
                    "error",
                    f"[SMTP OTP ERROR] exception=SMTPRecipientsRefused host={host} port={port} "
                    f"to={masked_recipient} message={safe_detail}",
                )
                log_auth_audit("inline_email_otp_send", "smtp_recipient_refused", "email", email, None, ip_address, "SMTPRecipientsRefused")
                raise AuthServiceError(
                    "The recipient email address was rejected by the mail server. Please check your email address and try again.",
                    status_code=400,
                    extra={"error_code": "smtp_recipient_refused"},
                )
            except smtplib.SMTPSenderRefused as exc:
                safe_detail = _decode_smtp_error(exc, secrets_to_redact)
                smtp_code = getattr(exc, "smtp_code", "")
                _log_render_smtp(
                    "error",
                    f"[SMTP OTP ERROR] exception=SMTPSenderRefused code={smtp_code} host={host} port={port} "
                    f"from={mask_email(from_email)} message={safe_detail}",
                )
                log_auth_audit("inline_email_otp_send", "smtp_sender_refused", "email", email, None, ip_address, f"SMTPSenderRefused ({smtp_code})")
                raise AuthServiceError(
                    "Gmail SMTP rejected the sender address. Ensure SMTP_FROM_EMAIL matches SMTP_USERNAME.",
                    status_code=502,
                    extra={"error_code": "smtp_sender_refused"},
                )
            except (
                smtplib.SMTPConnectError,
                smtplib.SMTPServerDisconnected,
                smtplib.SMTPHeloError,
                smtplib.SMTPNotSupportedError,
            ) as exc:
                exc_name = type(exc).__name__
                safe_detail = _decode_smtp_error(exc, secrets_to_redact)
                _log_render_smtp(
                    "error",
                    f"[SMTP OTP ERROR] exception={exc_name} host={host} port={port} "
                    f"user={masked_user} message={safe_detail}",
                )
                log_auth_audit("inline_email_otp_send", "smtp_connect_error", "email", email, None, ip_address, exc_name)
                raise AuthServiceError(
                    "Could not establish a secure STARTTLS connection to the Gmail SMTP server. Please try again shortly.",
                    status_code=502,
                    extra={"error_code": "smtp_connection_failed"},
                )
            except smtplib.SMTPException as exc:
                exc_name = type(exc).__name__
                safe_detail = _decode_smtp_error(exc, secrets_to_redact)
                _log_render_smtp(
                    "error",
                    f"[SMTP OTP ERROR] exception={exc_name} host={host} port={port} "
                    f"user={masked_user} message={safe_detail}",
                )
                log_auth_audit("inline_email_otp_send", "smtp_error", "email", email, None, ip_address, exc_name)
                raise AuthServiceError(
                    "Email delivery failed due to an SMTP server error. Please try again shortly.",
                    status_code=502,
                    extra={"error_code": "smtp_error"},
                )
            except (TimeoutError, socket.timeout) as exc:
                exc_name = type(exc).__name__
                safe_detail = _decode_smtp_error(exc, secrets_to_redact)
                _log_render_smtp(
                    "error",
                    f"[EMAIL OTP ERROR] exception={exc_name} host={host} port={port} "
                    f"user={masked_user} message={safe_detail}",
                )
                log_auth_audit("inline_email_otp_send", "email_timeout", "email", email, None, ip_address, exc_name)
                raise AuthServiceError(
                    "Email verification service timed out. Please try again shortly or verify with Mobile Number.",
                    status_code=504,
                    extra={"error_code": "email_timeout", "provider_state": "unavailable"},
                )
            except OSError as exc:
                exc_name = type(exc).__name__
                err_no = getattr(exc, "errno", None)
                safe_detail = _decode_smtp_error(exc, secrets_to_redact)
                _log_render_smtp(
                    "error",
                    f"[EMAIL OTP ERROR] exception={exc_name} errno={err_no} host={host} port={port} "
                    f"user={masked_user} message={safe_detail}",
                )
                log_auth_audit("inline_email_otp_send", "email_network_error", "email", email, None, ip_address, f"{exc_name}:{err_no}")
                raise AuthServiceError(
                    "Email verification service is temporarily unreachable. Please try again shortly or verify with Mobile Number.",
                    status_code=502,
                    extra={"error_code": "email_network_error", "provider_state": "unavailable"},
                )
            except Exception as exc:
                exc_name = type(exc).__name__
                safe_detail = _decode_smtp_error(exc, secrets_to_redact)
                _log_render_smtp(
                    "error",
                    f"[SMTP OTP ERROR] exception={exc_name} host={host} port={port} "
                    f"user={masked_user} message={safe_detail}",
                )
                log_auth_audit("inline_email_otp_send", "smtp_error", "email", email, None, ip_address, exc_name)
                raise AuthServiceError(
                    "Unable to send verification email via SMTP. Check server logs and SMTP configuration.",
                    status_code=502,
                    extra={"error_code": "smtp_unexpected_error"},
                )

        self._supersede_active_challenges("email", email, "inline_email")
        ch = OtpChallenge(
            challenge_uid=challenge_uid,
            user_id=None,
            channel="email",
            purpose="inline_email",
            target=email,
            provider="smtp_direct",
            provider_status=delivery_status,
            provider_ref=otp_digest,
            attempts_used=0,
            max_attempts=max_attempts,
            status="Active",
            ip_address=(ip_address or "")[:64],
            resend_available_at=now + timedelta(seconds=cooldown_sec),
            expires_at=now + timedelta(seconds=expiry_sec),
        )
        db.session.add(ch)
        db.session.commit()
        if delivery_status.startswith("https_"):
            _log_render_smtp(
                "info",
                f"[EMAIL OTP SENT] mode={delivery_status} to={masked_recipient} challenge={ch.challenge_uid}",
            )
        else:
            _log_render_smtp(
                "info",
                f"[SMTP OTP SENT] mode={delivery_status} host={host} port={port} user={masked_user} to={masked_recipient} challenge={ch.challenge_uid}",
            )
        log_auth_audit("inline_email_otp_send", "sent", "email", email, None, ip_address, f"Challenge {ch.challenge_uid} ({delivery_status})")
        return ch

    def verify_inline_smtp_email_otp(
        self, email: str, otp_code: str, ip_address: str = "", purpose: str = "inline_email"
    ) -> Dict[str, Any]:
        """Verify inline 6-digit Email OTP using constant-time HMAC comparison, expiry & attempt limits."""
        token = (otp_code or "").strip()
        if not token or len(token) < 4 or len(token) > 12 or not token.isdigit():
            raise AuthServiceError("Enter the 6-digit OTP code sent to your email.", status_code=400)

        ch = (
            OtpChallenge.query.filter_by(channel="email", target=email, purpose=purpose)
            .filter(OtpChallenge.status.in_(["Active", "Locked", "Expired"]))
            .order_by(OtpChallenge.created_at.desc())
            .first()
        )
        if not ch:
            used_ch = (
                OtpChallenge.query.filter_by(channel="email", target=email, purpose=purpose)
                .filter(OtpChallenge.status.in_(["Verified", "Consumed"]))
                .order_by(OtpChallenge.created_at.desc())
                .first()
            )
            if used_ch:
                raise AuthServiceError(
                    "This OTP has already been verified and cannot be reused. Request a new OTP if needed.",
                    status_code=400,
                )
            raise AuthServiceError("No active verification request found. Click Send OTP first.", status_code=400)

        now = utcnow()
        if ch.status == "Expired" or now > ch.expires_at:
            ch.status = "Expired"
            db.session.commit()
            log_auth_audit("inline_email_otp_verify", "expired", "email", email, None, ip_address)
            raise AuthServiceError("OTP expired. Click Resend to get a new verification code.", status_code=400)

        if ch.status == "Locked" or ch.attempts_used >= ch.max_attempts:
            ch.status = "Locked"
            db.session.commit()
            log_auth_audit("inline_email_otp_verify", "locked", "email", email, None, ip_address)
            raise AuthServiceError("Maximum verification attempts exceeded. Please resend a new OTP.", status_code=429)

        expected_digest = self._inline_otp_digest(ch.challenge_uid, token)
        if not ch.provider_ref or not hmac.compare_digest(ch.provider_ref, expected_digest):
            ch.attempts_used += 1
            if ch.attempts_used >= ch.max_attempts:
                ch.status = "Locked"
            db.session.commit()
            rem = max(0, ch.max_attempts - ch.attempts_used)
            log_auth_audit("inline_email_otp_verify", "incorrect", "email", email, None, ip_address)
            msg = (
                "Maximum attempts exceeded. Please resend a new OTP."
                if ch.status == "Locked"
                else f"Incorrect OTP. {rem} attempt(s) remaining."
            )
            raise AuthServiceError(msg, status_code=429 if ch.status == "Locked" else 400)

        ch.status = "Verified"
        ch.verified_at = now
        db.session.commit()
        log_auth_audit("inline_email_otp_verify", "verified", "email", email, None, ip_address)
        return {"verified": True, "masked_email": mask_email(email)}

    def ensure_direct_twilio_ready(self) -> None:
        readiness = get_provider_readiness()
        if not readiness["twilio_configured"]:
            missing = readiness["channels"]["sms_otp"]["missing"]
            raise ProviderNotConfiguredError(
                "Real SMS OTP provider is not ready: " + "; ".join(missing) + ".",
                missing_services=missing,
            )

    def send_inline_twilio_sms_otp(
        self, phone_e164: str, ip_address: str = "", purpose: str = "inline_sms", user_id: Optional[int] = None
    ) -> Tuple[OtpChallenge, Dict[str, Any]]:
        """Dispatch SMS OTP via Twilio Verify (if TWILIO_VERIFY_SERVICE_SID set) or Twilio Programmable SMS."""
        self.ensure_direct_twilio_ready()
        self.check_send_rate_limit("sms", phone_e164, purpose, ip_address)

        sid = str(current_app.config.get("TWILIO_ACCOUNT_SID", "")).strip()
        tok = str(current_app.config.get("TWILIO_AUTH_TOKEN", "")).strip()
        from_num = (
            str(current_app.config.get("TWILIO_FROM_NUMBER", "")).strip()
            or str(current_app.config.get("TWILIO_PHONE_NUMBER", "")).strip()
        )
        msg_svc = str(current_app.config.get("TWILIO_MESSAGING_SERVICE_SID", "")).strip()
        verify_svc = str(current_app.config.get("TWILIO_VERIFY_SERVICE_SID", "")).strip()

        now = utcnow()
        expiry_sec = int(current_app.config.get("OTP_EXPIRY_SECONDS") or 300)
        cooldown_sec = int(current_app.config.get("OTP_RESEND_COOLDOWN_SECONDS") or 60)
        max_attempts = int(current_app.config.get("OTP_MAX_ATTEMPTS") or 5)
        challenge_uid = uuid.uuid4().hex

        if verify_svc:
            _log_render_smtp(
                "info",
                f"[SMS OTP SEND] provider=twilio_verify to={mask_phone(phone_e164)} verify_sid_prefix={verify_svc[:4]}...",
            )
            try:
                resp = requests.post(
                    f"https://verify.twilio.com/v2/Services/{verify_svc}/Verifications",
                    auth=(sid, tok),
                    data={"To": phone_e164, "Channel": "sms"},
                    timeout=self.TIMEOUT_SECONDS,
                )
            except requests.RequestException as exc:
                exc_name = type(exc).__name__
                safe_exc = _redact_secrets(str(exc), [tok])
                _log_render_smtp(
                    "error",
                    f"[SMS OTP ERROR] provider=twilio_verify exception={exc_name} to={mask_phone(phone_e164)} message={safe_exc}",
                )
                log_auth_audit("inline_sms_otp_send", "provider_error", "sms", phone_e164, user_id, ip_address, exc_name)
                raise AuthServiceError(
                    "Could not reach Twilio Verify API. Check network connectivity and credentials.",
                    status_code=502,
                    extra={"error_code": "twilio_network_error", "provider": "twilio_verify"},
                )

            if resp.status_code not in (200, 201):
                raw_err = self._extract_error(resp, "Twilio Verify could not accept the SMS request.")
                tw_code = ""
                try:
                    tw_code = str((resp.json() or {}).get("code") or "")
                except Exception:
                    tw_code = ""
                safe_err = _redact_secrets(raw_err, [tok])
                low_err = safe_err.lower()
                err_code = "twilio_delivery_failed"
                provider_state = "unavailable"
                mapped_status = 502 if resp.status_code >= 500 else 400
                if any(k in low_err for k in ("verified tester", "during trial", "unverified", "21608")) or tw_code == "21608":
                    err_msg = (
                        f"Twilio Trial restriction: {phone_e164} must be added as a verified tester / Verified Caller ID "
                        "in your Twilio Console before receiving SMS OTPs, or upgrade your Twilio account for unrestricted delivery."
                    )
                    err_code = "twilio_trial_unverified"
                    provider_state = "trial_restricted"
                    mapped_status = 403
                elif resp.status_code == 401 or tw_code == "20003" or "authenticate" in low_err:
                    err_msg = "Twilio authentication failed. Verify TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN in server environment variables."
                    err_code = "twilio_auth_failed"
                    provider_state = "unavailable"
                    mapped_status = 401
                elif resp.status_code == 429 or tw_code in ("20429", "60203") or "max send attempts" in low_err:
                    err_msg = "Too many SMS OTP requests for this number. Please wait before requesting another code."
                    err_code = "twilio_rate_limited"
                    provider_state = "restricted"
                    mapped_status = 429
                elif any(k in low_err for k in ("balance", "insufficient", "funds", "not active", "suspended")) or tw_code in ("20005", "21606"):
                    err_msg = "Twilio account has insufficient balance or requires upgrade/billing setup at console.twilio.com."
                    err_code = "twilio_insufficient_balance"
                    provider_state = "configuration_required"
                    mapped_status = 402
                elif tw_code in ("21408", "21612", "30007", "30034", "60205", "60605") or any(k in low_err for k in ("permission", "geo", "blocked", "dlt", "regulatory", "country")):
                    err_msg = (
                        "SMS delivery is blocked for this destination country or regulatory/DLT policy. "
                        "Enable the country in Twilio Console -> Verify -> Settings -> Geo Permissions "
                        "(and ensure Indian DLT compliance if sending to +91): " + safe_err
                    )
                    err_code = "twilio_geo_restricted"
                    provider_state = "restricted"
                    mapped_status = 403
                elif any(k in low_err for k in ("invalid", "60200", "21211", "not a valid")) or tw_code in ("21211", "60200"):
                    err_msg = "Invalid mobile number. Enter a valid 10-digit Indian mobile number (+91) or E.164 international number."
                    err_code = "twilio_invalid_number"
                    provider_state = ""
                    mapped_status = 400
                else:
                    err_msg = safe_err
                _log_render_smtp(
                    "error",
                    f"[SMS OTP ERROR] provider=twilio_verify status={resp.status_code} twilio_code={tw_code or 'none'} "
                    f"code={err_code} to={mask_phone(phone_e164)} message={safe_err}",
                )
                log_auth_audit("inline_sms_otp_send", "failed", "sms", phone_e164, user_id, ip_address, f"{err_code}:{tw_code}")
                extra_info: Dict[str, Any] = {
                    "error_code": err_code,
                    "provider": "twilio_verify",
                    "upstream_status": resp.status_code,
                }
                if tw_code:
                    extra_info["twilio_code"] = tw_code
                if provider_state:
                    extra_info["provider_state"] = provider_state
                raise AuthServiceError(err_msg, status_code=mapped_status, extra=extra_info)

            res_json = resp.json() if resp.content else {}
            tw_status = str(res_json.get("status", "pending")).lower()
            ver_sid = str(res_json.get("sid") or verify_svc)
            if tw_status in ("failed", "undelivered", "canceled"):
                _log_render_smtp(
                    "error",
                    f"[SMS OTP ERROR] provider=twilio_verify status={tw_status} to={mask_phone(phone_e164)}",
                )
                raise AuthServiceError(
                    f"Twilio Verify reported delivery status '{tw_status}'. Please check the mobile number and try again.",
                    status_code=502,
                    extra={"error_code": "twilio_delivery_failed", "provider": "twilio_verify", "delivery_status": tw_status},
                )

            self._supersede_active_challenges("sms", phone_e164, purpose)
            ch = OtpChallenge(
                challenge_uid=challenge_uid,
                user_id=user_id,
                channel="sms",
                purpose=purpose,
                target=phone_e164,
                provider="twilio_verify",
                provider_status=tw_status,
                provider_ref=ver_sid,
                attempts_used=0,
                max_attempts=max_attempts,
                status="Active",
                ip_address=(ip_address or "")[:64],
                resend_available_at=now + timedelta(seconds=cooldown_sec),
                expires_at=now + timedelta(seconds=expiry_sec),
            )
            db.session.add(ch)
            db.session.commit()
            _log_render_smtp(
                "info",
                f"[SMS OTP SENT] provider=twilio_verify status={tw_status} to={mask_phone(phone_e164)} challenge={ch.challenge_uid}",
            )
            log_auth_audit("inline_sms_otp_send", "accepted", "sms", phone_e164, user_id, ip_address, f"Twilio Verify {ch.challenge_uid}")
            return ch, {
                "delivery_status": tw_status,
                "provider_accepted": True,
                "delivery_confirmed": tw_status == "delivered",
                "verification_sid": ver_sid,
            }

        otp_code = f"{secrets.randbelow(900000) + 100000}"
        otp_digest = self._inline_otp_digest(challenge_uid, otp_code)

        body_text = (
            f"Agentic AI Event Planner: Your mobile verification OTP is {otp_code}. "
            f"Valid for {max(1, expiry_sec // 60)} minutes. Do not share."
        )
        form_data: Dict[str, str] = {"To": phone_e164, "Body": body_text}
        if msg_svc:
            form_data["MessagingServiceSid"] = msg_svc
        else:
            form_data["From"] = from_num

        _log_render_smtp(
            "info",
            f"[SMS OTP SEND] provider=twilio_direct to={mask_phone(phone_e164)} has_from={bool(from_num)} has_msg_svc={bool(msg_svc)}",
        )
        try:
            resp = requests.post(
                f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json",
                auth=(sid, tok),
                data=form_data,
                timeout=self.TIMEOUT_SECONDS,
            )
        except requests.RequestException as exc:
            exc_name = type(exc).__name__
            safe_exc = _redact_secrets(str(exc), [tok, otp_code])
            _log_render_smtp(
                "error",
                f"[SMS OTP ERROR] provider=twilio_direct exception={exc_name} to={mask_phone(phone_e164)} message={safe_exc}",
            )
            log_auth_audit("inline_sms_otp_send", "provider_error", "sms", phone_e164, user_id, ip_address, exc_name)
            raise AuthServiceError(
                "Could not reach Twilio SMS API. Verify network connectivity and credentials.",
                status_code=502,
                extra={"error_code": "twilio_network_error", "provider": "twilio_direct"},
            )

        if resp.status_code not in (200, 201):
            raw_err = self._extract_error(resp, "Twilio could not accept the SMS request.")
            tw_code = ""
            try:
                tw_code = str((resp.json() or {}).get("code") or "")
            except Exception:
                tw_code = ""
            safe_err = _redact_secrets(raw_err, [tok, otp_code])
            low_err = safe_err.lower()
            err_code = "twilio_delivery_failed"
            provider_state = "unavailable"
            mapped_status = 502 if resp.status_code >= 500 else 400
            if "predefined sms templates" in low_err:
                err_msg = (
                    f"{safe_err} On a Twilio Trial account, configure TWILIO_VERIFY_SERVICE_SID (VA...) "
                    "and add the recipient as a Verified Caller ID, or upgrade your Twilio account."
                )
                err_code = "twilio_trial_template"
                provider_state = "restricted"
                mapped_status = 403
            elif any(k in low_err for k in ("verified tester", "during trial", "unverified", "21608")) or tw_code == "21608":
                err_msg = (
                    f"Twilio Trial restriction: {phone_e164} must be verified in Twilio Console -> "
                    "Verified Caller IDs before receiving SMS OTPs, or upgrade your Twilio account for unrestricted production delivery."
                )
                err_code = "twilio_trial_unverified"
                provider_state = "trial_restricted"
                mapped_status = 403
            elif resp.status_code == 401 or tw_code == "20003" or "authenticate" in low_err:
                err_msg = "Twilio authentication failed. Verify TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN."
                err_code = "twilio_auth_failed"
                provider_state = "unavailable"
                mapped_status = 401
            elif resp.status_code == 429 or tw_code == "20429":
                err_msg = "Twilio SMS rate limit reached. Please wait a moment and try again."
                err_code = "twilio_rate_limited"
                provider_state = "restricted"
                mapped_status = 429
            elif any(k in low_err for k in ("balance", "insufficient", "funds", "suspended")) or tw_code == "20005":
                err_msg = "Twilio account has insufficient balance or requires billing setup at console.twilio.com."
                err_code = "twilio_insufficient_balance"
                provider_state = "configuration_required"
                mapped_status = 402
            elif tw_code in ("21408", "21612", "30007", "30034") or any(k in low_err for k in ("permission", "geo", "dlt", "regulatory", "country")):
                err_msg = f"SMS delivery restricted for this destination country or Indian DLT/regulatory policy (check Twilio Geo Permissions & sender setup): {safe_err}"
                err_code = "twilio_geo_restricted"
                provider_state = "restricted"
                mapped_status = 403
            elif any(k in low_err for k in ("21211", "invalid", "not a valid")) or tw_code == "21211":
                err_msg = "Invalid mobile number. Enter a valid 10-digit Indian mobile number (+91) or E.164 international number."
                err_code = "twilio_invalid_number"
                provider_state = ""
                mapped_status = 400
            else:
                err_msg = safe_err
            _log_render_smtp(
                "error",
                f"[SMS OTP ERROR] provider=twilio_direct status={resp.status_code} twilio_code={tw_code or 'none'} "
                f"code={err_code} to={mask_phone(phone_e164)} message={safe_err}",
            )
            log_auth_audit("inline_sms_otp_send", "failed", "sms", phone_e164, user_id, ip_address, f"{err_code}:{tw_code}")
            extra_info = {
                "error_code": err_code,
                "provider": "twilio_direct",
                "upstream_status": resp.status_code,
            }
            if tw_code:
                extra_info["twilio_code"] = tw_code
            if provider_state:
                extra_info["provider_state"] = provider_state
            raise AuthServiceError(err_msg, status_code=mapped_status, extra=extra_info)

        res_json = resp.json() if resp.content else {}
        tw_status = str(res_json.get("status", "queued")).lower()
        msg_sid = str(res_json.get("sid") or "")
        if tw_status in ("failed", "undelivered"):
            err_detail = str(res_json.get("error_message") or f"Twilio message status: {tw_status}")
            _log_render_smtp(
                "error",
                f"[SMS OTP ERROR] provider=twilio_direct status={tw_status} sid={msg_sid} to={mask_phone(phone_e164)} message={err_detail}",
            )
            raise AuthServiceError(
                f"SMS delivery failed ({tw_status}): {err_detail}",
                status_code=502,
                extra={"error_code": "twilio_delivery_failed", "provider": "twilio_direct", "delivery_status": tw_status},
            )

        self._supersede_active_challenges("sms", phone_e164, purpose)
        ch = OtpChallenge(
            challenge_uid=challenge_uid,
            user_id=user_id,
            channel="sms",
            purpose=purpose,
            target=phone_e164,
            provider="twilio_direct",
            provider_status=tw_status,
            provider_ref=otp_digest,
            attempts_used=0,
            max_attempts=max_attempts,
            status="Active",
            ip_address=(ip_address or "")[:64],
            resend_available_at=now + timedelta(seconds=cooldown_sec),
            expires_at=now + timedelta(seconds=expiry_sec),
        )
        db.session.add(ch)
        db.session.commit()
        _log_render_smtp(
            "info",
            f"[SMS OTP SENT] provider=twilio_direct status={tw_status} sid={msg_sid} to={mask_phone(phone_e164)} challenge={ch.challenge_uid}",
        )
        log_auth_audit("inline_sms_otp_send", "accepted", "sms", phone_e164, user_id, ip_address, f"Twilio challenge {ch.challenge_uid}")
        return ch, {
            "delivery_status": tw_status,
            "provider_accepted": tw_status in ("queued", "accepted", "sending", "sent", "delivered"),
            "delivery_confirmed": tw_status == "delivered",
            "message_sid": msg_sid,
        }

    def check_twilio_message_delivery(self, message_sid: str = "", verification_sid: str = "") -> Dict[str, Any]:
        """Inspect actual Twilio message/verification delivery status (queued/sent/delivered/failed/undelivered)."""
        sid = str(current_app.config.get("TWILIO_ACCOUNT_SID", "")).strip()
        tok = str(current_app.config.get("TWILIO_AUTH_TOKEN", "")).strip()
        verify_svc = str(current_app.config.get("TWILIO_VERIFY_SERVICE_SID", "")).strip()
        if not sid or not tok:
            return {"reachable": False, "delivery_status": "unknown", "sms_accepted": False, "delivery_confirmed": False}

        try:
            if message_sid and message_sid.startswith("SM"):
                resp = requests.get(
                    f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages/{message_sid}.json",
                    auth=(sid, tok),
                    timeout=6,
                )
                if resp.status_code == 200:
                    data = resp.json() or {}
                    st = str(data.get("status") or "unknown").lower()
                    return {
                        "reachable": True,
                        "delivery_status": st,
                        "sms_accepted": st in ("queued", "accepted", "sending", "sent", "delivered"),
                        "delivery_confirmed": st == "delivered",
                        "failed": st in ("failed", "undelivered"),
                        "error_code": data.get("error_code"),
                        "error_message": data.get("error_message") or "",
                    }
            elif verification_sid and verification_sid.startswith("VE") and verify_svc:
                resp = requests.get(
                    f"https://verify.twilio.com/v2/Services/{verify_svc}/Verifications/{verification_sid}",
                    auth=(sid, tok),
                    timeout=6,
                )
                if resp.status_code == 200:
                    data = resp.json() or {}
                    st = str(data.get("status") or "pending").lower()
                    return {
                        "reachable": True,
                        "delivery_status": st,
                        "sms_accepted": st in ("pending", "approved"),
                        "delivery_confirmed": st == "approved",
                        "failed": st in ("canceled", "failed", "expired"),
                        "error_code": None,
                        "error_message": "",
                    }
        except requests.RequestException as exc:
            _log_render_smtp("warning", f"[SMS DELIVERY CHECK ERROR] exception={type(exc).__name__}")
        return {"reachable": False, "delivery_status": "unknown", "sms_accepted": False, "delivery_confirmed": False}

    def verify_inline_twilio_sms_otp(
        self, phone_e164: str, otp_code: str, ip_address: str = "", purpose: str = "inline_sms"
    ) -> Dict[str, Any]:
        """Verify inline 6-digit SMS OTP via Twilio Verify API or constant-time HMAC check."""
        token = (otp_code or "").strip()
        if not token or len(token) < 4 or len(token) > 12 or not token.isdigit():
            raise AuthServiceError("Enter the 6-digit OTP code sent to your mobile.", status_code=400)

        ch = (
            OtpChallenge.query.filter_by(channel="sms", target=phone_e164, purpose=purpose)
            .filter(OtpChallenge.status.in_(["Active", "Locked", "Expired"]))
            .order_by(OtpChallenge.created_at.desc())
            .first()
        )
        if not ch:
            used_ch = (
                OtpChallenge.query.filter_by(channel="sms", target=phone_e164, purpose=purpose)
                .filter(OtpChallenge.status.in_(["Verified", "Consumed"]))
                .order_by(OtpChallenge.created_at.desc())
                .first()
            )
            if used_ch:
                raise AuthServiceError(
                    "Not verified: This SMS OTP has already been used. Request a new OTP if needed.",
                    status_code=400,
                )
            raise AuthServiceError("No active mobile OTP request found. Click Send OTP first.", status_code=400)

        now = utcnow()
        if ch.status == "Expired" or now > ch.expires_at:
            ch.status = "Expired"
            db.session.commit()
            log_auth_audit("inline_sms_otp_verify", "expired", "sms", phone_e164, None, ip_address)
            raise AuthServiceError("Not verified: OTP expired. Click Resend for a new SMS code.", status_code=400)

        if ch.status == "Locked" or ch.attempts_used >= ch.max_attempts:
            ch.status = "Locked"
            db.session.commit()
            log_auth_audit("inline_sms_otp_verify", "locked", "sms", phone_e164, None, ip_address)
            raise AuthServiceError("Maximum verification attempts exceeded. Please resend a new OTP.", status_code=429)

        if ch.provider == "twilio_verify":
            sid = str(current_app.config.get("TWILIO_ACCOUNT_SID", "")).strip()
            tok = str(current_app.config.get("TWILIO_AUTH_TOKEN", "")).strip()
            verify_svc = str(current_app.config.get("TWILIO_VERIFY_SERVICE_SID", "")).strip()
            try:
                resp = requests.post(
                    f"https://verify.twilio.com/v2/Services/{verify_svc}/VerificationCheck",
                    auth=(sid, tok),
                    data={"To": phone_e164, "Code": token},
                    timeout=self.TIMEOUT_SECONDS,
                )
            except requests.RequestException:
                raise AuthServiceError("Could not reach Twilio Verify API. Please retry.", status_code=502)

            res_json = resp.json() if resp.content else {}
            tw_check_code = str(res_json.get("code") or "")
            if resp.status_code == 404 or tw_check_code == "20404":
                ch.status = "Expired"
                db.session.commit()
                log_auth_audit("inline_sms_otp_verify", "expired", "sms", phone_e164, None, ip_address, "twilio_20404")
                raise AuthServiceError(
                    "Not verified: OTP expired or already used. Click Resend for a new SMS code.",
                    status_code=400,
                )
            if resp.status_code == 429 or tw_check_code == "60202":
                ch.status = "Locked"
                db.session.commit()
                log_auth_audit("inline_sms_otp_verify", "locked", "sms", phone_e164, None, ip_address, "twilio_60202")
                raise AuthServiceError(
                    "Not verified: Maximum verification attempts exceeded. Please resend a new OTP.",
                    status_code=429,
                )
            if resp.status_code not in (200, 201) or str(res_json.get("status", "")).lower() != "approved":
                ch.attempts_used += 1
                if ch.attempts_used >= ch.max_attempts:
                    ch.status = "Locked"
                db.session.commit()
                rem = max(0, ch.max_attempts - ch.attempts_used)
                log_auth_audit("inline_sms_otp_verify", "incorrect", "sms", phone_e164, None, ip_address)
                msg = (
                    "Not verified: Maximum attempts exceeded. Please resend a new OTP."
                    if ch.status == "Locked"
                    else f"Not verified: Incorrect OTP. {rem} attempt(s) remaining."
                )
                raise AuthServiceError(msg, status_code=429 if ch.status == "Locked" else 400)
        else:
            expected_digest = self._inline_otp_digest(ch.challenge_uid, token)
            if not ch.provider_ref or not hmac.compare_digest(ch.provider_ref, expected_digest):
                ch.attempts_used += 1
                if ch.attempts_used >= ch.max_attempts:
                    ch.status = "Locked"
                db.session.commit()
                rem = max(0, ch.max_attempts - ch.attempts_used)
                log_auth_audit("inline_sms_otp_verify", "incorrect", "sms", phone_e164, None, ip_address)
                msg = (
                    "Not verified: Maximum attempts exceeded. Please resend a new OTP."
                    if ch.status == "Locked"
                    else f"Not verified: Incorrect OTP. {rem} attempt(s) remaining."
                )
                raise AuthServiceError(msg, status_code=429 if ch.status == "Locked" else 400)

        ch.status = "Verified"
        ch.verified_at = now
        db.session.commit()
        log_auth_audit("inline_sms_otp_verify", "verified", "sms", phone_e164, None, ip_address)
        return {"verified": True, "phone": phone_e164, "masked_phone": mask_phone(phone_e164)}
