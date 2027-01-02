"""Server-side external provider credential inspection & live Supabase channel probing (never exposes secrets)."""

import hashlib
import os
import re
import smtplib
import socket
import ssl
import time
from typing import Any, Dict, List, Optional, Tuple
from dotenv import dotenv_values
import requests
from flask import current_app
from backend.config import BASE_DIR
from backend.utils.helpers import mask_email

_RESEND_PROBE_CACHE: Dict[str, Tuple[float, Dict[str, Any]]] = {}
_BREVO_PROBE_CACHE: Dict[str, Tuple[float, Dict[str, Any]]] = {}
_TWILIO_PROBE_CACHE: Dict[str, Tuple[float, Dict[str, Any]]] = {}
_SMTP_PROBE_CACHE: Dict[str, Tuple[float, Dict[str, Any]]] = {}
_RESEND_PROBE_TTL_SECONDS = 30.0
_EMAIL_ADDR_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_DISALLOWED_RESEND_DOMAINS = frozenset({
    "resend.dev",
    "gmail.com",
    "googlemail.com",
    "yahoo.com",
    "yahoo.in",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "icloud.com",
    "proton.me",
    "protonmail.com",
    "example.com",
    "yourdomain.com",
})


CREDENTIAL_SPECS = [
    ("SUPABASE_URL", "Supabase project URL (https://<ref>.supabase.co)", "Supabase Auth", False),
    ("SUPABASE_ANON_KEY", "Supabase anon / publishable key", "Supabase Auth", False),
    ("SUPABASE_SERVICE_ROLE_KEY", "Supabase service-role / secret key", "Supabase Admin & Profile Sync", True),
    ("SMTP_HOST", "Gmail SMTP host (smtp.gmail.com)", "Email OTP / Gmail SMTP", False),
    ("SMTP_PORT", "Gmail SMTP STARTTLS port (587)", "Email OTP / Gmail SMTP", False),
    ("SMTP_USERNAME", "Gmail SMTP sender username (e.g. pallapuanusha21@gmail.com)", "Email OTP / Gmail SMTP", False),
    ("SMTP_PASSWORD", "16-character Gmail App Password", "Email OTP / Gmail SMTP", True),
    ("SMTP_FROM_EMAIL", "Gmail SMTP From email address", "Email OTP / Gmail SMTP", False),
    ("RESEND_API_KEY", "Optional Resend API key (verified custom domain only)", "Email OTP / Optional HTTPS", True),
    ("RESEND_FROM_EMAIL", "Optional Resend custom-domain sender", "Email OTP / Optional HTTPS", False),
    ("TWILIO_ACCOUNT_SID", "Twilio Account SID (AC...)", "SMS OTP / Twilio", False),
    ("TWILIO_AUTH_TOKEN", "Twilio Auth Token", "SMS OTP / Twilio", True),
    ("TWILIO_FROM_NUMBER", "Twilio Verify Service SID (VA...) or Twilio sender number (+...)", "SMS OTP / Twilio", False),
    ("GEMINI_API_KEY", "Gemini API key", "Generative AI", True),
    ("OPENAI_API_KEY", "OpenAI API key (optional if Gemini used)", "Generative AI", True),
    ("OPENROUTER_API_KEY", "OpenRouter API key (powers RAG + Live DB Chatbot)", "RAG Chatbot LLM", True),
    ("EXTERNAL_SEARCH_API_KEY", "External Search API key", "Live Venue Search", True),
    ("MERCHANT_UPI_ID", "Merchant UPI ID (optional; Copy button shown when set)", "UPI QR Payment", False),
    ("ADMIN_EMAILS", "Comma-separated admin email addresses for payment verification", "Admin Access", False),
]

SMTP_ENV_KEYS = (
    "RESEND_API_KEY",
    "EMAIL_FROM",
    "RESEND_FROM_EMAIL",
    "BREVO_API_KEY",
    "BREVO_FROM_EMAIL",
    "GMAIL_WEBHOOK_URL",
    "GMAIL_WEBHOOK_SECRET",
    "SMTP_HOST",
    "SMTP_PORT",
    "SMTP_USERNAME",
    "SMTP_PASSWORD",
    "SMTP_FROM_EMAIL",
    "SMTP_USE_TLS",
)


def sanitize_env_value(value: Any) -> str:
    """Strip surrounding whitespace and accidental single/double quotes from an env value."""
    cleaned = str(value if value is not None else "").strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in ("'", '"'):
        cleaned = cleaned[1:-1].strip()
    return cleaned


def _is_placeholder_secret(value: str) -> bool:
    """Detect template/example placeholder strings so they are never treated as live credentials."""
    low = (value or "").strip().lower()
    if not low:
        return True
    placeholder_tokens = (
        "your_actual",
        "your-actual",
        "your_api_key",
        "your-api-key",
        "placeholder",
        "changeme",
        "replace_me",
        "example.com",
        "yourdomain.com",
        "<",
        ">",
    )
    return any(tok in low for tok in placeholder_tokens)


def sanitize_resend_api_key(value: Any) -> str:
    """Normalize RESEND_API_KEY by stripping quotes, accidental 'RESEND_API_KEY=' or 'Bearer ' prefixes, and whitespace."""
    cleaned = sanitize_env_value(value)
    if cleaned.upper().startswith("RESEND_API_KEY="):
        cleaned = sanitize_env_value(cleaned.split("=", 1)[1])
    if cleaned.lower().startswith("bearer "):
        cleaned = sanitize_env_value(cleaned[7:])
    return "".join(cleaned.split())


def sanitize_brevo_api_key(value: Any) -> str:
    """Normalize BREVO_API_KEY by stripping quotes, accidental 'BREVO_API_KEY=' / 'api-key:' / 'Bearer ' prefixes, and whitespace."""
    cleaned = sanitize_env_value(value)
    if cleaned.upper().startswith("BREVO_API_KEY="):
        cleaned = sanitize_env_value(cleaned.split("=", 1)[1])
    if cleaned.lower().startswith("api-key:"):
        cleaned = sanitize_env_value(cleaned.split(":", 1)[1])
    if cleaned.lower().startswith("bearer "):
        cleaned = sanitize_env_value(cleaned[7:])
    return "".join(cleaned.split())


def validate_brevo_api_key_format(key: str) -> Tuple[bool, str]:
    """Validate BREVO_API_KEY format without exposing the key."""
    if not key or _is_placeholder_secret(key):
        return False, "missing_or_placeholder"
    if any(ch in key for ch in ("...", "…", "•", "*")):
        return False, "masked_or_truncated"
    if key.startswith("xsmtpsib-"):
        return False, "smtp_key_instead_of_api_key"
    if not key.startswith("xkeysib-"):
        return False, "missing_xkeysib_prefix"
    if len(key) < 30:
        return False, "too_short"
    return True, ""


def probe_brevo_api_key(api_key: str) -> Dict[str, Any]:
    """Verify BREVO_API_KEY against Brevo REST API v3 without sending any email (cached briefly by SHA-256 hash)."""
    fmt_ok, issue = validate_brevo_api_key_format(api_key)
    if not fmt_ok:
        msg_map = {
            "smtp_key_instead_of_api_key": (
                "BREVO_API_KEY starts with 'xsmtpsib-' (a Brevo SMTP key). Generate a REST API v3 key "
                "(starts with 'xkeysib-') in Brevo -> SMTP & API -> API Keys and update BREVO_API_KEY."
            ),
            "masked_or_truncated": (
                "BREVO_API_KEY appears truncated or masked. Generate a new full API v3 key (starts with 'xkeysib-') "
                "in Brevo -> SMTP & API -> API Keys."
            ),
            "missing_xkeysib_prefix": (
                "BREVO_API_KEY format is invalid (Brevo REST API v3 keys must start with 'xkeysib-')."
            ),
            "too_short": "BREVO_API_KEY appears incomplete. Paste the full Brevo API v3 key into server environment variables.",
        }
        return {
            "reachable": False,
            "valid": False,
            "issue": issue,
            "error": msg_map.get(issue, "BREVO_API_KEY is missing or invalid."),
        }

    key_hash = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
    now = time.monotonic()
    cached = _BREVO_PROBE_CACHE.get(key_hash)
    if cached and (now - cached[0]) < _RESEND_PROBE_TTL_SECONDS:
        return cached[1]

    try:
        resp = requests.get(
            "https://api.brevo.com/v3/account",
            headers={"api-key": api_key, "accept": "application/json"},
            timeout=4,
        )
        body_text = (resp.text or "").lower()
        if resp.status_code == 200:
            result = {"reachable": True, "valid": True, "scope": "full_access", "error": ""}
        elif resp.status_code == 403 and ("permission_denied" in body_text or "not authorized for resource" in body_text):
            # Brevo authenticated the key; transactional-only API keys simply do not have /v3/account read scope
            result = {"reachable": True, "valid": True, "scope": "transactional_only", "error": ""}
        elif resp.status_code == 401:
            result = {
                "reachable": True,
                "valid": False,
                "scope": "invalid",
                "error": (
                    "Brevo API authentication failed (HTTP 401: Key not found). Copy the exact active API v3 key "
                    "(starts with 'xkeysib-') from Brevo -> SMTP & API -> API Keys into Render Environment Variables."
                ),
            }
        else:
            result = {"reachable": True, "valid": None, "scope": "unknown", "error": ""}
    except requests.RequestException:
        return {"reachable": False, "valid": None, "scope": "unreachable", "error": ""}

    _BREVO_PROBE_CACHE[key_hash] = (now, result)
    return result


def validate_resend_api_key_format(key: str) -> Tuple[bool, str]:
    """Validate RESEND_API_KEY format without ever exposing the key itself."""
    if not key or _is_placeholder_secret(key):
        return False, "missing_or_placeholder"
    if any(ch in key for ch in ("...", "…", "•", "*")):
        return False, "masked_or_truncated"
    if not key.startswith("re_"):
        return False, "missing_re_prefix"
    if len(key) < 20:
        return False, "too_short"
    return True, ""


def _extract_bare_email(raw_email: str) -> str:
    cleaned = sanitize_env_value(raw_email)
    if "<" in cleaned and ">" in cleaned:
        return cleaned.split("<", 1)[1].split(">", 1)[0].strip()
    return cleaned


def validate_resend_from_email(raw_from: Any) -> Tuple[bool, str, str, str, str]:
    """
    Validate RESEND_FROM_EMAIL / EMAIL_FROM for Resend delivery.
    Returns (can_send, mode, error_message, bare_email, formatted_from_header).
    Modes:
      - 'available': custom verified-capable domain (can deliver to any recipient once DNS verified)
      - 'testing_only': Resend's onboarding@resend.dev sandbox sender (only authorized owner email)
      - 'unavailable': unset, malformed, or unverifiable public webmail (@gmail.com, etc.)
    """
    cleaned = sanitize_env_value(raw_from)
    if not cleaned:
        return (
            False,
            "unavailable",
            "RESEND_FROM_EMAIL (or EMAIL_FROM) is not configured. Verify a domain at resend.com/domains and set RESEND_FROM_EMAIL to an address on that domain.",
            "",
            "",
        )

    bare = _extract_bare_email(cleaned).lower()
    if not _EMAIL_ADDR_RE.match(bare):
        return (
            False,
            "unavailable",
            "RESEND_FROM_EMAIL is not a valid email address. Use format 'Agentic AI Event Planner <noreply@yourdomain.com>'.",
            "",
            "",
        )

    domain = bare.split("@", 1)[1].lower()
    if domain == "resend.dev" or domain.endswith(".resend.dev"):
        return (
            False,
            "unavailable",
            "Resend sandbox sender (resend.dev) is disabled because it cannot deliver OTPs to other users. Configure Gmail SMTP (SMTP_HOST, SMTP_PORT, SMTP_USERNAME, SMTP_PASSWORD, SMTP_FROM_EMAIL) or a verified custom domain.",
            bare,
            "",
        )
    if domain in _DISALLOWED_RESEND_DOMAINS or domain.endswith(".local") or "verified-email@" in bare:
        return (
            False,
            "unavailable",
            f"Public/unverifiable domain '{domain}' cannot be used as a Resend sender. Use Gmail SMTP (SMTP_HOST, SMTP_USERNAME, SMTP_PASSWORD, SMTP_FROM_EMAIL) or a verified custom domain.",
            bare,
            "",
        )

    formatted = cleaned if ("<" in cleaned and ">" in cleaned) else f"Agentic AI Event Planner <{bare}>"
    return True, "configured", "", bare, formatted


def _is_valid_twilio_sender(verify_sid: str, msg_sid: str, phone_num: str) -> Tuple[bool, str]:
    """Validate configured Twilio sender (Verify Service VA..., Messaging Service MG..., or E.164 TWILIO_PHONE_NUMBER)."""
    if verify_sid:
        if verify_sid.startswith("VA") and len(verify_sid) >= 10:
            return True, ""
        return False, "TWILIO_VERIFY_SERVICE_SID must start with 'VA'."
    if msg_sid:
        if msg_sid.startswith("MG") and len(msg_sid) >= 10:
            return True, ""
        return False, "TWILIO_MESSAGING_SERVICE_SID must start with 'MG'."
    if phone_num:
        if re.match(r"^\+[1-9]\d{6,14}$", phone_num):
            return True, ""
        return False, "TWILIO_PHONE_NUMBER must be a valid E.164 Twilio phone number (e.g. +14155550100)."
    return False, "Configure TWILIO_PHONE_NUMBER, TWILIO_MESSAGING_SERVICE_SID (MG...), or TWILIO_VERIFY_SERVICE_SID (VA...)."


def probe_twilio_account(
    account_sid: str,
    auth_token: str,
    has_verify_service: bool = False,
    verify_service_sid: str = "",
) -> Dict[str, Any]:
    """
    Probe Twilio Account status, optional Verify Service validity, and informational balance.
    Maps cleanly into the 5 production SMS states:
      - 'available': Active Paid (Full) Twilio account with approved sender & positive balance
      - 'trial_restricted': Active Trial Twilio account (verified tester recipients only)
      - 'restricted': Geographic / regulatory / sender restrictions
      - 'configuration_required': Account upgrade/funding or sender setup incomplete
      - 'unavailable': Missing credentials, invalid auth (401/403), or inactive/suspended account
    """
    if not account_sid or not auth_token:
        return {
            "reachable": False,
            "valid": False,
            "credentials_configured": False,
            "is_trial": False,
            "verified_recipient_required": False,
            "insufficient_balance": False,
            "production_ready": False,
            "state": "unavailable",
            "error": "Twilio credentials missing.",
        }

    key_hash = hashlib.sha256(
        f"{account_sid}:{auth_token}:{int(bool(has_verify_service))}:{verify_service_sid}".encode("utf-8")
    ).hexdigest()
    now = time.monotonic()
    cached = _TWILIO_PROBE_CACHE.get(key_hash)
    if cached and (now - cached[0]) < _RESEND_PROBE_TTL_SECONDS:
        return cached[1]

    try:
        resp = requests.get(
            f"https://api.twilio.com/2010-04-01/Accounts/{account_sid}.json",
            auth=(account_sid, auth_token),
            timeout=4,
        )
        if resp.status_code == 200:
            data = resp.json() or {}
            acct_type = str(data.get("type") or "").strip()
            acct_status = str(data.get("status") or "active").strip().lower()
            is_trial = acct_type.lower() == "trial"

            # Fetch balance strictly as informational metadata — never as sole availability blocker
            balance_val: Optional[float] = None
            balance_currency = "USD"
            try:
                bal_resp = requests.get(
                    f"https://api.twilio.com/2010-04-01/Accounts/{account_sid}/Balance.json",
                    auth=(account_sid, auth_token),
                    timeout=4,
                )
                if bal_resp.status_code == 200:
                    bal_data = bal_resp.json() or {}
                    if bal_data.get("balance") is not None:
                        balance_val = float(bal_data.get("balance"))
                        balance_currency = str(bal_data.get("currency") or "USD").strip()
            except (requests.RequestException, ValueError, TypeError):
                balance_val = None

            # Always validate Twilio Verify Service SID when configured (no separate sender phone number required)
            verify_service_valid: Optional[bool] = None
            verify_service_name = ""
            if verify_service_sid and verify_service_sid.startswith("VA"):
                try:
                    v_resp = requests.get(
                        f"https://verify.twilio.com/v2/Services/{verify_service_sid}",
                        auth=(account_sid, auth_token),
                        timeout=4,
                    )
                    if v_resp.status_code == 200:
                        verify_service_valid = True
                        verify_service_name = str((v_resp.json() or {}).get("friendly_name") or "").strip()
                    elif v_resp.status_code in (401, 403, 404):
                        verify_service_valid = False
                except requests.RequestException:
                    verify_service_valid = None

            if acct_status != "active":
                result = {
                    "reachable": True,
                    "valid": False,
                    "credentials_configured": True,
                    "verify_service_valid": verify_service_valid,
                    "account_type": acct_type,
                    "account_status": acct_status,
                    "is_trial": is_trial,
                    "verified_recipient_required": is_trial,
                    "insufficient_balance": False,
                    "production_ready": False,
                    "balance": balance_val,
                    "currency": balance_currency,
                    "state": "unavailable",
                    "error": f"Twilio account status is '{acct_status}'. Check your Twilio Console.",
                    "notice": "",
                }
            elif verify_service_valid is False:
                result = {
                    "reachable": True,
                    "valid": False,
                    "credentials_configured": True,
                    "verify_service_valid": False,
                    "account_type": acct_type,
                    "account_status": acct_status,
                    "is_trial": is_trial,
                    "verified_recipient_required": is_trial,
                    "insufficient_balance": False,
                    "production_ready": False,
                    "balance": balance_val,
                    "currency": balance_currency,
                    "state": "unavailable",
                    "error": "Configured TWILIO_VERIFY_SERVICE_SID was not found or is unauthorized in your Twilio account.",
                    "notice": "",
                }
            elif is_trial:
                # Active Trial account with valid Twilio Verify Service: operational for verified numbers
                result = {
                    "reachable": True,
                    "valid": True,
                    "credentials_configured": True,
                    "verify_service_valid": verify_service_valid,
                    "verify_service_name": verify_service_name,
                    "account_type": "Trial",
                    "account_status": acct_status,
                    "is_trial": True,
                    "verified_recipient_required": True,
                    "insufficient_balance": False,
                    "production_ready": False,
                    "balance": balance_val,
                    "currency": balance_currency,
                    "state": "available",
                    "error": "",
                    "notice": (
                        "Twilio Verify is active (Trial account: delivers SMS OTPs to verified tester numbers "
                        "in your Twilio Console until upgraded)."
                    ),
                }
            else:
                low_bal_warn = bool(balance_val is not None and balance_val <= 0.0)
                state = "configuration_required" if low_bal_warn else "available"
                err_msg = (
                    f"Twilio production account balance is {balance_val:.2f} {balance_currency}. Add funds at console.twilio.com/billing to send SMS OTPs."
                    if low_bal_warn
                    else ""
                )

                result = {
                    "reachable": True,
                    "valid": True,
                    "credentials_configured": True,
                    "verify_service_valid": verify_service_valid,
                    "verify_service_name": verify_service_name,
                    "account_type": acct_type or "Full",
                    "account_status": acct_status,
                    "is_trial": False,
                    "verified_recipient_required": False,
                    "insufficient_balance": low_bal_warn,
                    "production_ready": state == "available",
                    "balance": balance_val,
                    "currency": balance_currency,
                    "state": state,
                    "error": err_msg,
                    "notice": "",
                }
        elif resp.status_code in (401, 403):
            result = {
                "reachable": True,
                "valid": False,
                "credentials_configured": True,
                "account_type": "",
                "account_status": "unauthorized",
                "is_trial": False,
                "verified_recipient_required": False,
                "insufficient_balance": False,
                "production_ready": False,
                "state": "unavailable",
                "error": "Twilio authentication failed. Verify TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN.",
            }
        else:
            result = {
                "reachable": True,
                "valid": None,
                "credentials_configured": True,
                "account_type": "",
                "account_status": "unknown",
                "is_trial": False,
                "verified_recipient_required": False,
                "insufficient_balance": False,
                "production_ready": False,
                "state": "configuration_required",
                "error": "",
            }
    except requests.RequestException:
        return {
            "reachable": False,
            "valid": None,
            "credentials_configured": True,
            "account_type": "",
            "account_status": "unreachable",
            "is_trial": False,
            "verified_recipient_required": False,
            "insufficient_balance": False,
            "production_ready": False,
            "state": "configuration_required",
            "error": "",
        }

    _TWILIO_PROBE_CACHE[key_hash] = (now, result)
    return result


def is_gmail_host(host: str) -> bool:
    h = (host or "").strip().lower()
    return "gmail.com" in h or "googlemail.com" in h


def probe_smtp_connection(
    host: str,
    port: int,
    username: str,
    password: str,
    use_tls: bool = True,
) -> Dict[str, Any]:
    """
    Verify SMTP connectivity and authentication (EHLO + STARTTLS + LOGIN + QUIT) without sending any email.
    Cached briefly by SHA-256 hash so /api/auth/provider-status?live=1 stays fast and never leaks secrets.
    """
    if not host or not username or not password:
        return {
            "reachable": False,
            "valid": False,
            "state": "unavailable",
            "error": "Gmail SMTP is incomplete. Set SMTP_HOST, SMTP_PORT, SMTP_USERNAME, SMTP_PASSWORD, and SMTP_FROM_EMAIL.",
        }

    if is_gmail_host(host) and len(password) != 16:
        return {
            "reachable": False,
            "valid": False,
            "state": "unavailable",
            "error": (
                f"Gmail SMTP_PASSWORD must be a 16-character Gmail App Password (currently {len(password)} characters). "
                "Generate a 16-character App Password in Google Account -> Security -> 2-Step Verification -> App passwords."
            ),
        }

    key_hash = hashlib.sha256(f"{host}:{port}:{username}:{password}:{int(bool(use_tls))}".encode("utf-8")).hexdigest()
    now = time.monotonic()
    cached = _SMTP_PROBE_CACHE.get(key_hash)
    if cached and (now - cached[0]) < _RESEND_PROBE_TTL_SECONDS:
        return cached[1]

    class _ProbeIPv4SMTP(smtplib.SMTP):
        def _get_socket(self, target_host, target_port, timeout):
            for af, socktype, proto, _, sockaddr in socket.getaddrinfo(target_host, target_port, socket.AF_INET, socket.SOCK_STREAM):
                sock = None
                try:
                    sock = socket.socket(af, socktype, proto)
                    if timeout is not None:
                        sock.settimeout(timeout)
                    sock.connect(sockaddr)
                    return sock
                except OSError:
                    if sock is not None:
                        try:
                            sock.close()
                        except OSError:
                            pass
            return super()._get_socket(target_host, target_port, timeout)

    ssl_context = ssl.create_default_context()
    try:
        if port == 465 and not use_tls:
            with smtplib.SMTP_SSL(host, port, timeout=4, context=ssl_context) as server:
                server.ehlo()
                server.login(username, password)
        else:
            with _ProbeIPv4SMTP(host, port, timeout=4) as server:
                server.ehlo()
                if use_tls or port == 587:
                    try:
                        server.starttls(context=ssl_context)
                    except TypeError:
                        server.starttls()
                    server.ehlo()
                server.login(username, password)
        result = {"reachable": True, "valid": True, "state": "available_for_production", "error": ""}
    except (smtplib.SMTPAuthenticationError, smtplib.SMTPServerDisconnected):
        result = {
            "reachable": True,
            "valid": False,
            "state": "unavailable",
            "error": (
                "Gmail SMTP authentication failed. Verify SMTP_USERNAME and ensure SMTP_PASSWORD is a valid "
                "16-character Gmail App Password with 2-Step Verification enabled."
            ),
        }
    except (TimeoutError, socket.timeout, OSError):
        result = {
            "reachable": False,
            "valid": False,
            "state": "unavailable",
            "error": "Email verification service is temporarily unreachable. Please try again shortly or verify with Mobile Number.",
        }
    except smtplib.SMTPException:
        result = {
            "reachable": True,
            "valid": False,
            "state": "unavailable",
            "error": f"SMTP handshake failed on {host}:{port}. Verify SMTP_PORT=587 and SMTP_USE_TLS=True.",
        }

    _SMTP_PROBE_CACHE[key_hash] = (now, result)
    return result


def probe_resend_api_key(api_key: str, sender_domain: str = "") -> Dict[str, Any]:
    """Run a fast, non-sending live Resend API key & domain validation check (cached briefly by SHA-256 hash)."""
    fmt_ok, issue = validate_resend_api_key_format(api_key)
    if not fmt_ok:
        msg_map = {
            "masked_or_truncated": "RESEND_API_KEY appears truncated or masked. Copy the full key (starts with re_) when creating a new API key in Resend.",
            "missing_re_prefix": "RESEND_API_KEY format is invalid (Resend API keys must start with 're_').",
            "too_short": "RESEND_API_KEY appears incomplete. Paste the full Resend API key into Render Environment Variables.",
        }
        return {
            "reachable": False,
            "valid": False,
            "issue": issue,
            "error": msg_map.get(issue, "RESEND_API_KEY is missing or invalid."),
        }

    norm_domain = (sender_domain or "").strip().lower()
    key_hash = hashlib.sha256(f"{api_key}:{norm_domain}".encode("utf-8")).hexdigest()
    now = time.monotonic()
    cached = _RESEND_PROBE_CACHE.get(key_hash)
    if cached and (now - cached[0]) < _RESEND_PROBE_TTL_SECONDS:
        return cached[1]

    try:
        resp = requests.get(
            "https://api.resend.com/domains",
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=4,
        )
        body_text = (resp.text or "").lower()
        body_json = {}
        try:
            body_json = resp.json() or {}
        except Exception:
            body_json = {}
        body_name = str(body_json.get("name") or "").lower()

        if resp.status_code == 200:
            domains_list = body_json.get("data") if isinstance(body_json, dict) else None
            if norm_domain and isinstance(domains_list, list):
                verified_domains = {
                    str(d.get("name") or "").strip().lower()
                    for d in domains_list
                    if isinstance(d, dict) and str(d.get("status") or "").strip().lower() == "verified"
                }
                if norm_domain not in verified_domains:
                    result = {
                        "reachable": True,
                        "valid": False,
                        "scope": "full_access",
                        "domain_verified": False,
                        "error": f"Sender domain '{norm_domain}' is not verified in Resend. Complete DNS verification at resend.com/domains before sending OTPs to external recipients.",
                    }
                else:
                    result = {"reachable": True, "valid": True, "scope": "full_access", "domain_verified": True, "error": ""}
            else:
                result = {"reachable": True, "valid": True, "scope": "full_access", "error": ""}
        elif resp.status_code == 401 and (
            body_name == "restricted_api_key" or "restricted to only send emails" in body_text
        ):
            result = {"reachable": True, "valid": True, "scope": "sending_access", "error": ""}
        elif resp.status_code in (401, 403):
            result = {
                "reachable": True,
                "valid": False,
                "status_code": resp.status_code,
                "error": "Resend API authentication failed (invalid or revoked key). Create a new API key in Resend and update RESEND_API_KEY in Render Environment Variables.",
            }
        else:
            result = {"reachable": True, "valid": None, "status_code": resp.status_code, "error": ""}
    except requests.RequestException:
        return {"reachable": False, "valid": None, "error": ""}

    _RESEND_PROBE_CACHE[key_hash] = (now, result)
    return result


def sanitize_smtp_password(raw_password: Any, smtp_host: str = "") -> str:
    """Strip quotes/whitespace; remove spaces from Gmail App Passwords (e.g. 'abcd efgh ijkl mnop')."""
    cleaned = sanitize_env_value(raw_password)
    host_lower = (smtp_host or "").strip().lower()
    if not host_lower or "gmail.com" in host_lower or "googlemail.com" in host_lower:
        cleaned = "".join(cleaned.split())
    return cleaned


def _parse_smtp_port(raw_port: Any, default: int = 587) -> int:
    cleaned = sanitize_env_value(raw_port)
    if cleaned.isdigit():
        port_val = int(cleaned)
        if 1 <= port_val <= 65535:
            return port_val
    return default


def sync_env_to_config() -> None:
    """Sync os.environ (Render/production) and local .env into Flask config in non-test environments."""
    if current_app.config.get("TESTING"):
        return

    env_path = os.path.join(BASE_DIR, ".env")
    has_dotenv = os.path.exists(env_path)
    merged: Dict[str, str] = {}

    if has_dotenv:
        # Local development: reload .env values so edits apply immediately, keeping any OS env vars not in .env
        for k, v in dotenv_values(env_path).items():
            if v is not None:
                merged[k] = sanitize_env_value(v)
        for k in SMTP_ENV_KEYS:
            if k not in merged and k in os.environ:
                merged[k] = sanitize_env_value(os.environ.get(k, ""))
    else:
        # Production (e.g., Render): read directly from os.environ
        known_keys = {spec[0] for spec in CREDENTIAL_SPECS} | set(SMTP_ENV_KEYS) | {
            "TWILIO_PHONE_NUMBER",
            "TWILIO_MESSAGING_SERVICE_SID",
            "TWILIO_VERIFY_SERVICE_SID",
            "OTP_EXPIRY_SECONDS",
            "OTP_RESEND_COOLDOWN_SECONDS",
            "OTP_MAX_ATTEMPTS",
            "OTP_RATE_LIMIT_PER_HOUR",
        }
        for k in known_keys:
            if k in os.environ:
                merged[k] = sanitize_env_value(os.environ.get(k, ""))

    resolved_host = (
        merged.get("SMTP_HOST")
        or sanitize_env_value(current_app.config.get("SMTP_HOST", ""))
        or "smtp.gmail.com"
    )

    for k, cleaned in merged.items():
        if k == "SUPABASE_URL":
            cleaned = cleaned.rstrip("/")
            for suf in ("/rest/v1", "/auth/v1"):
                if cleaned.endswith(suf):
                    cleaned = cleaned[: -len(suf)].rstrip("/")
        if k == "SMTP_PORT":
            current_app.config[k] = _parse_smtp_port(cleaned, default=587)
        elif k in ("OTP_EXPIRY_SECONDS", "OTP_RESEND_COOLDOWN_SECONDS", "OTP_MAX_ATTEMPTS", "OTP_RATE_LIMIT_PER_HOUR"):
            if cleaned.isdigit() and int(cleaned) > 0:
                current_app.config[k] = int(cleaned)
        elif k == "SMTP_USE_TLS":
            current_app.config[k] = (cleaned or "True").lower() in ("true", "1", "yes")
        elif k == "SMTP_PASSWORD":
            current_app.config[k] = sanitize_smtp_password(cleaned, resolved_host)
        elif k == "RESEND_API_KEY":
            current_app.config[k] = sanitize_resend_api_key(cleaned)
        elif k == "BREVO_API_KEY":
            current_app.config[k] = sanitize_brevo_api_key(cleaned)
        else:
            current_app.config[k] = cleaned

    # Ensure SMTP_FROM_EMAIL falls back cleanly to SMTP_USERNAME when unset or local placeholder
    smtp_user = sanitize_env_value(current_app.config.get("SMTP_USERNAME", ""))
    smtp_from = sanitize_env_value(current_app.config.get("SMTP_FROM_EMAIL", ""))
    if (not smtp_from or smtp_from.lower().endswith(".local")) and smtp_user:
        current_app.config["SMTP_FROM_EMAIL"] = smtp_user


def get_smtp_config() -> Dict[str, Any]:
    """Return normalized SMTP configuration loaded from Render os.environ / .env / Flask config."""
    is_testing = bool(current_app.config.get("TESTING"))
    if not is_testing:
        sync_env_to_config()

    env_path = os.path.join(BASE_DIR, ".env")
    if is_testing:
        source = "test_config"
    elif os.path.exists(env_path):
        source = ".env"
    else:
        source = "os.environ"

    host = sanitize_env_value(current_app.config.get("SMTP_HOST", ""))
    port = _parse_smtp_port(current_app.config.get("SMTP_PORT", 587), default=587)
    username = sanitize_env_value(current_app.config.get("SMTP_USERNAME", ""))
    password = sanitize_smtp_password(current_app.config.get("SMTP_PASSWORD", ""), host)
    from_email = sanitize_env_value(current_app.config.get("SMTP_FROM_EMAIL", ""))
    if not from_email or (from_email.lower().endswith(".local") and username):
        from_email = username

    raw_tls = current_app.config.get("SMTP_USE_TLS", True)
    if isinstance(raw_tls, str):
        use_tls = raw_tls.strip().lower() in ("true", "1", "yes")
    else:
        use_tls = bool(raw_tls)

    brevo_api_key = sanitize_brevo_api_key(current_app.config.get("BREVO_API_KEY", ""))
    brevo_from_raw = sanitize_env_value(current_app.config.get("BREVO_FROM_EMAIL", ""))
    resend_api_key = sanitize_resend_api_key(current_app.config.get("RESEND_API_KEY", ""))
    if _is_placeholder_secret(resend_api_key):
        resend_api_key = ""
    if _is_placeholder_secret(brevo_api_key):
        brevo_api_key = ""
    brevo_key_format_ok, brevo_key_issue = validate_brevo_api_key_format(brevo_api_key) if brevo_api_key else (False, "missing")
    resend_key_format_ok, resend_key_issue = validate_resend_api_key_format(resend_api_key) if resend_api_key else (False, "missing")
    email_from_raw = (
        sanitize_env_value(current_app.config.get("RESEND_FROM_EMAIL", ""))
        or sanitize_env_value(current_app.config.get("EMAIL_FROM", ""))
    )
    resend_from_can_send, resend_from_mode, resend_from_error, resend_from_bare, resend_from_header = validate_resend_from_email(email_from_raw)
    resend_from_ok = bool(resend_from_can_send and resend_from_mode == "configured")
    email_from = email_from_raw if resend_from_can_send else ""
    gmail_webhook_url = sanitize_env_value(current_app.config.get("GMAIL_WEBHOOK_URL", ""))
    gmail_webhook_secret = sanitize_env_value(current_app.config.get("GMAIL_WEBHOOK_SECRET", ""))

    is_render = bool(os.environ.get("RENDER"))
    smtp_user_ok = bool(username and _EMAIL_ADDR_RE.match(_extract_bare_email(username)))
    smtp_from_ok = bool(from_email and _EMAIL_ADDR_RE.match(_extract_bare_email(from_email)))
    smtp_password_ok = bool(password and not _is_placeholder_secret(password))
    smtp_gmail_pw_len_ok = bool((not is_gmail_host(host)) or is_testing or len(password) == 16)
    smtp_credentials_present = bool(host and smtp_user_ok and smtp_from_ok and smtp_password_ok)

    # Provider selection:
    # 1. Optional HTTPS Gmail Relay (GMAIL_WEBHOOK_URL) or Brevo (BREVO_API_KEY) — port 443, works on Render Free Tier too
    # 2. Gmail SMTP (SMTP_HOST, SMTP_PORT, SMTP_USERNAME, SMTP_PASSWORD, SMTP_FROM_EMAIL) — primary sender on localhost & Render
    # 3. Optional Resend ONLY with a verified custom domain (resend.dev sandbox is disabled)
    https_provider = ""
    if gmail_webhook_url:
        https_provider = "gmail_webhook"
    elif brevo_api_key:
        https_provider = "brevo"
    elif smtp_credentials_present:
        https_provider = ""
    elif resend_api_key and resend_from_mode == "configured":
        https_provider = "resend"

    missing: List[str] = []
    smtp_format_error = ""
    if https_provider == "brevo":
        brevo_sender_candidate = (
            _extract_bare_email(brevo_from_raw)
            if brevo_from_raw
            else (
                _extract_bare_email(from_email)
                if from_email
                else (
                    _extract_bare_email(username)
                    if username
                    else (_extract_bare_email(email_from_raw) if (email_from_raw and "resend.dev" not in email_from_raw.lower()) else "")
                )
            )
        )
        brevo_sender_ok = bool(brevo_sender_candidate and _EMAIL_ADDR_RE.match(brevo_sender_candidate))
        if not brevo_key_format_ok:
            missing.append("BREVO_API_KEY")
        if not brevo_sender_ok:
            missing.append("SMTP_FROM_EMAIL")
        ready = bool(brevo_key_format_ok and brevo_sender_ok)
    elif https_provider == "resend":
        if not resend_key_format_ok:
            missing.append("RESEND_API_KEY")
        if not resend_from_can_send:
            missing.append("RESEND_FROM_EMAIL")
        ready = bool(resend_key_format_ok and resend_from_can_send)
    elif https_provider:
        ready = True
    else:
        if not host:
            missing.append("SMTP_HOST")
        if not smtp_user_ok:
            missing.append("SMTP_USERNAME")
        if not smtp_password_ok:
            missing.append("SMTP_PASSWORD")
        if not smtp_from_ok:
            missing.append("SMTP_FROM_EMAIL")
        if smtp_credentials_present and not smtp_gmail_pw_len_ok:
            smtp_format_error = (
                f"Gmail SMTP_PASSWORD must be a 16-character Gmail App Password (currently {len(password)} characters). "
                "Generate a 16-character App Password in Google Account -> Security -> 2-Step Verification -> App passwords."
            )
            ready = False
        else:
            ready = bool(smtp_credentials_present and smtp_gmail_pw_len_ok)

    if https_provider == "brevo":
        resolved_from_email = brevo_sender_candidate or from_email or username
    elif https_provider == "resend":
        resolved_from_email = resend_from_bare or from_email
    else:
        resolved_from_email = from_email or username

    return {
        "host": host,
        "port": port,
        "username": username,
        "password": password,
        "from_email": resolved_from_email,
        "email_from": email_from,
        "email_from_raw": email_from_raw,
        "resend_from_can_send": resend_from_can_send,
        "resend_from_mode": resend_from_mode,
        "resend_from_ok": resend_from_ok,
        "resend_from_error": resend_from_error,
        "resend_from_bare": resend_from_bare,
        "resend_from_header": resend_from_header,
        "resend_from_domain": resend_from_bare.split("@", 1)[1] if "@" in resend_from_bare else "",
        "use_tls": use_tls,
        "brevo_api_key": brevo_api_key,
        "brevo_key_len": len(brevo_api_key),
        "brevo_key_format_ok": brevo_key_format_ok,
        "brevo_key_issue": brevo_key_issue,
        "resend_api_key": resend_api_key,
        "resend_key_len": len(resend_api_key),
        "resend_key_format_ok": resend_key_format_ok,
        "resend_key_issue": resend_key_issue,
        "resend_from_email": email_from,
        "gmail_webhook_url": gmail_webhook_url,
        "gmail_webhook_secret": gmail_webhook_secret,
        "https_provider": https_provider,
        "email_provider": https_provider or ("smtp" if (ready or smtp_credentials_present) else "none"),
        "smtp_credentials_present": smtp_credentials_present,
        "smtp_format_error": smtp_format_error,
        "is_render": is_render,
        "missing": missing,
        "ready": ready,
        "source": source,
    }


def get_safe_smtp_diagnostics(probe_live: bool = False) -> Dict[str, Any]:
    """Return structured, secret-free email provider diagnostics safe for startup & Render logs."""
    cfg = get_smtp_config()
    bare_email_from = cfg.get("resend_from_bare") or (_extract_bare_email(cfg["email_from_raw"]) if cfg.get("email_from_raw") else "")
    bare_from = _extract_bare_email(cfg["from_email"]) if cfg["from_email"] else ""

    api_key_present = bool(cfg["resend_api_key"])
    from_email_present = bool(cfg.get("email_from_raw"))
    resend_configured = bool(api_key_present and cfg["resend_key_format_ok"] and cfg["resend_from_can_send"])

    api_auth_valid = "UNKNOWN"
    domain_verified = "UNKNOWN"
    delivery_mode = "UNAVAILABLE"

    if not resend_configured:
        delivery_mode = "UNAVAILABLE"
        if cfg["resend_from_mode"] in ("unavailable", "testing_restricted"):
            domain_verified = "FALSE"
        if api_key_present and not cfg["resend_key_format_ok"]:
            api_auth_valid = "FALSE"
    elif cfg["resend_from_mode"] == "testing_restricted":
        delivery_mode = "TESTING"
        domain_verified = "FALSE"
    else:
        delivery_mode = "PRODUCTION_UNVERIFIED"
        domain_verified = "UNKNOWN"

    if probe_live and api_key_present:
        sender_dom = cfg.get("resend_from_domain", "") if cfg["resend_from_mode"] == "configured" else ""
        probe = probe_resend_api_key(cfg["resend_api_key"], sender_domain=sender_dom)
        if probe.get("valid") is True:
            api_auth_valid = "TRUE"
            if cfg["resend_from_mode"] == "unavailable":
                domain_verified = "FALSE"
                delivery_mode = "UNAVAILABLE"
            elif cfg["resend_from_mode"] == "testing_restricted":
                domain_verified = "FALSE"
                delivery_mode = "TESTING"
            elif probe.get("domain_verified") is True:
                domain_verified = "TRUE"
                delivery_mode = "PRODUCTION"
            else:
                domain_verified = "UNKNOWN"
                delivery_mode = "PRODUCTION_UNVERIFIED"
        elif probe.get("valid") is False:
            if probe.get("domain_verified") is False:
                api_auth_valid = "TRUE"
                domain_verified = "FALSE"
                delivery_mode = "PRODUCTION_UNVERIFIED"
            else:
                api_auth_valid = "FALSE"
                delivery_mode = "UNAVAILABLE"

    production_ready = bool(resend_configured and domain_verified == "TRUE" and api_auth_valid != "FALSE")

    return {
        "email_provider": cfg["email_provider"],
        "resend_api_key_present": api_key_present,
        "resend_from_email_present": from_email_present,
        "resend_configured": resend_configured,
        "resend_api_auth_valid": api_auth_valid,
        "resend_domain_verified": domain_verified,
        "resend_delivery_mode": delivery_mode,
        "resend_production_ready": production_ready,
        "resend_key_len": cfg["resend_key_len"],
        "resend_key_format_ok": cfg["resend_key_format_ok"],
        "resend_key_issue": cfg["resend_key_issue"],
        "resend_from_ok": cfg["resend_from_ok"],
        "resend_from_can_send": cfg["resend_from_can_send"],
        "email_from_masked": mask_email(bare_email_from) if bare_email_from else "(unset)",
        "host": cfg["host"] or "(unset)",
        "port": cfg["port"],
        "username_masked": mask_email(cfg["username"]) if cfg["username"] else "(unset)",
        "from_email_masked": mask_email(bare_from) if bare_from else "(unset)",
        "password_configured": bool(cfg["password"]),
        "password_length": len(cfg["password"]),
        "brevo_key_set": bool(cfg.get("brevo_api_key")),
        "brevo_key_len": cfg.get("brevo_key_len", 0),
        "brevo_key_format_ok": cfg.get("brevo_key_format_ok", False),
        "use_tls": cfg["use_tls"],
        "https_provider": cfg["https_provider"] or "none",
        "ready": cfg["ready"],
        "missing": cfg["missing"],
        "source": cfg["source"],
    }


def _cfg(key: str) -> str:
    return str(current_app.config.get(key, "") or "").strip()


def probe_supabase_auth_settings(supabase_url: str, anon_key: str) -> Optional[Dict[str, Any]]:
    """Query Supabase public /auth/v1/settings to verify whether Email & Phone auth are active."""
    if not supabase_url or not anon_key:
        return None
    try:
        resp = requests.get(
            f"{supabase_url.rstrip('/')}/auth/v1/settings",
            headers={"apikey": anon_key},
            timeout=5,
        )
        if resp.status_code == 200:
            data = resp.json() or {}
            ext = data.get("external") or {}
            return {
                "reachable": True,
                "email_enabled": bool(ext.get("email", True)),
                "phone_enabled": bool(ext.get("phone", False)),
                "disable_signup": bool(data.get("disable_signup", False)),
            }
        return {"reachable": False, "status_code": resp.status_code}
    except requests.RequestException:
        return {"reachable": False}


def get_provider_readiness(probe_live: bool = False) -> Dict[str, Any]:
    """Return boolean readiness flags, per-channel details, and missing key names without exposing secrets."""
    sync_env_to_config()
    supabase_url = _cfg("SUPABASE_URL")
    supabase_anon = _cfg("SUPABASE_ANON_KEY")
    supabase_srv = _cfg("SUPABASE_SERVICE_ROLE_KEY")

    smtp_cfg = get_smtp_config()
    https_email_provider = smtp_cfg["https_provider"]
    email_provider = smtp_cfg["email_provider"]

    tw_sid = _cfg("TWILIO_ACCOUNT_SID")
    tw_tok = _cfg("TWILIO_AUTH_TOKEN")
    tw_num = _cfg("TWILIO_FROM_NUMBER") or _cfg("TWILIO_PHONE_NUMBER")
    tw_msid = _cfg("TWILIO_MESSAGING_SERVICE_SID")
    tw_verify = _cfg("TWILIO_VERIFY_SERVICE_SID")
    tw_sender = tw_verify or tw_msid or tw_num
    tw_tok_valid = bool(tw_tok and tw_tok != tw_sid and not tw_tok.startswith("AC"))
    tw_sender_valid, tw_sender_err = _is_valid_twilio_sender(tw_verify, tw_msid, tw_num)

    supabase_auth_ready = bool(supabase_url and supabase_anon)
    supabase_admin_ready = bool(supabase_auth_ready and supabase_srv)
    smtp_ready = bool(smtp_cfg["ready"])
    twilio_ready = bool(tw_sid and tw_tok_valid and tw_sender_valid)

    live_settings = probe_supabase_auth_settings(supabase_url, supabase_anon) if (probe_live and supabase_auth_ready) else None

    email_missing: List[str] = list(smtp_cfg["missing"])
    email_error = smtp_cfg.get("smtp_format_error", "")
    email_state = "available_for_production" if smtp_ready else "unavailable"
    email_production_ready = bool(smtp_ready and email_provider != "resend")
    resend_live_probe = None
    brevo_live_probe = None
    smtp_live_probe = None

    if email_provider == "brevo":
        if not smtp_cfg.get("brevo_key_format_ok"):
            smtp_ready = False
            email_state = "unavailable"
            email_production_ready = False
            email_error = probe_brevo_api_key(smtp_cfg.get("brevo_api_key", "")).get("error", "BREVO_API_KEY format is invalid.")
        elif not smtp_ready:
            email_state = "unavailable"
            email_production_ready = False
            email_error = "Set SMTP_FROM_EMAIL (or BREVO_FROM_EMAIL) to your verified Brevo sender email address."
        elif probe_live:
            brevo_live_probe = probe_brevo_api_key(smtp_cfg.get("brevo_api_key", ""))
            if brevo_live_probe.get("valid") is False:
                smtp_ready = False
                email_state = "unavailable"
                email_production_ready = False
                email_error = brevo_live_probe.get("error", "Brevo API authentication failed.")
            elif brevo_live_probe.get("valid") is True:
                smtp_ready = True
                email_state = "available_for_production"
                email_production_ready = True
                email_error = ""
    elif email_provider == "smtp":
        if smtp_cfg.get("smtp_format_error"):
            smtp_ready = False
            email_state = "unavailable"
            email_production_ready = False
            email_error = smtp_cfg["smtp_format_error"]
        elif smtp_ready and probe_live:
            smtp_live_probe = probe_smtp_connection(
                smtp_cfg["host"],
                smtp_cfg["port"],
                smtp_cfg["username"],
                smtp_cfg["password"],
                use_tls=smtp_cfg["use_tls"],
            )
            if smtp_live_probe.get("valid") is False:
                smtp_ready = False
                email_state = "unavailable"
                email_production_ready = False
                email_error = smtp_live_probe.get("error", "Gmail SMTP verification failed.")
            elif smtp_live_probe.get("valid") is True:
                smtp_ready = True
                email_state = "available_for_production"
                email_production_ready = True
                email_error = ""
    elif email_provider == "resend":
        if not smtp_cfg["resend_key_format_ok"]:
            smtp_ready = False
            email_state = "unavailable"
            probe_fmt = probe_resend_api_key(smtp_cfg["resend_api_key"])
            email_error = probe_fmt.get("error", "RESEND_API_KEY format is invalid.")
        elif not smtp_cfg["resend_from_can_send"]:
            smtp_ready = False
            email_state = "unavailable"
            email_error = smtp_cfg["resend_from_error"]
        else:
            if smtp_cfg["resend_from_mode"] == "testing_restricted":
                email_state = "testing_restricted"
                email_error = smtp_cfg["resend_from_error"]
            else:
                email_state = "configured"
            if probe_live:
                sender_dom = smtp_cfg.get("resend_from_domain", "") if smtp_cfg["resend_from_mode"] == "configured" else ""
                resend_live_probe = probe_resend_api_key(
                    smtp_cfg["resend_api_key"],
                    sender_domain=sender_dom,
                )
                if resend_live_probe.get("valid") is False:
                    smtp_ready = False
                    email_state = "domain_not_verified" if resend_live_probe.get("domain_verified") is False else "unavailable"
                    email_error = resend_live_probe.get("error", "Resend API authentication failed.")
                elif resend_live_probe.get("domain_verified") is True and smtp_cfg["resend_from_mode"] == "configured":
                    email_state = "available_for_production"
                    email_production_ready = True
                elif smtp_cfg["resend_from_mode"] == "configured":
                    # Sending-only key cannot list /domains; distinguish Configured from verified Production Available
                    email_state = "configured"

    sms_missing: List[str] = []
    if not tw_sid:
        sms_missing.append("TWILIO_ACCOUNT_SID")
    if not tw_tok_valid:
        sms_missing.append("TWILIO_AUTH_TOKEN (must be your Twilio secret Auth Token, not Account SID)")
    if not tw_sender_valid:
        sms_missing.append("TWILIO_VERIFY_SERVICE_SID (VA...) or TWILIO_PHONE_NUMBER / TWILIO_MESSAGING_SERVICE_SID")

    sms_provider_mode = "twilio_verify" if tw_verify else ("twilio_messaging" if tw_msid else ("twilio_sms" if tw_num else "none"))
    sms_state = "configuration_required" if (tw_sid and tw_tok_valid) else "unavailable"
    sms_error = tw_sender_err if (tw_sid and tw_tok_valid and not tw_sender_valid) else ""
    sms_notice = ""
    sms_account_type = ""
    sms_verify_service_valid: Optional[bool] = None
    sms_is_trial = False
    sms_verified_recipient_required = False
    sms_insufficient_balance = False
    sms_production_ready = False
    twilio_live_probe = None
    if twilio_ready and probe_live:
        twilio_live_probe = probe_twilio_account(
            tw_sid,
            tw_tok,
            has_verify_service=bool(tw_verify),
            verify_service_sid=tw_verify,
        )
        sms_account_type = str(twilio_live_probe.get("account_type") or "")
        sms_verify_service_valid = twilio_live_probe.get("verify_service_valid")
        sms_is_trial = bool(twilio_live_probe.get("is_trial"))
        sms_verified_recipient_required = bool(twilio_live_probe.get("verified_recipient_required"))
        sms_insufficient_balance = bool(twilio_live_probe.get("insufficient_balance"))
        sms_production_ready = bool(twilio_live_probe.get("production_ready"))
        sms_notice = str(twilio_live_probe.get("notice") or "")
        probe_state = str(twilio_live_probe.get("state") or "configuration_required")
        if probe_state == "available":
            sms_state = "available"
            sms_error = ""
        elif probe_state == "trial_restricted":
            sms_state = "trial_restricted"
            sms_error = twilio_live_probe.get("error", "")
        elif probe_state == "restricted":
            sms_state = "restricted"
            sms_error = twilio_live_probe.get("error", "")
        elif probe_state == "configuration_required":
            sms_state = "configuration_required"
            sms_error = twilio_live_probe.get("error", "")
        elif twilio_live_probe.get("valid") is False:
            twilio_ready = False
            sms_state = "unavailable"
            sms_error = twilio_live_probe.get("error", "Twilio authentication failed.")
        else:
            sms_state = "configuration_required"

    email_otp_ready = bool(smtp_ready)
    sms_otp_ready = bool(twilio_ready)

    supa_missing: List[str] = []
    if not supabase_url:
        supa_missing.append("SUPABASE_URL")
    if not supabase_anon:
        supa_missing.append("SUPABASE_ANON_KEY")
    if not supabase_srv:
        supa_missing.append("SUPABASE_SERVICE_ROLE_KEY")

    missing_keys: List[str] = []
    for env_key, _, _, _ in CREDENTIAL_SPECS:
        if env_key == "TWILIO_FROM_NUMBER":
            if not tw_sender:
                missing_keys.append("TWILIO_FROM_NUMBER / TWILIO_MESSAGING_SERVICE_SID")
        elif env_key == "RESEND_FROM_EMAIL":
            if not (_cfg("RESEND_FROM_EMAIL") or _cfg("EMAIL_FROM")):
                missing_keys.append("RESEND_FROM_EMAIL")
        elif not _cfg(env_key):
            missing_keys.append(env_key)

    email_label_map = {
        "available_for_production": "Email Available (Production)" if email_provider == "resend" else "Email Available",
        "configured": "Email Configured (Verify Domain)",
        "testing_restricted": "Testing Restricted (Resend Sandbox)",
        "domain_not_verified": "Domain Not Verified",
        "unavailable": "Email Unavailable",
    }
    sms_label_map = {
        "available": "SMS Available",
        "trial_restricted": "SMS Trial (Verified Only)",
        "restricted": "SMS Restricted",
        "configuration_required": "SMS Configuration Required",
        "unavailable": "SMS Unavailable",
    }

    return {
        "supabase_auth_configured": supabase_auth_ready,
        "supabase_admin_configured": supabase_admin_ready,
        "smtp_configured": smtp_ready,
        "resend_configured": bool(smtp_cfg["resend_api_key"] and smtp_cfg["resend_key_format_ok"] and smtp_cfg["resend_from_can_send"]),
        "email_from_configured": bool(smtp_cfg["resend_from_can_send"]),
        "email_provider": email_provider,
        "twilio_configured": twilio_ready,
        "email_otp_ready": email_otp_ready,
        "email_production_ready": email_production_ready,
        "sms_otp_ready": sms_otp_ready,
        "supabase_live_settings": live_settings,
        "resend_live_probe": resend_live_probe,
        "brevo_live_probe": brevo_live_probe,
        "smtp_live_probe": smtp_live_probe,
        "twilio_live_probe": twilio_live_probe,
        "channels": {
            "supabase": {
                "ready": supabase_admin_ready,
                "label": "Connected" if supabase_admin_ready else ("Anon Only (Missing Service Role)" if supabase_auth_ready else "Not Configured"),
                "missing": supa_missing,
            },
            "email_otp": {
                "ready": email_otp_ready,
                "production_ready": email_production_ready,
                "state": email_state,
                "provider": email_provider,
                "label": email_label_map.get(email_state, "Email Unavailable"),
                "missing": email_missing,
                "error": email_error,
            },
            "sms_otp": {
                "ready": sms_otp_ready,
                "provider": sms_provider_mode,
                "sender_phone_required": not bool(tw_verify),
                "account_type": sms_account_type,
                "verify_service_valid": sms_verify_service_valid,
                "geo_permissions_managed_in_console": True,
                "production_ready": sms_production_ready,
                "credentials_configured": bool(tw_sid and tw_tok_valid and tw_sender_valid),
                "is_trial_account": sms_is_trial,
                "verified_recipient_required": sms_verified_recipient_required,
                "insufficient_balance": sms_insufficient_balance,
                "state": sms_state,
                "label": sms_label_map.get(sms_state, "SMS Unavailable"),
                "missing": sms_missing,
                "error": sms_error,
                "notice": sms_notice,
            },
        },
        "gemini_configured": bool(_cfg("GEMINI_API_KEY")),
        "openai_configured": bool(_cfg("OPENAI_API_KEY")),
        "external_search_configured": bool(_cfg("EXTERNAL_SEARCH_API_KEY")),
        "missing_credentials": missing_keys,
        "setup_hint": "Run 'python scripts/setup_credentials.py' on the server terminal to configure missing .env secrets.",
    }
