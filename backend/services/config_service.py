"""Server-side external provider credential inspection & live Supabase channel probing (never exposes secrets)."""

import os
from typing import Any, Dict, List, Optional
from dotenv import dotenv_values
import requests
from flask import current_app
from backend.config import BASE_DIR
from backend.utils.helpers import mask_email


CREDENTIAL_SPECS = [
    ("SUPABASE_URL", "Supabase project URL (https://<ref>.supabase.co)", "Supabase Auth", False),
    ("SUPABASE_ANON_KEY", "Supabase anon / publishable key", "Supabase Auth", False),
    ("SUPABASE_SERVICE_ROLE_KEY", "Supabase service-role / secret key", "Supabase Admin & Profile Sync", True),
    ("SMTP_HOST", "SMTP host (e.g. smtp.gmail.com)", "Email OTP / SMTP", False),
    ("SMTP_PORT", "SMTP port (e.g. 587)", "Email OTP / SMTP", False),
    ("SMTP_USERNAME", "SMTP username (Gmail address)", "Email OTP / SMTP", False),
    ("SMTP_PASSWORD", "SMTP password / 16-char Gmail App Password", "Email OTP / SMTP", True),
    ("SMTP_FROM_EMAIL", "SMTP From email address (defaults to SMTP_USERNAME)", "Email OTP / SMTP", False),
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
    "SMTP_HOST",
    "SMTP_PORT",
    "SMTP_USERNAME",
    "SMTP_PASSWORD",
    "SMTP_FROM_EMAIL",
    "SMTP_USE_TLS",
    "BREVO_API_KEY",
    "RESEND_API_KEY",
    "RESEND_FROM_EMAIL",
    "GMAIL_WEBHOOK_URL",
    "GMAIL_WEBHOOK_SECRET",
)


def sanitize_env_value(value: Any) -> str:
    """Strip surrounding whitespace and accidental single/double quotes from an env value."""
    cleaned = str(value if value is not None else "").strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in ("'", '"'):
        cleaned = cleaned[1:-1].strip()
    return cleaned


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

    brevo_api_key = sanitize_env_value(current_app.config.get("BREVO_API_KEY", ""))
    resend_api_key = sanitize_env_value(current_app.config.get("RESEND_API_KEY", ""))
    resend_from_email = sanitize_env_value(current_app.config.get("RESEND_FROM_EMAIL", ""))
    gmail_webhook_url = sanitize_env_value(current_app.config.get("GMAIL_WEBHOOK_URL", ""))
    gmail_webhook_secret = sanitize_env_value(current_app.config.get("GMAIL_WEBHOOK_SECRET", ""))

    https_provider = ""
    if brevo_api_key:
        https_provider = "brevo"
    elif resend_api_key:
        https_provider = "resend"
    elif gmail_webhook_url:
        https_provider = "gmail_webhook"

    missing: List[str] = []
    if not https_provider:
        if not host:
            missing.append("SMTP_HOST")
        if not username:
            missing.append("SMTP_USERNAME")
        if not password:
            missing.append("SMTP_PASSWORD")

    return {
        "host": host,
        "port": port,
        "username": username,
        "password": password,
        "from_email": from_email,
        "use_tls": use_tls,
        "brevo_api_key": brevo_api_key,
        "resend_api_key": resend_api_key,
        "resend_from_email": resend_from_email,
        "gmail_webhook_url": gmail_webhook_url,
        "gmail_webhook_secret": gmail_webhook_secret,
        "https_provider": https_provider,
        "missing": missing,
        "ready": bool(https_provider) or len(missing) == 0,
        "source": source,
    }


def get_safe_smtp_diagnostics() -> Dict[str, Any]:
    """Return non-secret SMTP diagnostics safe for Render server logs (never includes passwords or OTPs)."""
    cfg = get_smtp_config()
    return {
        "host": cfg["host"] or "(unset)",
        "port": cfg["port"],
        "username_masked": mask_email(cfg["username"]) if cfg["username"] else "(unset)",
        "from_email_masked": mask_email(cfg["from_email"]) if cfg["from_email"] else "(unset)",
        "password_configured": bool(cfg["password"]),
        "password_length": len(cfg["password"]),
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
    smtp_host = smtp_cfg["host"]
    smtp_user = smtp_cfg["username"]
    smtp_pass = smtp_cfg["password"]
    https_email_provider = smtp_cfg["https_provider"]

    tw_sid = _cfg("TWILIO_ACCOUNT_SID")
    tw_tok = _cfg("TWILIO_AUTH_TOKEN")
    tw_num = _cfg("TWILIO_FROM_NUMBER")
    tw_msid = _cfg("TWILIO_MESSAGING_SERVICE_SID")
    tw_verify = _cfg("TWILIO_VERIFY_SERVICE_SID")
    tw_sender = tw_verify or tw_msid or tw_num
    tw_tok_valid = bool(tw_tok and tw_tok != tw_sid and not tw_tok.startswith("AC"))

    supabase_auth_ready = bool(supabase_url and supabase_anon)
    supabase_admin_ready = bool(supabase_auth_ready and supabase_srv)
    smtp_ready = bool(https_email_provider or (smtp_host and smtp_user and smtp_pass))
    twilio_ready = bool(tw_sid and tw_tok_valid and tw_sender)

    live_settings = probe_supabase_auth_settings(supabase_url, supabase_anon) if (probe_live and supabase_auth_ready) else None

    email_missing: List[str] = list(smtp_cfg["missing"])

    sms_missing: List[str] = []
    if not tw_sid:
        sms_missing.append("TWILIO_ACCOUNT_SID")
    if not tw_tok_valid:
        sms_missing.append("TWILIO_AUTH_TOKEN (must be your Twilio secret Auth Token, not Account SID)")
    if not tw_sender:
        sms_missing.append("TWILIO_VERIFY_SERVICE_SID (VA...) or TWILIO_FROM_NUMBER / TWILIO_MESSAGING_SERVICE_SID")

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
        elif not _cfg(env_key):
            missing_keys.append(env_key)

    return {
        "supabase_auth_configured": supabase_auth_ready,
        "supabase_admin_configured": supabase_admin_ready,
        "smtp_configured": smtp_ready,
        "twilio_configured": twilio_ready,
        "email_otp_ready": email_otp_ready,
        "sms_otp_ready": sms_otp_ready,
        "supabase_live_settings": live_settings,
        "channels": {
            "supabase": {
                "ready": supabase_admin_ready,
                "label": "Connected" if supabase_admin_ready else ("Anon Only (Missing Service Role)" if supabase_auth_ready else "Not Configured"),
                "missing": supa_missing,
            },
            "email_otp": {
                "ready": email_otp_ready,
                "label": "Ready (Supabase + SMTP)" if email_otp_ready else "Missing Configuration",
                "missing": email_missing,
            },
            "sms_otp": {
                "ready": sms_otp_ready,
                "label": (
                    "Ready (Twilio Verify Active)"
                    if tw_verify
                    else ("Ready (Supabase + Twilio)" if sms_otp_ready else "Missing Configuration")
                ),
                "missing": sms_missing,
            },
        },
        "gemini_configured": bool(_cfg("GEMINI_API_KEY")),
        "openai_configured": bool(_cfg("OPENAI_API_KEY")),
        "external_search_configured": bool(_cfg("EXTERNAL_SEARCH_API_KEY")),
        "missing_credentials": missing_keys,
        "setup_hint": "Run 'python scripts/setup_credentials.py' on the server terminal to configure missing .env secrets.",
    }
