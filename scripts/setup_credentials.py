"""Interactive server-side setup wizard for external service credentials (writes .env safely & verifies connections)."""

import argparse
import getpass
import os
import smtplib
import sys

import requests

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from dotenv import dotenv_values
from backend.services.config_service import CREDENTIAL_SPECS, probe_supabase_auth_settings

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ENV_PATH = os.path.join(BASE_DIR, ".env")
EXAMPLE_PATH = os.path.join(BASE_DIR, ".env.example")


def verify_configured_services(env_map: dict) -> None:
    """Run non-secret live connectivity checks against Supabase, SMTP, and Twilio."""
    print("\n--- Running Provider Connectivity Checks ---")

    sb_url = (env_map.get("SUPABASE_URL") or "").strip()
    sb_anon = (env_map.get("SUPABASE_ANON_KEY") or "").strip()
    if sb_url and sb_anon:
        st = probe_supabase_auth_settings(sb_url, sb_anon)
        if st and st.get("reachable"):
            print(
                f"  [OK] Supabase Auth reachable | Email Auth Enabled={st.get('email_enabled')} | Phone Auth Enabled={st.get('phone_enabled')}"
            )
            if not st.get("phone_enabled"):
                print("  [ACTION] Enable Authentication -> Providers -> Phone (Twilio) in your Supabase Dashboard.")
        else:
            print("  [WARN] Could not reach Supabase /auth/v1/settings. Check SUPABASE_URL & SUPABASE_ANON_KEY.")
    else:
        print("  [SKIP] Supabase URL / Anon Key not configured.")

    resend_key = (env_map.get("RESEND_API_KEY") or "").strip()
    email_from = (env_map.get("RESEND_FROM_EMAIL") or env_map.get("EMAIL_FROM") or "").strip() or "onboarding@resend.dev"
    if resend_key and "your_actual" not in resend_key.lower():
        try:
            rr = requests.get(
                "https://api.resend.com/domains",
                headers={"Authorization": f"Bearer {resend_key}"},
                timeout=8,
            )
            if rr.status_code == 200:
                print(f"  [OK] Resend API key verified (EMAIL_FROM={email_from}).")
            elif rr.status_code == 401 and "restricted to only send emails" in rr.text.lower():
                print(f"  [OK] Resend send-only API key recognized (EMAIL_FROM={email_from}).")
            else:
                print(f"  [FAIL] Resend API returned HTTP {rr.status_code}: {rr.text[:160]}")
        except Exception as exc:
            print(f"  [FAIL] Resend API unreachable: {type(exc).__name__}")
    else:
        print("  [SKIP] RESEND_API_KEY not configured (required for Render Free Tier Email OTP).")

    smtp_host = (env_map.get("SMTP_HOST") or "").strip()
    smtp_port = int((env_map.get("SMTP_PORT") or "587").strip() or 587)
    smtp_user = (env_map.get("SMTP_USERNAME") or "").strip()
    smtp_pass = (env_map.get("SMTP_PASSWORD") or "").strip()
    if smtp_host and smtp_user and smtp_pass:
        try:
            with smtplib.SMTP(smtp_host, smtp_port, timeout=8) as server:
                server.ehlo()
                if smtp_port in (587, 25):
                    server.starttls()
                server.login(smtp_user, smtp_pass)
            print(f"  [OK] SMTP login verified for {smtp_host}:{smtp_port}.")
        except Exception as exc:
            print(f"  [FAIL] SMTP check failed ({smtp_host}:{smtp_port}): {exc}")
    else:
        print("  [SKIP] SMTP host/username/password incomplete.")

    tw_sid = (env_map.get("TWILIO_ACCOUNT_SID") or "").strip()
    tw_tok = (env_map.get("TWILIO_AUTH_TOKEN") or "").strip()
    tw_vsid = (env_map.get("TWILIO_VERIFY_SERVICE_SID") or "").strip()
    if tw_sid and tw_tok:
        try:
            r = requests.get(
                f"https://api.twilio.com/2010-04-01/Accounts/{tw_sid}.json",
                auth=(tw_sid, tw_tok),
                timeout=8,
            )
            if r.status_code == 200:
                acct = r.json()
                acct_type = acct.get("type", "Unknown")
                print(f"  [OK] Twilio Account verified (status={acct.get('status')}, type={acct_type}).")
                if tw_vsid:
                    rv = requests.get(
                        f"https://verify.twilio.com/v2/Services/{tw_vsid}",
                        auth=(tw_sid, tw_tok),
                        timeout=8,
                    )
                    if rv.status_code == 200:
                        vj = rv.json() or {}
                        print(f"  [OK] Twilio Verify Service operational ('{vj.get('friendly_name')}', code_length={vj.get('code_length')}) — no separate sender phone number required.")
                    else:
                        print(f"  [FAIL] Twilio Verify Service check returned HTTP {rv.status_code}.")
                else:
                    rn = requests.get(
                        f"https://api.twilio.com/2010-04-01/Accounts/{tw_sid}/IncomingPhoneNumbers.json",
                        auth=(tw_sid, tw_tok),
                        timeout=8,
                    )
                    active_nums = [x.get("phone_number") for x in (rn.json().get("incoming_phone_numbers") or [])] if rn.status_code == 200 else []
                    ms = requests.get(
                        "https://messaging.twilio.com/v1/Services",
                        auth=(tw_sid, tw_tok),
                        timeout=8,
                    )
                    msg_svcs = [x.get("sid") for x in (ms.json().get("services") or [])] if ms.status_code == 200 else []
                    if not active_nums and not msg_svcs:
                        print("  [ACTION] Configure TWILIO_VERIFY_SERVICE_SID (VA...) or an active Twilio Phone Number / Messaging Service.")
                if str(acct_type).lower() == "trial":
                    print("  [WARN] Twilio account is Trial: SMS can ONLY reach verified tester / Caller ID numbers until upgraded (and India +91 Geo-Permissions enabled).")
            else:
                print(f"  [FAIL] Twilio API returned HTTP {r.status_code}.")
        except Exception as exc:
            print(f"  [FAIL] Twilio API unreachable: {exc}")
    else:
        print("  [SKIP] Twilio Account SID / Auth Token not configured.")


def main():
    parser = argparse.ArgumentParser(description="Configure & verify server-side credentials in .env")
    parser.add_argument("--verify", action="store_true", help="Verify currently configured .env services without prompting")
    parser.add_argument("--all", action="store_true", help="Prompt for all keys, not only missing ones")
    args = parser.parse_args()

    print("\n=== Agentic AI Event Planner — Secure Server Credential Setup ===\n")
    print("Secrets are written ONLY to server-side .env (git-ignored) and NEVER sent to the browser.\n")

    current = {}
    if os.path.exists(EXAMPLE_PATH):
        current.update({k: (v or "") for k, v in dotenv_values(EXAMPLE_PATH).items()})
    if os.path.exists(ENV_PATH):
        current.update({k: (v or "") for k, v in dotenv_values(ENV_PATH).items()})

    if args.verify:
        verify_configured_services(current)
        return

    targets = []
    for key, label, group, is_secret in CREDENTIAL_SPECS:
        val = (current.get(key) or "").strip()
        if key == "TWILIO_FROM_NUMBER":
            val = val or (current.get("TWILIO_MESSAGING_SERVICE_SID") or "").strip()
        if args.all or not val:
            targets.append((key, label, group, is_secret))

    if not targets:
        print("All 16 external service credentials are already set in .env.")
        verify_configured_services(current)
        return

    print(f"Found {len(targets)} unconfigured credentials:\n")
    for idx, (key, label, group, _) in enumerate(targets, start=1):
        print(f"  {idx:2d}. [{group}] {label} ({key})")

    print("\nPress Enter to keep/skip any field.\n")
    updated = False
    for key, label, group, is_secret in targets:
        prompt = f"[{group}] Enter {label}: "
        raw = getpass.getpass(prompt) if is_secret else input(prompt)
        val = raw.strip()
        if val:
            if key == "SUPABASE_URL" and not val.startswith("https://"):
                print("  Warning: Supabase project URL must begin with https://")
            if key == "TWILIO_FROM_NUMBER" and val.startswith("MG"):
                current["TWILIO_MESSAGING_SERVICE_SID"] = val
            else:
                current[key] = val
            updated = True

    if updated or not os.path.exists(ENV_PATH):
        lines = [f"{k}={v}" for k, v in current.items()]
        with open(ENV_PATH, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        print(f"\nSaved server configuration to {ENV_PATH}.")
        verify_configured_services(current)
    else:
        print("\nNo changes saved.")


if __name__ == "__main__":
    main()

