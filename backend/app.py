"""Flask application factory for Agentic AI Event Planner."""

import logging
import os
from flask import Flask, jsonify, request, send_from_directory

from backend.config import Config
from backend.database import init_db
from backend.extensions import cors, db, login_manager
from backend.models.user import User


def create_app(config_class=Config) -> Flask:
    app = Flask(
        __name__,
        static_folder=config_class.STATIC_DIR,
        static_url_path="/static",
    )
    app.config.from_object(config_class)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    app.logger.setLevel(logging.INFO)

    db.init_app(app)
    login_manager.init_app(app)
    cors.init_app(app, supports_credentials=True)

    @login_manager.user_loader
    def load_user(user_id: str):
        return db.session.get(User, int(user_id))

    @app.before_request
    def enforce_verified_account_on_protected_modules():
        from flask_login import current_user
        from flask import redirect, url_for

        if not current_user.is_authenticated:
            return None
        if getattr(current_user, "is_verified", False):
            return None

        path = request.path or "/"
        exempt_prefixes = (
            "/api/auth/",
            "/api/chatbot/",
            "/api/health",
            "/assets/",
            "/static/",
            "/verify-otp",
            "/forgot-password",
            "/login",
            "/register",
            "/home",
        )
        if path == "/" or path.startswith(exempt_prefixes):
            return None
        if path.startswith("/api/"):
            return jsonify(
                {
                    "error": "Email and mobile OTP verification required before accessing this resource.",
                    "requires_verification": True,
                    "redirect_url": "/verify-otp",
                }
            ), 403
        return redirect(url_for("pages.verify_otp_page"))

    @login_manager.unauthorized_handler
    def unauthorized():
        if request.path.startswith("/api/"):
            return jsonify({"error": "Authentication required. Please log in."}), 401
        from flask import redirect, url_for
        return redirect(url_for("pages.login_page"))

    # Serve frontend assets (/assets/css/..., /assets/js/..., /assets/images/...)
    @app.get("/assets/<path:filename>")
    def frontend_assets(filename: str):
        return send_from_directory(os.path.join(app.config["FRONTEND_DIR"], "assets"), filename)

    # Register blueprints
    from backend.routes.auth_routes import auth_bp
    from backend.routes.event_routes import event_bp
    from backend.routes.agent_routes import agent_bp
    from backend.routes.report_routes import report_bp
    from backend.routes.dashboard_routes import dashboard_bp
    from backend.routes.page_routes import pages_bp
    from backend.routes.ai_planner_routes import ai_planner_bp
    from backend.routes.chatbot_routes import chatbot_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(event_bp)
    app.register_blueprint(agent_bp)
    app.register_blueprint(report_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(pages_bp)
    app.register_blueprint(ai_planner_bp)
    app.register_blueprint(chatbot_bp)

    @app.get("/api/health")
    def health_check():
        return jsonify({"status": "ok", "app": "Agentic AI Event Planner"}), 200

    @app.errorhandler(404)
    def not_found(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Resource not found."}), 404
        return send_from_directory(app.config["FRONTEND_DIR"], "index.html"), 404

    @app.errorhandler(500)
    def server_error(err):
        app.logger.exception("Unhandled server error: %s", err)
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal server error."}), 500
        return jsonify({"error": "Internal server error."}), 500

    init_db(app)

    if not app.config.get("TESTING"):
        try:
            with app.app_context():
                from backend.services.config_service import get_safe_smtp_diagnostics

                smtp_diag = get_safe_smtp_diagnostics()
                startup_msg = (
                    f"[EMAIL CONFIG STARTUP] provider={smtp_diag['email_provider']} "
                    f"RESEND_API_KEY_PRESENT={smtp_diag['resend_api_key_present']} "
                    f"RESEND_KEY_FORMAT_OK={smtp_diag['resend_key_format_ok']} "
                    f"RESEND_FROM_EMAIL_PRESENT={smtp_diag['resend_from_email_present']} "
                    f"RESEND_CONFIGURED={smtp_diag['resend_configured']} "
                    f"RESEND_API_AUTH_VALID={smtp_diag['resend_api_auth_valid']} "
                    f"RESEND_DOMAIN_VERIFIED={smtp_diag['resend_domain_verified']} "
                    f"RESEND_DELIVERY_MODE={smtp_diag['resend_delivery_mode']} "
                    f"RESEND_PRODUCTION_READY={smtp_diag['resend_production_ready']} "
                    f"email_from={smtp_diag['email_from_masked']} "
                    f"missing={smtp_diag['missing']} source={smtp_diag['source']}"
                )
                app.logger.info(startup_msg)
                print(startup_msg, flush=True)

                tw_sid = str(app.config.get("TWILIO_ACCOUNT_SID", "")).strip()
                tw_tok = str(app.config.get("TWILIO_AUTH_TOKEN", "")).strip()
                tw_verify = str(app.config.get("TWILIO_VERIFY_SERVICE_SID", "")).strip()
                tw_sender = str(app.config.get("TWILIO_FROM_NUMBER", "") or app.config.get("TWILIO_PHONE_NUMBER", "") or app.config.get("TWILIO_MESSAGING_SERVICE_SID", "")).strip()
                sms_provider = "twilio_verify" if tw_verify else ("twilio_sms" if tw_sender else "none")
                sms_configured = bool(tw_sid and tw_tok and tw_tok != tw_sid and (tw_verify or tw_sender))
                sms_startup_msg = (
                    f"[SMS CONFIG STARTUP] provider={sms_provider} SMS_CONFIGURED={sms_configured} "
                    f"TWILIO_ACCOUNT_SID_PRESENT={bool(tw_sid)} "
                    f"TWILIO_AUTH_TOKEN_PRESENT={bool(tw_tok and tw_tok != tw_sid)} "
                    f"TWILIO_VERIFY_SERVICE_SET={bool(tw_verify)} "
                    f"TWILIO_SENDER_REQUIRED={not bool(tw_verify)} TWILIO_SENDER_SET={bool(tw_sender)}"
                )
                app.logger.info(sms_startup_msg)
                print(sms_startup_msg, flush=True)
        except Exception as exc:
            app.logger.warning("[SMTP CONFIG STARTUP] Diagnostic check failed: %s", type(exc).__name__)

    return app
