from flask import Blueprint, request, jsonify, Response, stream_with_context
from app.scanner.fingerprint_scanner import FingerprintScanner
from app.scanner.bac_scanner import BrokenAccessControlScanner
from app.scanner.auth_scanner import BrokenAuthScanner
from app.scanner.endpoint_crawler import EndpointCrawler
from app.scanner.scan_logger import ScanLogger
from app.scanner.auth_config import AuthConfig
import threading

api_bp = Blueprint("api", __name__)
_results: dict = {}


def _validate_url(data):
    if not data or "url" not in data:
        return None, (jsonify({"error": "Missing 'url' in request body"}), 400)
    target_url = data["url"].strip()
    if not target_url.startswith(("http://", "https://")):
        target_url = "http://" + target_url
    return target_url, None


def _build_auth_config(data: dict, logger=None) -> AuthConfig | None:
    """Build an AuthConfig from request JSON, or None if nothing supplied."""
    auth = data.get("auth") or {}
    if not auth:
        return None

    cfg = AuthConfig(
        cookie_string   = auth.get("cookies", ""),
        auth_header     = auth.get("auth_header", ""),
        extra_headers   = auth.get("extra_headers", {}),
        login_url       = auth.get("login_url", ""),
        username        = auth.get("username", ""),
        password        = auth.get("password", ""),
        username_field  = auth.get("username_field", "username"),
        password_field  = auth.get("password_field", "password"),
    )

    if cfg.is_empty:
        return None

    # Auto-login if credentials provided
    if cfg.login_url and cfg.username:
        cfg.perform_login(logger=logger)

    return cfg


def _run_safe(scanner_fn):
    try:
        return jsonify(scanner_fn())
    except Exception as e:
        return jsonify({"error": str(e), "target": "", "checks": {}}), 500


# ── Quick (non-SSE) scan endpoints ───────────────────────────────

@api_bp.route("/scan/fingerprint", methods=["POST"])
def run_fingerprint_scan():
    data = request.get_json()
    target_url, error = _validate_url(data)
    if error: return error
    cfg = _build_auth_config(data)
    return _run_safe(lambda: FingerprintScanner(target_url, auth_config=cfg).run_all_checks())


@api_bp.route("/scan/bac", methods=["POST"])
def run_bac_scan():
    data = request.get_json()
    target_url, error = _validate_url(data)
    if error: return error
    cfg = _build_auth_config(data)
    return _run_safe(lambda: BrokenAccessControlScanner(target_url, auth_config=cfg).run_all_checks())


@api_bp.route("/scan/auth", methods=["POST"])
def run_auth_scan():
    data = request.get_json()
    target_url, error = _validate_url(data)
    if error: return error
    cfg = _build_auth_config(data)
    return _run_safe(lambda: BrokenAuthScanner(target_url, auth_config=cfg).run_all_checks())


@api_bp.route("/scan/crawl", methods=["POST"])
def run_crawl_scan():
    data = request.get_json()
    target_url, error = _validate_url(data)
    if error: return error
    cfg = _build_auth_config(data)
    return _run_safe(lambda: EndpointCrawler(target_url, auth_config=cfg).run())


# ── Logged (SSE) scan endpoint ───────────────────────────────────

@api_bp.route("/scan/start", methods=["POST"])
def start_logged_scan():
    data = request.get_json()
    target_url, error = _validate_url(data)
    if error: return error

    modules = data.get("modules", ["fingerprint", "bac", "auth"])
    logger  = ScanLogger.create()
    scan_id = logger.scan_id
    cfg     = _build_auth_config(data, logger=logger)

    def run_scan():
        result = {"target": target_url, "checks": {}, "crawlData": None}
        try:
            if "fingerprint" in modules:
                logger.header("Fingerprinting")
                r = FingerprintScanner(target_url, auth_config=cfg).run_all_checks()
                result["checks"].update(r.get("checks", {}))

            if "bac" in modules:
                r = BrokenAccessControlScanner(target_url, logger=logger, auth_config=cfg).run_all_checks()
                result["checks"].update(r.get("checks", {}))

            if "auth" in modules:
                r = BrokenAuthScanner(target_url, logger=logger, auth_config=cfg).run_all_checks()
                result["checks"].update(r.get("checks", {}))

            if "crawl" in modules:
                result["crawlData"] = EndpointCrawler(target_url, logger=logger, auth_config=cfg).run()

        except Exception as e:
            logger.error("scan", f"Onverwachte fout: {e}")
        finally:
            _results[scan_id] = result
            logger.finish()

    threading.Thread(target=run_scan, daemon=True).start()
    return jsonify({"scan_id": scan_id})


@api_bp.route("/scan/stream/<scan_id>")
def scan_stream(scan_id):
    logger = ScanLogger.get(scan_id)
    if not logger:
        return jsonify({"error": "Scan niet gevonden"}), 404

    return Response(
        stream_with_context(logger.sse_stream()),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@api_bp.route("/scan/result/<scan_id>")
def scan_result(scan_id):
    if scan_id not in _results:
        return jsonify({"ready": False}), 202
    return jsonify({"ready": True, "data": _results.pop(scan_id)})


# ── Auth test endpoint ────────────────────────────────────────────

@api_bp.route("/scan/test-auth", methods=["POST"])
def test_auth():
    """
    Test if provided credentials work. Returns login status and
    a preview of cookies/headers that will be sent.
    """
    data = request.get_json()
    target_url, error = _validate_url(data)
    if error: return error

    cfg = _build_auth_config(data)
    if not cfg or cfg.is_empty:
        return jsonify({"ok": False, "message": "Geen auth opgegeven"})

    # Try fetching the target with credentials
    import requests as req
    session = req.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0"})
    cfg.apply(session)

    try:
        r = session.get(target_url, timeout=10, allow_redirects=True)
        body_lower = r.text.lower()
        login_indicators   = ["login", "sign in", "inloggen", "wachtwoord", "password"]
        success_indicators = ["logout", "uitloggen", "dashboard", "welkom", "welcome"]

        looks_like_login  = any(w in body_lower for w in login_indicators)
        looks_like_authed = any(w in body_lower for w in success_indicators)

        cookies_preview = [f"{k}={v[:6]}…" for k, v in session.cookies.items()]

        return jsonify({
            "ok": looks_like_authed or not looks_like_login,
            "status_code": r.status_code,
            "final_url": r.url,
            "looks_authenticated": looks_like_authed,
            "looks_like_login_page": looks_like_login,
            "cookies_active": cookies_preview,
            "login_error": cfg._login_error or None,
            "message": (
                "✔ Lijkt ingelogd" if looks_like_authed
                else "⚠ Pagina lijkt nog een login-pagina" if looks_like_login
                else "? Onduidelijk — controleer handmatig"
            ),
        })
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)})
