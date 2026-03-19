"""
AuthConfig — injects authentication into a requests.Session
────────────────────────────────────────────────────────────
Two modes:

1. MANUAL  — caller provides raw cookie string and/or Authorization header,
             copied straight from browser DevTools.
             e.g. cookie_string = "session=abc123; csrftoken=xyz"
                  auth_header   = "Bearer eyJ..."

2. AUTO    — caller provides username + password + login URL.
             AuthConfig will POST the credentials, follow the redirect,
             and capture the resulting session cookies automatically.
             Supports form-based login (application/x-www-form-urlencoded).
"""

import requests
from urllib.parse import urljoin, urlparse


HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    )
}
TIMEOUT = 10


class AuthConfig:
    def __init__(
        self,
        # Manual mode
        cookie_string: str = "",
        auth_header: str = "",
        extra_headers: dict = None,
        # Auto-login mode
        login_url: str = "",
        username: str = "",
        password: str = "",
        username_field: str = "username",
        password_field: str = "password",
    ):
        self.cookie_string   = cookie_string.strip()
        self.auth_header     = auth_header.strip()
        self.extra_headers   = extra_headers or {}
        self.login_url       = login_url.strip()
        self.username        = username
        self.password        = password
        self.username_field  = username_field or "username"
        self.password_field  = password_field or "password"

        # Will be populated by auto-login
        self._auto_cookies: dict = {}
        self._login_error: str   = ""
        self._logged_in: bool    = False

    @property
    def is_empty(self) -> bool:
        """True when no auth has been configured at all."""
        return not any([
            self.cookie_string, self.auth_header,
            self.login_url, self._auto_cookies,
        ])

    # ── Auto-login ───────────────────────────────────────────────
    def perform_login(self, logger=None) -> bool:
        """
        POST credentials to login_url, capture cookies.
        Returns True on likely success, False on failure.
        Call this once before applying to scanners.
        """
        if not self.login_url or not self.username:
            self._login_error = "Geen login URL of gebruikersnaam opgegeven"
            return False

        def log(msg):
            if logger:
                logger.info("auth_config", msg)

        session = requests.Session()
        session.headers.update(HEADERS)

        # First GET the login page to grab any CSRF token
        csrf_token = ""
        try:
            log(f"Login pagina ophalen: {self.login_url}")
            r = session.get(self.login_url, timeout=TIMEOUT, allow_redirects=True)
            csrf_token = _extract_csrf(r.text)
            if csrf_token:
                log(f"CSRF token gevonden: {csrf_token[:12]}…")
        except requests.RequestException as e:
            self._login_error = f"Login pagina niet bereikbaar: {e}"
            return False

        # Build POST payload
        payload = {
            self.username_field: self.username,
            self.password_field: self.password,
        }
        if csrf_token:
            # Try common CSRF field names
            for field in ("csrfmiddlewaretoken", "csrf_token", "_token",
                          "authenticity_token", "__RequestVerificationToken"):
                payload[field] = csrf_token

        try:
            log(f"Inloggen als '{self.username}'…")
            resp = session.post(
                self.login_url, data=payload,
                timeout=TIMEOUT, allow_redirects=True,
            )
            # Heuristic success check:
            # - redirected away from login page, or
            # - response contains logout link / welcome text
            body_lower = resp.text.lower()
            success_indicators = [
                "logout", "uitloggen", "sign out", "signout",
                "dashboard", "welkom", "welcome", "mijn account",
            ]
            failure_indicators = [
                "invalid", "incorrect", "wrong password", "fout wachtwoord",
                "login failed", "authentication failed",
            ]

            failed = any(ind in body_lower for ind in failure_indicators)
            succeeded = (
                resp.url != self.login_url       # redirected away
                or any(ind in body_lower for ind in success_indicators)
            ) and not failed

            if succeeded:
                self._auto_cookies = dict(session.cookies)
                self._logged_in = True
                log(f"Ingelogd ✔  ({len(self._auto_cookies)} cookies ontvangen)")
                return True
            else:
                self._login_error = "Inloggen lijkt mislukt (geen redirect of logout-link gevonden)"
                log(f"Inloggen mislukt: {self._login_error}")
                return False

        except requests.RequestException as e:
            self._login_error = str(e)
            return False

    # ── Session injection ────────────────────────────────────────
    def apply(self, session: requests.Session):
        """
        Inject all auth credentials into an existing requests.Session.
        Call this right after creating the session in each scanner.
        """
        # 1. Manual cookie string  →  parse into CookieJar
        if self.cookie_string:
            for part in self.cookie_string.split(";"):
                part = part.strip()
                if "=" in part:
                    name, _, value = part.partition("=")
                    session.cookies.set(name.strip(), value.strip())

        # 2. Auto-login cookies
        for name, value in self._auto_cookies.items():
            session.cookies.set(name, value)

        # 3. Authorization header
        if self.auth_header:
            header_val = self.auth_header
            if not header_val.lower().startswith(("bearer ", "basic ", "token ")):
                header_val = "Bearer " + header_val
            session.headers["Authorization"] = header_val

        # 4. Any extra headers (e.g. X-API-Key)
        for k, v in self.extra_headers.items():
            session.headers[k] = v


# ── Helpers ──────────────────────────────────────────────────────

def _extract_csrf(html: str) -> str:
    """Try to find a CSRF token in common locations."""
    import re
    patterns = [
        r'name=["\']csrfmiddlewaretoken["\'][^>]*value=["\']([^"\']+)["\']',
        r'name=["\']csrf_token["\'][^>]*value=["\']([^"\']+)["\']',
        r'name=["\']_token["\'][^>]*value=["\']([^"\']+)["\']',
        r'name=["\']authenticity_token["\'][^>]*value=["\']([^"\']+)["\']',
        r'content=["\']([^"\']{20,})["\'][^>]*name=["\']csrf-token["\']',
        # reversed attribute order
        r'value=["\']([^"\']+)["\'][^>]*name=["\']csrfmiddlewaretoken["\']',
        r'value=["\']([^"\']+)["\'][^>]*name=["\']csrf_token["\']',
    ]
    for pat in patterns:
        m = re.search(pat, html, re.IGNORECASE)
        if m:
            return m.group(1)
    return ""
