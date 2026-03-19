from app.scanner.auth_config import AuthConfig
"""
Broken Authentication Scanner Module
─────────────────────────────────────
Tests a target URL for common authentication weaknesses.
This scanner does NOT perform actual brute force attacks — it only
detects indicators of weak authentication configuration.

Checks performed:
 1. Login Form Detection        – finds login/register forms and their structure
 2. Default Credentials Hints   – checks if default creds work (admin/admin etc.)
 3. Username Enumeration        – different responses for valid vs invalid users
 4. Brute Force Protection      – checks for rate limiting, lockout, captcha
 5. Password Policy Analysis    – checks for password strength requirements
 6. Verbose Error Messages      – different error msgs reveal valid usernames
 7. Password Reset Flaws        – insecure reset mechanisms
 8. Session Management           – session cookie security, predictable tokens
 9. Credentials in Source Code  – passwords/usernames in HTML/JS
10. Authentication Bypass Paths – accessing protected pages without auth
"""

import re
import requests
from urllib.parse import urljoin, urlparse


class BrokenAuthScanner:
    """Runs all Broken Authentication checks against a target URL."""

    TIMEOUT = 10

    HEADERS = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/120.0.0.0 Safari/537.36"
        )
    }

    def __init__(self, target_url: str, logger=None, auth_config=None):
        self.target_url = target_url
        self.log = logger
        self.auth_config = auth_config
        parsed = urlparse(target_url)
        self.base_url = f"{parsed.scheme}://{parsed.netloc}"
        self.session = requests.Session()
        self.session.headers.update(self.HEADERS)
        if self.auth_config:
            self.auth_config.apply(self.session)


    def _l(self, method, check, msg, **kw):
        if self.log:
            getattr(self.log, method)(check, msg, **kw)

    def run_all_checks(self) -> dict:
        if self.log:
            self.log.header(f"Broken Authentication scan gestart op {self.target_url}")
        checks_map = [
            ("login_forms",           "Login formulier detectie",    self._check_login_forms),
            ("default_credentials",   "Default credentials",         self._check_default_credentials),
            ("username_enumeration",  "Username enumeration",        self._check_username_enumeration),
            ("brute_force_protection","Brute force bescherming",     self._check_brute_force_protection),
            ("password_policy",       "Wachtwoord beleid",           self._check_password_policy),
            ("verbose_errors",        "Verbose error messages",      self._check_verbose_errors),
            ("password_reset",        "Password reset flaws",        self._check_password_reset),
            ("session_management",    "Session management",          self._check_session_management),
            ("credentials_in_source", "Credentials in broncode",     self._check_credentials_in_source),
            ("auth_bypass",           "Authentication bypass",       self._check_auth_bypass),
        ]
        results = {}
        for key, label, fn in checks_map:
            self._l("info", key, f"Start: {label}…")
            r = fn()
            results[key] = r
            n = len(r.get("findings", []))
            if n:
                self._l("found", key, f"{label}: {n} finding(s)", risk=max((f.get("risk","info") for f in r["findings"]), key=lambda x: {"high":3,"medium":2,"low":1}.get(x,0), default="info"))
            else:
                self._l("done", key, f"{label}: niets gevonden")
        return {"target": self.target_url, "checks": results}

    # ── 1. Login Form Detection ──────────────────────────────────
    def _check_login_forms(self) -> dict:
        """Find login and registration forms on the site."""
        result = {"status": "info", "findings": []}

        login_paths = [
            "/login", "/signin", "/sign-in", "/auth", "/authenticate",
            "/account/login", "/user/login", "/admin/login",
            "/wp-login.php", "/rest/user/login",
            "/register", "/signup", "/sign-up", "/account/register",
        ]

        # Also include the target URL's own path if it differs from the root
        parsed_target = urlparse(self.target_url)
        target_path = parsed_target.path
        if target_path and target_path != "/" and target_path not in login_paths:
            login_paths = [target_path] + login_paths

        try:
            # Check the main page first
            resp = self.session.get(self.target_url, timeout=self.TIMEOUT)
            forms = self._extract_forms(resp.text)
            login_forms = [f for f in forms if self._is_login_form(f)]
            if login_forms:
                for form in login_forms:
                    result["findings"].append({
                        "type": "login_form_on_page",
                        "action": form.get("action", ""),
                        "method": form.get("method", "GET"),
                        "fields": form.get("fields", []),
                        "risk": "info",
                        "description": f"Login formulier gevonden op hoofdpagina (action: {form.get('action', 'self')})",
                    })

            # Check common login paths
            for path in login_paths:
                try:
                    url = urljoin(self.base_url, path)
                    resp = self.session.get(url, timeout=self.TIMEOUT, allow_redirects=True)
                    if resp.status_code == 200:
                        forms = self._extract_forms(resp.text)
                        login_forms = [f for f in forms if self._is_login_form(f)]
                        if login_forms:
                            result["findings"].append({
                                "type": "login_page",
                                "path": path,
                                "risk": "info",
                                "fields": login_forms[0].get("fields", []),
                                "description": f"Login pagina gevonden op '{path}'",
                            })
                except requests.RequestException:
                    continue

            result["status"] = "found" if result["findings"] else "clean"
        except requests.RequestException as e:
            result["status"] = "error"
            result["error"] = str(e)
        return result

    # ── 2. Default Credentials ───────────────────────────────────
    def _check_default_credentials(self) -> dict:
        """Check if common default credentials are accepted."""
        result = {"status": "info", "findings": []}

        # Find login forms first
        login_endpoints = self._find_login_endpoints()
        if not login_endpoints:
            result["status"] = "clean"
            result["findings"].append({
                "type": "no_login_found",
                "risk": "info",
                "description": "Geen login endpoint gevonden om te testen.",
            })
            return result

        # Common default credential pairs (very limited — just detection)
        default_creds = [
            ("admin", "admin"),
            ("admin", "password"),
            ("admin", "123456"),
            ("root", "root"),
            ("test", "test"),
            ("user", "user"),
        ]

        for endpoint_info in login_endpoints[:2]:
            endpoint = endpoint_info["url"]
            fields = endpoint_info.get("fields", {})
            user_field = fields.get("username", "username")
            pass_field = fields.get("password", "password")

            # Get baseline response for wrong credentials
            try:
                baseline_data = {user_field: "xyznonexistent123", pass_field: "xyzwrongpass456"}
                baseline_resp = self.session.post(endpoint, data=baseline_data, timeout=self.TIMEOUT, allow_redirects=False)
                baseline_len = len(baseline_resp.text)
                baseline_status = baseline_resp.status_code
            except requests.RequestException:
                continue

            for username, password in default_creds:
                try:
                    data = {user_field: username, pass_field: password}
                    resp = self.session.post(endpoint, data=data, timeout=self.TIMEOUT, allow_redirects=False)

                    len_diff = abs(len(resp.text) - baseline_len)
                    status_diff = resp.status_code != baseline_status

                    # If response is significantly different, might be a successful login
                    if resp.status_code in (200, 302) and (len_diff > 200 or status_diff):
                        # Check for success indicators
                        success_indicators = ["dashboard", "welcome", "logout", "account", "profile", "session"]
                        body_lower = resp.text.lower()
                        location = resp.headers.get("Location", "").lower()
                        has_indicator = any(s in body_lower or s in location for s in success_indicators)

                        if has_indicator or (resp.status_code == 302 and "login" not in location):
                            result["findings"].append({
                                "type": "default_creds",
                                "endpoint": endpoint,
                                "username": username,
                                "risk": "high",
                                "description": (
                                    f"Mogelijke default credentials geaccepteerd op '{endpoint}': "
                                    f"'{username}' met standaard wachtwoord. "
                                    f"Response verschilt significant van baseline."
                                ),
                            })
                except requests.RequestException:
                    continue

        result["status"] = "found" if result["findings"] else "clean"
        return result

    # ── 3. Username Enumeration ──────────────────────────────────
    def _check_username_enumeration(self) -> dict:
        """Check if the app reveals whether a username exists."""
        result = {"status": "info", "findings": []}

        login_endpoints = self._find_login_endpoints()
        if not login_endpoints:
            result["status"] = "clean"
            return result

        for endpoint_info in login_endpoints[:1]:
            endpoint = endpoint_info["url"]
            fields = endpoint_info.get("fields", {})
            user_field = fields.get("username", "username")
            pass_field = fields.get("password", "password")

            try:
                # Test with a likely valid username
                valid_data = {user_field: "admin", pass_field: "wrongpassword123"}
                valid_resp = self.session.post(endpoint, data=valid_data, timeout=self.TIMEOUT)

                # Test with a definitely invalid username
                invalid_data = {user_field: "xyznonexistentuser999", pass_field: "wrongpassword123"}
                invalid_resp = self.session.post(endpoint, data=invalid_data, timeout=self.TIMEOUT)

                # Compare responses
                len_diff = abs(len(valid_resp.text) - len(invalid_resp.text))
                status_diff = valid_resp.status_code != invalid_resp.status_code

                if len_diff > 50 or status_diff:
                    result["findings"].append({
                        "type": "username_enum",
                        "endpoint": endpoint,
                        "length_difference": len_diff,
                        "risk": "medium",
                        "description": (
                            f"Username enumeratie mogelijk op '{endpoint}'. "
                            f"Response voor bestaande vs niet-bestaande gebruiker verschilt "
                            f"({len_diff} bytes verschil). Aanvaller kan geldige usernames achterhalen."
                        ),
                    })

                # Also check for verbose error messages
                error_patterns = [
                    (r"(?i)user\s*not\s*found", "Melding 'user not found' onthult dat gebruiker niet bestaat"),
                    (r"(?i)invalid\s*username", "Melding 'invalid username' onthult dat gebruiker niet bestaat"),
                    (r"(?i)no\s*account", "Melding 'no account' onthult dat gebruiker niet bestaat"),
                    (r"(?i)incorrect\s*password", "Melding 'incorrect password' bevestigt dat gebruiker WEL bestaat"),
                ]
                for pattern, desc in error_patterns:
                    if re.search(pattern, valid_resp.text) or re.search(pattern, invalid_resp.text):
                        result["findings"].append({
                            "type": "verbose_login_error",
                            "endpoint": endpoint,
                            "risk": "medium",
                            "description": desc,
                        })
                        break

            except requests.RequestException:
                continue

        result["status"] = "found" if result["findings"] else "clean"
        return result

    # ── 4. Brute Force Protection ────────────────────────────────
    def _check_brute_force_protection(self) -> dict:
        """Check if there's rate limiting or account lockout."""
        result = {"status": "info", "findings": []}

        login_endpoints = self._find_login_endpoints()
        if not login_endpoints:
            result["status"] = "clean"
            return result

        for endpoint_info in login_endpoints[:1]:
            endpoint = endpoint_info["url"]
            fields = endpoint_info.get("fields", {})
            user_field = fields.get("username", "username")
            pass_field = fields.get("password", "password")

            try:
                # Send 5 rapid failed login attempts
                responses = []
                for i in range(5):
                    data = {user_field: "admin", pass_field: f"wrongpass{i}"}
                    resp = self.session.post(endpoint, data=data, timeout=self.TIMEOUT)
                    responses.append({
                        "status": resp.status_code,
                        "length": len(resp.text),
                    })

                # Check if all responses are similar (no lockout/rate limiting)
                statuses = [r["status"] for r in responses]
                lengths = [r["length"] for r in responses]

                all_same_status = len(set(statuses)) == 1
                length_variance = max(lengths) - min(lengths) if lengths else 0

                if all_same_status and length_variance < 100:
                    result["findings"].append({
                        "type": "no_rate_limiting",
                        "endpoint": endpoint,
                        "attempts": 5,
                        "risk": "high",
                        "description": (
                            f"Geen rate limiting of account lockout gedetecteerd op '{endpoint}'. "
                            f"5 mislukte inlogpogingen gaven allemaal dezelfde response. "
                            f"Brute force aanval is mogelijk."
                        ),
                    })

                # Check for CAPTCHA
                resp = self.session.get(endpoint_info.get("page_url", endpoint), timeout=self.TIMEOUT)
                captcha_indicators = ["captcha", "recaptcha", "hcaptcha", "turnstile", "g-recaptcha"]
                has_captcha = any(c in resp.text.lower() for c in captcha_indicators)

                if not has_captcha:
                    result["findings"].append({
                        "type": "no_captcha",
                        "endpoint": endpoint,
                        "risk": "medium",
                        "description": "Geen CAPTCHA gedetecteerd op het login formulier.",
                    })
                else:
                    result["findings"].append({
                        "type": "captcha_present",
                        "risk": "info",
                        "description": "CAPTCHA gedetecteerd op het login formulier (goed!).",
                    })

            except requests.RequestException:
                continue

        result["status"] = "found" if result["findings"] else "clean"
        return result

    # ── 5. Password Policy Analysis ──────────────────────────────
    def _check_password_policy(self) -> dict:
        """Check registration forms for password policy enforcement."""
        result = {"status": "info", "findings": []}

        register_paths = ["/register", "/signup", "/sign-up", "/account/register", "/user/register"]

        for path in register_paths:
            try:
                url = urljoin(self.base_url, path)
                resp = self.session.get(url, timeout=self.TIMEOUT)
                if resp.status_code != 200:
                    continue

                body = resp.text.lower()

                # Check for password requirements in the page
                has_requirements = any(term in body for term in [
                    "password must", "wachtwoord moet", "at least", "minimum",
                    "uppercase", "lowercase", "special character", "digit",
                    "minlength", "pattern=", "password-strength",
                ])

                # Check for minlength attribute on password fields
                minlength_match = re.search(r'type=["\']password["\'][^>]*minlength=["\'](\d+)', resp.text, re.IGNORECASE)
                if not minlength_match:
                    minlength_match = re.search(r'minlength=["\'](\d+)["\'][^>]*type=["\']password', resp.text, re.IGNORECASE)

                if not has_requirements and not minlength_match:
                    result["findings"].append({
                        "type": "no_password_policy",
                        "path": path,
                        "risk": "medium",
                        "description": (
                            f"Geen zichtbaar wachtwoordbeleid gevonden op registratiepagina '{path}'. "
                            f"Zwakke wachtwoorden zijn mogelijk toegestaan."
                        ),
                    })
                elif minlength_match:
                    min_len = int(minlength_match.group(1))
                    if min_len < 8:
                        result["findings"].append({
                            "type": "weak_password_policy",
                            "path": path,
                            "min_length": min_len,
                            "risk": "medium",
                            "description": f"Wachtwoord minimumlengte is slechts {min_len} tekens op '{path}'.",
                        })

                break  # Found a register page
            except requests.RequestException:
                continue

        result["status"] = "found" if result["findings"] else "clean"
        return result

    # ── 6. Verbose Error Messages ────────────────────────────────
    def _check_verbose_errors(self) -> dict:
        """Check if login errors reveal too much information."""
        result = {"status": "info", "findings": []}

        login_endpoints = self._find_login_endpoints()

        for endpoint_info in login_endpoints[:1]:
            endpoint = endpoint_info["url"]
            fields = endpoint_info.get("fields", {})
            user_field = fields.get("username", "username")
            pass_field = fields.get("password", "password")

            try:
                data = {user_field: "admin", pass_field: "wrongpassword"}
                resp = self.session.post(endpoint, data=data, timeout=self.TIMEOUT)
                body = resp.text

                verbose_patterns = [
                    (r"(?i)invalid\s+password", "Melding onthult dat de gebruikersnaam geldig is maar het wachtwoord fout"),
                    (r"(?i)wrong\s+password", "Melding 'wrong password' bevestigt geldige gebruiker"),
                    (r"(?i)password\s+is\s+incorrect", "Melding bevestigt geldige gebruiker"),
                    (r"(?i)user\s+(does\s+)?not\s+exist", "Melding onthult dat gebruiker niet bestaat"),
                    (r"(?i)no\s+user\s+found", "Melding onthult dat gebruiker niet bestaat"),
                    (r"(?i)account\s+(is\s+)?locked", "Melding onthult dat account vergrendeld is (bevestigt bestaan)"),
                    (r"(?i)account\s+(is\s+)?disabled", "Melding onthult dat account uitgeschakeld is"),
                    (r"(?i)too\s+many\s+attempts", "Rate limiting melding (positief voor beveiliging)"),
                ]

                for pattern, desc in verbose_patterns:
                    if re.search(pattern, body):
                        is_positive = "positief" in desc.lower()
                        result["findings"].append({
                            "type": "verbose_error",
                            "endpoint": endpoint,
                            "risk": "info" if is_positive else "medium",
                            "description": desc,
                        })

            except requests.RequestException:
                continue

        result["status"] = "found" if result["findings"] else "clean"
        return result

    # ── 7. Password Reset Flaws ──────────────────────────────────
    def _check_password_reset(self) -> dict:
        """Check for insecure password reset mechanisms."""
        result = {"status": "info", "findings": []}

        reset_paths = [
            "/forgot-password", "/forgot_password", "/reset-password",
            "/reset_password", "/password/reset", "/password/forgot",
            "/account/forgot", "/auth/forgot",
        ]

        for path in reset_paths:
            try:
                url = urljoin(self.base_url, path)
                resp = self.session.get(url, timeout=self.TIMEOUT)
                if resp.status_code != 200:
                    continue

                body = resp.text.lower()
                forms = self._extract_forms(resp.text)

                result["findings"].append({
                    "type": "reset_page_found",
                    "path": path,
                    "risk": "info",
                    "description": f"Wachtwoord reset pagina gevonden op '{path}'.",
                })

                # Check for security questions (weak)
                if any(term in body for term in ["security question", "beveiligingsvraag", "secret question"]):
                    result["findings"].append({
                        "type": "security_questions",
                        "path": path,
                        "risk": "medium",
                        "description": "Wachtwoord reset via security questions — deze zijn vaak te raden.",
                    })

                # Check if reset sends password in URL params
                for form in forms:
                    action = form.get("action", "")
                    method = form.get("method", "").upper()
                    if method == "GET" and any(f in str(form.get("fields", [])).lower() for f in ["email", "user", "username"]):
                        result["findings"].append({
                            "type": "reset_via_get",
                            "path": path,
                            "risk": "medium",
                            "description": "Reset formulier gebruikt GET — gegevens zichtbaar in URL en server logs.",
                        })

                # Check for predictable reset tokens in the page
                token_fields = re.findall(r'name=["\'](?:token|reset_token|csrf)["\'][^>]*value=["\']([^"\']+)', resp.text, re.IGNORECASE)
                for token in token_fields:
                    if len(token) < 20:
                        result["findings"].append({
                            "type": "short_reset_token",
                            "token_length": len(token),
                            "risk": "medium",
                            "description": f"Reset token is kort ({len(token)} tekens). Mogelijk voorspelbaar.",
                        })

                break  # Found a reset page
            except requests.RequestException:
                continue

        result["status"] = "found" if result["findings"] else "clean"
        return result

    # ── 8. Session Management ────────────────────────────────────
    def _check_session_management(self) -> dict:
        """Check session cookie security and predictability."""
        result = {"status": "info", "findings": []}

        try:
            resp = self.session.get(self.target_url, timeout=self.TIMEOUT)

            for cookie in resp.cookies:
                finding = {"name": cookie.name, "risk": "info", "flags": []}

                # Check security flags
                cookie_str = str(cookie).lower()
                if not cookie.secure:
                    finding["flags"].append("Missing Secure flag")
                    finding["risk"] = "medium"
                if "httponly" not in cookie_str:
                    finding["flags"].append("Missing HttpOnly flag")
                    finding["risk"] = "medium"
                if "samesite" not in cookie_str:
                    finding["flags"].append("Missing SameSite flag")

                # Check for predictable session IDs
                if cookie.value.isdigit():
                    finding["risk"] = "high"
                    finding["flags"].append("Numeriek session ID — mogelijk voorspelbaar")
                elif len(cookie.value) < 16:
                    finding["risk"] = "medium"
                    finding["flags"].append(f"Kort session ID ({len(cookie.value)} tekens)")

                if finding["flags"]:
                    finding["description"] = f"Cookie '{cookie.name}': {', '.join(finding['flags'])}"
                    result["findings"].append(finding)

            # Check if session is transmitted over HTTP
            if self.target_url.startswith("http://"):
                result["findings"].append({
                    "type": "http_no_tls",
                    "risk": "high",
                    "description": "Site gebruikt HTTP (geen TLS). Credentials en sessies worden onversleuteld verstuurd.",
                })

        except requests.RequestException as e:
            result["status"] = "error"
            result["error"] = str(e)
            return result

        result["status"] = "found" if result["findings"] else "clean"
        return result

    # ── 9. Credentials in Source Code ────────────────────────────
    def _check_credentials_in_source(self) -> dict:
        """Check for hardcoded credentials in HTML and JavaScript."""
        result = {"status": "info", "findings": []}

        try:
            resp = self.session.get(self.target_url, timeout=self.TIMEOUT)
            body = resp.text

            # Check HTML for credential leaks
            cred_patterns = [
                (r'(?i)password\s*[:=]\s*["\']([^"\']{3,})["\']', "Wachtwoord in broncode"),
                (r'(?i)passwd\s*[:=]\s*["\']([^"\']{3,})["\']', "Wachtwoord in broncode"),
                (r'(?i)credentials\s*[:=]\s*["\']([^"\']{3,})["\']', "Credentials in broncode"),
                (r'(?i)type=["\']password["\'][^>]*value=["\']([^"\']+)["\']', "Wachtwoord vooraf ingevuld in formulier"),
                (r'(?i)value=["\']([^"\']+)["\'][^>]*type=["\']password["\']', "Wachtwoord vooraf ingevuld in formulier"),
            ]

            for pattern, desc in cred_patterns:
                matches = re.findall(pattern, body)
                for match in matches[:3]:
                    if len(match) > 2 and match not in ("password", "Password", "********"):
                        result["findings"].append({
                            "type": "creds_in_source",
                            "risk": "high",
                            "description": f"{desc} gevonden op de pagina.",
                        })
                        break

            # Check for hints in HTML comments
            comments = re.findall(r'<!--(.*?)-->', body, re.DOTALL)
            for comment in comments:
                if re.search(r'(?i)(password|wachtwoord|login|credential|secret|key)', comment):
                    result["findings"].append({
                        "type": "cred_hint_comment",
                        "risk": "medium",
                        "comment_preview": comment.strip()[:100],
                        "description": "HTML comment bevat mogelijke credential hint.",
                    })

            # Check for hints in form element IDs/names
            hint_patterns = re.findall(
                r'(?:id|class|name)\s*=\s*["\']([^"\']*(?:dict|wordlist|fuzz|hint|password_list)[^"\']*)["\']',
                body, re.IGNORECASE
            )
            for hint in hint_patterns:
                result["findings"].append({
                    "type": "form_hint",
                    "risk": "medium",
                    "attribute_value": hint,
                    "description": f"Verdacht attribuut gevonden: '{hint}' — mogelijk een hint naar een woordenlijst.",
                })

            # Check JS files for credentials
            scripts_src = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', body, re.IGNORECASE)
            for src in scripts_src[:5]:
                try:
                    js_url = urljoin(self.target_url, src)
                    js_resp = self.session.get(js_url, timeout=self.TIMEOUT)
                    js_text = js_resp.text[:3000]

                    for pattern, desc in cred_patterns[:3]:
                        if re.search(pattern, js_text):
                            result["findings"].append({
                                "type": "creds_in_js",
                                "file": src,
                                "risk": "high",
                                "description": f"{desc} in JavaScript bestand '{src}'.",
                            })
                            break
                except requests.RequestException:
                    continue

        except requests.RequestException as e:
            result["status"] = "error"
            result["error"] = str(e)
            return result

        result["status"] = "found" if result["findings"] else "clean"
        return result

    # ── 10. Authentication Bypass Paths ──────────────────────────
    def _check_auth_bypass(self) -> dict:
        """Check if protected pages are accessible without authentication."""
        result = {"status": "info", "findings": []}

        protected_paths = [
            "/dashboard", "/admin", "/admin/dashboard",
            "/account", "/profile", "/settings",
            "/api/user", "/api/me", "/api/profile",
            "/user/settings", "/account/settings",
            "/my-account", "/panel",
        ]

        for path in protected_paths:
            try:
                url = urljoin(self.base_url, path)
                resp = self.session.get(url, timeout=self.TIMEOUT, allow_redirects=False)

                if resp.status_code == 200 and len(resp.text) > 200:
                    # Check if it looks like an actual protected page
                    body_lower = resp.text.lower()
                    protected_indicators = ["logout", "uitloggen", "my account", "mijn account",
                                            "welcome", "welkom", "dashboard", "settings", "profiel"]
                    if any(ind in body_lower for ind in protected_indicators):
                        result["findings"].append({
                            "path": path,
                            "risk": "high",
                            "description": (
                                f"Beschermde pagina '{path}' is toegankelijk zonder authenticatie. "
                                f"Bevat indicatoren van een ingelogde sessie."
                            ),
                        })
                elif resp.status_code in (301, 302):
                    location = resp.headers.get("Location", "")
                    if "login" not in location.lower() and "signin" not in location.lower():
                        result["findings"].append({
                            "path": path,
                            "redirect": location,
                            "risk": "low",
                            "description": f"'{path}' redirect naar '{location}' (niet naar login).",
                        })

            except requests.RequestException:
                continue

        result["status"] = "found" if result["findings"] else "clean"
        return result

    # ── Helper methods ───────────────────────────────────────────
    def _extract_forms(self, html: str) -> list:
        """Extract all forms from HTML with their fields."""
        forms = []
        form_blocks = re.findall(r'<form([^>]*)>(.*?)</form>', html, re.DOTALL | re.IGNORECASE)
        for attrs, content in form_blocks:
            action = re.search(r'action=["\']([^"\']*)["\']', attrs)
            method = re.search(r'method=["\']([^"\']*)["\']', attrs)
            form_id = re.search(r'id=["\']([^"\']*)["\']', attrs)

            # Parse each <input> tag individually so attribute order doesn't matter
            input_tags = re.findall(r'<input([^>]*/?\s*)>', content, re.IGNORECASE)
            fields = []
            for tag_attrs in input_tags:
                name_m = re.search(r'name=["\']([^"\']+)["\']', tag_attrs, re.IGNORECASE)
                type_m = re.search(r'type=["\']([^"\']+)["\']', tag_attrs, re.IGNORECASE)
                if name_m:
                    fields.append({
                        "name": name_m.group(1),
                        "type": (type_m.group(1) if type_m else "text").lower(),
                    })

            forms.append({
                "action": action.group(1) if action else "",
                "method": (method.group(1) if method else "GET").upper(),
                "id": form_id.group(1) if form_id else "",
                "fields": fields,
            })
        return forms

    def _is_login_form(self, form: dict) -> bool:
        """Check if a form looks like a login form."""
        fields = form.get("fields", [])
        field_names = [f["name"].lower() for f in fields if f.get("name")]
        field_types = [f["type"].lower() for f in fields if f.get("type")]

        has_password = "password" in field_types or any("pass" in n for n in field_names)
        has_username = any(term in n for n in field_names for term in ["user", "email", "login", "name", "uid"])

        return has_password and has_username

    def _find_login_endpoints(self) -> list:
        """Find login form endpoints on the site."""
        endpoints = []
        login_paths = ["/login", "/signin", "/auth", "/account/login", "/rest/user/login", "/wp-login.php"]

        # Check main page
        try:
            resp = self.session.get(self.target_url, timeout=self.TIMEOUT)
            forms = self._extract_forms(resp.text)
            for form in forms:
                if self._is_login_form(form):
                    action = form["action"] or self.target_url
                    if not action.startswith("http"):
                        action = urljoin(self.target_url, action)

                    fields = form.get("fields", [])
                    user_field = next((f["name"] for f in fields if any(t in f["name"].lower() for t in ["user", "email", "login", "name"])), "username")
                    pass_field = next((f["name"] for f in fields if "pass" in f["name"].lower()), "password")

                    endpoints.append({
                        "url": action,
                        "page_url": self.target_url,
                        "fields": {"username": user_field, "password": pass_field},
                    })
        except requests.RequestException:
            pass

        # Check common paths
        for path in login_paths:
            try:
                url = urljoin(self.base_url, path)
                resp = self.session.get(url, timeout=self.TIMEOUT)
                if resp.status_code == 200:
                    forms = self._extract_forms(resp.text)
                    for form in forms:
                        if self._is_login_form(form):
                            action = form["action"] or url
                            if not action.startswith("http"):
                                action = urljoin(url, action)

                            fields = form.get("fields", [])
                            user_field = next((f["name"] for f in fields if any(t in f["name"].lower() for t in ["user", "email", "login", "name"])), "username")
                            pass_field = next((f["name"] for f in fields if "pass" in f["name"].lower()), "password")

                            endpoints.append({
                                "url": action,
                                "page_url": url,
                                "fields": {"username": user_field, "password": pass_field},
                            })
            except requests.RequestException:
                continue

        return endpoints
