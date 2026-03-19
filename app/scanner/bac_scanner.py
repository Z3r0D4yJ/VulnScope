from app.scanner.auth_config import AuthConfig
"""
Broken Access Control Scanner Module
─────────────────────────────────────
Tests a target URL for common access control vulnerabilities.
This scanner does NOT exploit — it only detects potential weaknesses.

Checks performed:
 1. IDOR Detection            – sequential/predictable IDs in URLs and params
 2. Parameter Manipulation    – role/privilege params (admin, role, user, etc.)
 3. Forced Browsing           – common admin/config paths without auth
 4. HTTP Method Tampering     – PUT/DELETE/PATCH on endpoints that allow GET
 5. Directory Listing         – open directory indexes
 6. Sensitive File Exposure   – .env, .git, backups, config files
 7. API Endpoint Discovery    – common REST API patterns without auth
 8. Error Information Leak    – triggering errors that expose internal info
 9. Access Control Headers    – CORS misconfiguration
10. Privilege Escalation Hints – hidden form fields, role params in responses
"""

import re
import requests
from urllib.parse import urljoin, urlparse, parse_qs, urlencode
import requests
from urllib.parse import urljoin, urlparse, parse_qs, urlencode


class BrokenAccessControlScanner:
    """Runs all Broken Access Control checks against a target URL."""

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
        self._baseline = self._build_baseline()


    def _l(self, method, check, msg, **kw):
        """Safe log call — does nothing if no logger attached."""
        if self.log:
            getattr(self.log, method)(check, msg, **kw)

    def _build_baseline(self) -> dict:
        """
        Fetch two known-nonexistent paths to build a fingerprint of what
        a 'soft 404' looks like on this server.  We store:
          - the set of status codes the server returns for random paths
          - the length range (±15 %) that counts as 'same as homepage'
          - a snippet of the homepage body to detect mirrors
        """
        baseline = {
            "soft_404_lengths": [],
            "soft_404_statuses": set(),
            "homepage_length": 0,
            "homepage_snippet": "",
        }
        probe_paths = [
            "/__probe_nonexistent_xyzzy__",
            "/this-page-does-not-exist-abc123",
        ]
        for path in probe_paths:
            try:
                r = self.session.get(
                    urljoin(self.base_url, path),
                    timeout=self.TIMEOUT,
                    allow_redirects=True,
                )
                baseline["soft_404_lengths"].append(len(r.text))
                baseline["soft_404_statuses"].add(r.status_code)
            except requests.RequestException:
                pass

        try:
            r = self.session.get(self.base_url + "/", timeout=self.TIMEOUT, allow_redirects=True)
            baseline["homepage_length"] = len(r.text)
            # Take a distinctive middle snippet (avoids header/footer noise)
            mid = len(r.text) // 2
            baseline["homepage_snippet"] = r.text[mid:mid + 200]
        except requests.RequestException:
            pass

        return baseline

    def _is_false_positive(self, resp) -> bool:
        """
        Return True when a 200 response is almost certainly a soft-404 / catch-all:
          1. The response length is within 15 % of a known soft-404 length.
          2. The response length is within 10 % of the homepage length AND
             a 200-char snippet of the homepage appears verbatim in the body.
          3. The response body is shorter than 200 chars (nearly empty page).
        """
        body = resp.text
        length = len(body)

        # Rule 3: suspiciously short
        if length < 200:
            return True

        # Rule 1: matches known soft-404 size
        for soft_len in self._baseline["soft_404_lengths"]:
            if soft_len > 0 and abs(length - soft_len) / soft_len < 0.15:
                return True

        # Rule 2: mirrors the homepage
        hp_len = self._baseline["homepage_length"]
        if hp_len > 0 and abs(length - hp_len) / hp_len < 0.10:
            snippet = self._baseline["homepage_snippet"]
            if snippet and snippet in body:
                return True

        return False

    # ── Public entry point ───────────────────────────────────────
    def run_all_checks(self) -> dict:
        """Execute every BAC check and return combined results."""
        if self.log:
            self.log.header(f"Broken Access Control scan gestart op {self.target_url}")
        checks_map = [
            ("idor",                       "IDOR detectie",              self._check_idor),
            ("parameter_manipulation",     "Parameter manipulatie",      self._check_parameter_manipulation),
            ("forced_browsing",            "Forced browsing",            self._check_forced_browsing),
            ("http_method_tampering",      "HTTP method tampering",      self._check_http_method_tampering),
            ("directory_listing",          "Directory listing",          self._check_directory_listing),
            ("sensitive_files",            "Gevoelige bestanden",        self._check_sensitive_files),
            ("api_endpoints",              "API endpoint discovery",     self._check_api_endpoints),
            ("error_info_leak",            "Error info leaks",           self._check_error_info_leak),
            ("cors_misconfiguration",      "CORS misconfiguratie",       self._check_cors),
            ("privilege_escalation_hints", "Privilege escalation hints", self._check_privilege_escalation_hints),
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

    # ── 1. IDOR Detection ────────────────────────────────────────
    def _check_idor(self) -> dict:
        """
        Check if the URL or page contains sequential/predictable IDs
        that could be manipulated to access other users' data.
        """
        result = {"status": "info", "findings": []}
        try:
            resp = self.session.get(self.target_url, timeout=self.TIMEOUT)
            body = resp.text

            # Check URL parameters for numeric IDs
            parsed = urlparse(self.target_url)
            params = parse_qs(parsed.query)
            id_param_names = ["id", "uid", "user_id", "userid", "account",
                              "doc", "file", "order", "no", "num", "profile",
                              "item", "product", "invoice"]

            for param, values in params.items():
                if param.lower() in id_param_names:
                    result["findings"].append({
                        "type": "url_parameter",
                        "parameter": param,
                        "value": values[0],
                        "risk": "medium",
                        "description": (
                            f"Parameter '{param}={values[0]}' in URL lijkt op een "
                            f"object reference. Probeer de waarde te wijzigen "
                            f"(bijv. {int(values[0])+1 if values[0].isdigit() else 'andere waarde'}) "
                            f"om te testen op IDOR."
                        ),
                    })
                elif values[0].isdigit():
                    result["findings"].append({
                        "type": "numeric_parameter",
                        "parameter": param,
                        "value": values[0],
                        "risk": "low",
                        "description": (
                            f"Parameter '{param}' bevat numerieke waarde '{values[0]}'. "
                            f"Kan een sequentieel ID zijn."
                        ),
                    })

            # Scan page for links with sequential IDs
            links_with_ids = re.findall(
                r'href=["\']([^"\']*[?&](?:id|uid|user_id|file|doc|order|profile|item)\s*=\s*\d+[^"\']*)["\']',
                body, re.IGNORECASE
            )
            for link in links_with_ids[:5]:
                result["findings"].append({
                    "type": "page_link_with_id",
                    "url": link,
                    "risk": "medium",
                    "description": f"Link met numeriek ID gevonden: {link}",
                })

            # Check for sequential file patterns (file1.json, file2.json, etc.)
            file_patterns = re.findall(
                r'["\']([^"\']*(?:file|data|doc|page|item)\d+\.[a-z]+)["\']',
                body, re.IGNORECASE
            )
            if file_patterns:
                seen = set()
                for fp in file_patterns:
                    if fp not in seen:
                        seen.add(fp)
                        result["findings"].append({
                            "type": "sequential_file",
                            "file": fp,
                            "risk": "medium",
                            "description": (
                                f"Sequentieel bestandspatroon gevonden: '{fp}'. "
                                f"Probeer ontbrekende nummers (bijv. file3.json als die ontbreekt)."
                            ),
                        })

            result["status"] = "found" if result["findings"] else "clean"

        except requests.RequestException as e:
            result["status"] = "error"
            result["error"] = str(e)

        return result

    # ── 2. Parameter Manipulation ────────────────────────────────
    def _check_parameter_manipulation(self) -> dict:
        """
        Check if adding role/privilege parameters to requests changes behavior.
        Tests common parameter names like admin, role, is_admin, etc.
        """
        result = {"status": "info", "findings": []}
        try:
            # First get the normal response
            normal_resp = self.session.get(self.target_url, timeout=self.TIMEOUT)
            normal_length = len(normal_resp.text)

            # Parameters that might grant elevated access
            priv_params = [
                ("admin", "true"), ("admin", "1"),
                ("is_admin", "true"), ("is_admin", "1"),
                ("role", "admin"), ("role", "administrator"),
                ("user", "admin"), ("name", "admin"),
                ("access", "admin"), ("privilege", "admin"),
                ("level", "admin"), ("auth", "admin"),
                ("debug", "true"), ("test", "true"),
            ]

            for param_name, param_value in priv_params:
                try:
                    test_url = self.target_url
                    separator = "&" if "?" in test_url else "?"
                    test_url = f"{test_url}{separator}{param_name}={param_value}"

                    test_resp = self.session.get(test_url, timeout=self.TIMEOUT)

                    # Check if the response changed significantly
                    length_diff = abs(len(test_resp.text) - normal_length)
                    status_diff = test_resp.status_code != normal_resp.status_code

                    if status_diff or length_diff > 100:
                        result["findings"].append({
                            "type": "response_changed",
                            "parameter": f"{param_name}={param_value}",
                            "risk": "high" if length_diff > 500 else "medium",
                            "status_code": test_resp.status_code,
                            "length_difference": length_diff,
                            "description": (
                                f"Response verandert bij toevoegen van '{param_name}={param_value}'. "
                                f"Status: {test_resp.status_code}, "
                                f"Lengteverschil: {length_diff} bytes. "
                                f"Mogelijke privilege escalation!"
                            ),
                        })
                except requests.RequestException:
                    continue

            result["status"] = "found" if result["findings"] else "clean"

        except requests.RequestException as e:
            result["status"] = "error"
            result["error"] = str(e)

        return result

    # ── 3. Forced Browsing ───────────────────────────────────────
    def _check_forced_browsing(self) -> dict:
        """
        Try accessing common admin/config pages directly without authentication.
        """
        result = {"status": "info", "findings": []}

        admin_paths = [
            "/admin", "/admin/", "/administrator",
            "/admin/login", "/admin/dashboard",
            "/wp-admin", "/wp-login.php",
            "/cpanel", "/phpmyadmin",
            "/manager", "/manage",
            "/dashboard", "/panel",
            "/console", "/debug",
            "/api/admin", "/api/users",
            "/api/v1/users", "/api/v2/users",
            "/user/admin", "/account/admin",
            "/swagger", "/swagger-ui", "/api-docs",
            "/graphql", "/graphiql",
            "/server-info", "/server-status",
            "/status", "/health", "/info",
            "/actuator", "/actuator/env",
            "/elmah.axd", "/trace.axd",
        ]

        for path in admin_paths:
            try:
                url = urljoin(self.base_url, path)
                self._l("info", "forced_browsing", f"Probing {url}")
                resp = self.session.get(url, timeout=self.TIMEOUT, allow_redirects=False)

                if resp.status_code == 200:
                    # Filter soft-404s / catch-all pages before reporting
                    if not self._is_false_positive(resp):
                        result["findings"].append({
                            "path": path,
                            "status_code": 200,
                            "risk": "high",
                            "content_length": len(resp.text),
                            "description": (
                                f"Pad '{path}' is toegankelijk (HTTP 200). "
                                f"Mogelijk een onbeveiligd admin/config endpoint."
                            ),
                        })
                elif resp.status_code in (301, 302):
                    location = resp.headers.get("Location", "")
                    if "login" in location.lower():
                        result["findings"].append({
                            "path": path,
                            "status_code": resp.status_code,
                            "redirect_to": location,
                            "risk": "low",
                            "description": (
                                f"Pad '{path}' bestaat maar redirect naar login ({location}). "
                                f"Admin panel aanwezig maar beschermd."
                            ),
                        })
                elif resp.status_code == 403:
                    result["findings"].append({
                        "path": path,
                        "status_code": 403,
                        "risk": "low",
                        "description": (
                            f"Pad '{path}' geeft 403 Forbidden. "
                            f"Pad bestaat maar toegang is geweigerd."
                        ),
                    })

            except requests.RequestException:
                continue

        result["status"] = "found" if result["findings"] else "clean"
        return result

    # ── 4. HTTP Method Tampering ─────────────────────────────────
    def _check_http_method_tampering(self) -> dict:
        """
        Test if the server accepts unusual HTTP methods.
        Some servers bypass access controls for non-standard methods.
        """
        result = {"status": "info", "findings": []}
        try:
            methods = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD", "TRACE"]
            get_resp = self.session.get(self.target_url, timeout=self.TIMEOUT)

            for method in methods:
                if method == "GET":
                    continue
                try:
                    resp = self.session.request(method, self.target_url, timeout=self.TIMEOUT)

                    if method == "OPTIONS" and resp.status_code == 200:
                        allow = resp.headers.get("Allow", "")
                        if allow:
                            result["findings"].append({
                                "method": "OPTIONS",
                                "allowed_methods": allow,
                                "risk": "info",
                                "description": f"Server accepteert deze methodes: {allow}",
                            })

                    elif method == "TRACE" and resp.status_code == 200:
                        result["findings"].append({
                            "method": "TRACE",
                            "risk": "medium",
                            "description": (
                                "TRACE methode is ingeschakeld. "
                                "Dit kan gebruikt worden voor Cross-Site Tracing (XST) aanvallen."
                            ),
                        })

                    elif method in ("PUT", "DELETE", "PATCH") and resp.status_code in (200, 201, 204):
                        result["findings"].append({
                            "method": method,
                            "status_code": resp.status_code,
                            "risk": "medium",
                            "description": (
                                f"Server accepteert {method} requests (HTTP {resp.status_code}). "
                                f"Controleer of autorisatie correct is voor deze methode."
                            ),
                        })

                except requests.RequestException:
                    continue

            result["status"] = "found" if result["findings"] else "clean"

        except requests.RequestException as e:
            result["status"] = "error"
            result["error"] = str(e)

        return result

    # ── 5. Directory Listing ─────────────────────────────────────
    def _check_directory_listing(self) -> dict:
        """Check if directory listing is enabled on common paths."""
        result = {"status": "info", "findings": []}

        dirs_to_check = [
            "/", "/images/", "/img/", "/assets/",
            "/static/", "/uploads/", "/files/",
            "/data/", "/backup/", "/backups/",
            "/css/", "/js/", "/scripts/",
            "/media/", "/docs/", "/documents/",
            "/public/", "/temp/", "/tmp/",
        ]

        dir_listing_signatures = [
            "Index of /", "Directory listing for",
            "<title>Directory listing", "Parent Directory",
            "[To Parent Directory]", "directory listing denied",
        ]

        for dir_path in dirs_to_check:
            try:
                url = urljoin(self.base_url, dir_path)
                resp = self.session.get(url, timeout=self.TIMEOUT)

                if resp.status_code == 200:
                    for sig in dir_listing_signatures:
                        if sig.lower() in resp.text.lower():
                            result["findings"].append({
                                "path": dir_path,
                                "risk": "medium",
                                "description": (
                                    f"Directory listing is ingeschakeld op '{dir_path}'. "
                                    f"Alle bestanden in deze map zijn zichtbaar."
                                ),
                            })
                            break

            except requests.RequestException:
                continue

        result["status"] = "found" if result["findings"] else "clean"
        return result

    # ── 6. Sensitive File Exposure ───────────────────────────────
    def _check_sensitive_files(self) -> dict:
        """Check for exposed configuration/backup/secret files."""
        result = {"status": "info", "findings": []}

        sensitive_paths = [
            # Environment & config
            ("/.env", "Environment variabelen (database wachtwoorden, API keys)"),
            ("/.env.backup", "Backup van environment bestand"),
            ("/config.php", "PHP configuratie bestand"),
            ("/config.yml", "YAML configuratie bestand"),
            ("/config.json", "JSON configuratie bestand"),
            ("/settings.py", "Django/Python settings bestand"),
            ("/application.properties", "Spring Boot configuratie"),
            ("/web.config", "ASP.NET configuratie"),

            # Git
            ("/.git/config", "Git configuratie — broncode mogelijk toegankelijk"),
            ("/.git/HEAD", "Git HEAD — repository aanwezig op server"),
            ("/.gitignore", "Git ignore bestand — onthult projectstructuur"),

            # Backups
            ("/backup.sql", "SQL database backup"),
            ("/database.sql", "SQL database dump"),
            ("/backup.zip", "Backup archief"),
            ("/site.tar.gz", "Site archief"),
            ("/dump.sql", "Database dump"),

            # Logs
            ("/error.log", "Error log bestand"),
            ("/access.log", "Access log bestand"),
            ("/debug.log", "Debug log bestand"),

            # Package managers
            ("/package.json", "Node.js dependencies — onthult gebruikte libraries"),
            ("/composer.json", "PHP Composer dependencies"),
            ("/Gemfile", "Ruby dependencies"),
            ("/requirements.txt", "Python dependencies"),

            # Other
            ("/phpinfo.php", "PHP info pagina — onthult volledige serverconfiguratie"),
            ("/info.php", "PHP info pagina"),
            ("/.htaccess", "Apache configuratie"),
            ("/.htpasswd", "Apache wachtwoorden"),
            ("/crossdomain.xml", "Flash cross-domain policy"),
            ("/clientaccesspolicy.xml", "Silverlight access policy"),
        ]

        for path, description in sensitive_paths:
            try:
                url = urljoin(self.base_url, path)
                self._l("info", "sensitive_files", f"Checking {url}")
                resp = self.session.get(url, timeout=self.TIMEOUT)

                if resp.status_code == 200 and len(resp.text) > 10:
                    # Verify it's not a soft-404 / catch-all page
                    is_html_error = (
                        "not found" in resp.text.lower()[:500]
                        or "404" in resp.text[:200]
                    )
                    if not is_html_error and not self._is_false_positive(resp):
                        risk = "high"
                        if path in ("/.gitignore", "/package.json", "/composer.json",
                                    "/requirements.txt", "/Gemfile", "/crossdomain.xml"):
                            risk = "medium"

                        result["findings"].append({
                            "path": path,
                            "risk": risk,
                            "content_preview": resp.text[:150].strip(),
                            "description": f"Gevoelig bestand toegankelijk: {description}",
                        })

            except requests.RequestException:
                continue

        result["status"] = "found" if result["findings"] else "clean"
        return result

    # ── 7. API Endpoint Discovery ────────────────────────────────
    def _check_api_endpoints(self) -> dict:
        """Probe common API endpoints that might lack authentication."""
        result = {"status": "info", "findings": []}

        api_paths = [
            "/api", "/api/", "/api/v1", "/api/v2",
            "/api/users", "/api/v1/users",
            "/api/admin", "/api/config",
            "/api/status", "/api/health",
            "/api/user/1", "/api/user/0",
            "/api/profile", "/api/account",
            "/api/data", "/api/export",
            "/api/docs", "/api/swagger.json",
            "/api/openapi.json",
            "/graphql",
            "/rest/user", "/rest/admin",
        ]

        for path in api_paths:
            try:
                url = urljoin(self.base_url, path)
                resp = self.session.get(url, timeout=self.TIMEOUT)

                if resp.status_code == 200:
                    content_type = resp.headers.get("Content-Type", "")
                    is_json = "json" in content_type or resp.text.strip().startswith(("{", "["))

                    if (is_json or "swagger" in path or "graphql" in path) and not self._is_false_positive(resp):
                        result["findings"].append({
                            "path": path,
                            "status_code": 200,
                            "content_type": content_type,
                            "risk": "medium",
                            "preview": resp.text[:200].strip(),
                            "description": (
                                f"API endpoint '{path}' is toegankelijk zonder authenticatie. "
                                f"Content-Type: {content_type}"
                            ),
                        })

            except requests.RequestException:
                continue

        result["status"] = "found" if result["findings"] else "clean"
        return result

    # ── 8. Error Information Leak ────────────────────────────────
    def _check_error_info_leak(self) -> dict:
        """
        Trigger errors by sending malformed input and check if the
        error response leaks internal information.
        """
        result = {"status": "info", "findings": []}

        # Parse existing URL params and try to cause errors
        parsed = urlparse(self.target_url)
        params = parse_qs(parsed.query)

        # Error-triggering payloads
        error_payloads = [
            ("1", "Numerieke waarde"),
            ("0", "Nul-waarde"),
            ("-1", "Negatieve waarde"),
            ("999999999", "Extreem hoge waarde"),
            ("' OR '1'='1", "SQL-achtige input"),
            ("{{7*7}}", "Template injection test"),
            ("<script>", "Script tag"),
            ("undefined", "Undefined string"),
            ("null", "Null string"),
            ("../../../etc/passwd", "Path traversal"),
        ]

        # Test error triggering on the target URL
        error_test_paths = [
            ("?err=1", "Error parameter"),
            ("?debug=1", "Debug parameter"),
            ("?error=true", "Error trigger"),
            ("?test=1", "Test parameter"),
            ("?id=-1", "Negatief ID"),
            ("?id=99999999", "Onbestaand ID"),
        ]

        info_leak_patterns = [
            (r"(?i)traceback", "Python traceback zichtbaar"),
            (r"(?i)stack\s*trace", "Stack trace zichtbaar"),
            (r"(?i)at\s+[\w.]+\([\w.]+:\d+\)", "Java/JS stack trace"),
            (r"(?i)fatal\s+error", "Fatal error bericht"),
            (r"(?i)warning.*on line \d+", "PHP warning met bestandspad"),
            (r"(?i)syntax\s+error", "Syntax error zichtbaar"),
            (r"(?i)mysql_", "MySQL functienaam gelekt"),
            (r"(?i)pg_query", "PostgreSQL functienaam gelekt"),
            (r"(?i)sqlite", "SQLite referentie gelekt"),
            (r"(?i)SQLSTATE", "SQL State error gelekt"),
            (r"(?i)exception\s+in\s+/", "Exception met bestandspad"),
            (r"/home/\w+/", "Server bestandspad gelekt"),
            (r"/var/www/", "Server bestandspad gelekt"),
            (r"/usr/local/", "Server bestandspad gelekt"),
            (r"(?i)key\d*\s*[:=]\s*\{?[a-zA-Z0-9]+\}?", "Mogelijke key/secret in error"),
        ]

        # Test error paths
        for path, desc in error_test_paths:
            try:
                url = self.base_url + path
                resp = self.session.get(url, timeout=self.TIMEOUT)

                for pattern, leak_desc in info_leak_patterns:
                    if re.search(pattern, resp.text):
                        result["findings"].append({
                            "type": "error_info_leak",
                            "path": path,
                            "risk": "medium",
                            "leak_type": leak_desc,
                            "description": f"Error op '{path}' lekt info: {leak_desc}",
                        })
                        break

            except requests.RequestException:
                continue

        # Test with existing parameters modified
        if params:
            for param_name in list(params.keys())[:3]:
                for payload, payload_desc in error_payloads[:5]:
                    try:
                        test_params = dict(params)
                        test_params[param_name] = [payload]
                        query = urlencode(test_params, doseq=True)
                        test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{query}"

                        resp = self.session.get(test_url, timeout=self.TIMEOUT)

                        for pattern, leak_desc in info_leak_patterns:
                            if re.search(pattern, resp.text):
                                result["findings"].append({
                                    "type": "param_error_leak",
                                    "parameter": param_name,
                                    "payload": payload,
                                    "risk": "medium",
                                    "description": (
                                        f"Parameter '{param_name}' met waarde '{payload}' "
                                        f"({payload_desc}) lekt info: {leak_desc}"
                                    ),
                                })
                                break

                    except requests.RequestException:
                        continue

        result["status"] = "found" if result["findings"] else "clean"
        return result

    # ── 9. CORS Misconfiguration ─────────────────────────────────
    def _check_cors(self) -> dict:
        """
        Check if CORS is misconfigured, allowing any origin to make requests.
        """
        result = {"status": "info", "findings": []}
        try:
            # Test with a random evil origin
            evil_origin = "https://evil-attacker-site.com"
            headers = {**self.HEADERS, "Origin": evil_origin}

            resp = self.session.get(
                self.target_url, headers=headers, timeout=self.TIMEOUT
            )

            acao = resp.headers.get("Access-Control-Allow-Origin", "")
            acac = resp.headers.get("Access-Control-Allow-Credentials", "")

            if acao == "*":
                risk = "high" if acac.lower() == "true" else "medium"
                result["findings"].append({
                    "type": "wildcard_origin",
                    "risk": risk,
                    "allow_credentials": acac,
                    "description": (
                        "CORS staat alle origins toe (Access-Control-Allow-Origin: *). "
                        + ("In combinatie met Allow-Credentials is dit kritiek!" if acac.lower() == "true"
                           else "Elke website kan requests maken naar deze server.")
                    ),
                })
            elif acao == evil_origin:
                result["findings"].append({
                    "type": "reflected_origin",
                    "risk": "high",
                    "reflected_origin": evil_origin,
                    "description": (
                        "CORS reflecteert de Origin header terug! "
                        "Elke website kan geauthenticeerde requests maken naar deze server."
                    ),
                })

            # Check if null origin is allowed
            null_headers = {**self.HEADERS, "Origin": "null"}
            null_resp = self.session.get(
                self.target_url, headers=null_headers, timeout=self.TIMEOUT
            )
            null_acao = null_resp.headers.get("Access-Control-Allow-Origin", "")
            if null_acao == "null":
                result["findings"].append({
                    "type": "null_origin_allowed",
                    "risk": "medium",
                    "description": (
                        "CORS staat 'null' origin toe. "
                        "Aanvallers kunnen dit misbruiken via sandboxed iframes."
                    ),
                })

            result["status"] = "found" if result["findings"] else "clean"

        except requests.RequestException as e:
            result["status"] = "error"
            result["error"] = str(e)

        return result

    # ── 10. Privilege Escalation Hints ───────────────────────────
    def _check_privilege_escalation_hints(self) -> dict:
        """
        Look for hidden form fields, role indicators, or JWT tokens
        that might reveal privilege escalation opportunities.
        """
        result = {"status": "info", "findings": []}
        try:
            resp = self.session.get(self.target_url, timeout=self.TIMEOUT)
            body = resp.text

            # Hidden form fields that control access
            hidden_fields = re.findall(
                r'<input[^>]+type=["\']hidden["\'][^>]*name=["\']([^"\']+)["\'][^>]*value=["\']([^"\']*)["\']',
                body, re.IGNORECASE
            )
            # Also reversed attribute order
            hidden_fields += re.findall(
                r'<input[^>]+name=["\']([^"\']+)["\'][^>]*type=["\']hidden["\'][^>]*value=["\']([^"\']*)["\']',
                body, re.IGNORECASE
            )

            suspicious_field_names = [
                "role", "admin", "is_admin", "isadmin", "privilege",
                "level", "access", "permission", "group", "type",
                "user_type", "usertype", "account_type",
            ]

            for field_name, field_value in hidden_fields:
                if field_name.lower() in suspicious_field_names:
                    result["findings"].append({
                        "type": "hidden_field",
                        "field_name": field_name,
                        "field_value": field_value,
                        "risk": "high",
                        "description": (
                            f"Verborgen formulierveld '{field_name}={field_value}' gevonden. "
                            f"Dit kan gemanipuleerd worden via DevTools of Burp Suite "
                            f"om privileges te escaleren."
                        ),
                    })

            # Check for role/permission indicators in page content
            role_patterns = [
                (r'(?i)["\']role["\']\s*:\s*["\'](\w+)["\']', "Role in JSON"),
                (r'(?i)["\']is_admin["\']\s*:\s*(true|false|\d)', "Admin flag in JSON"),
                (r'(?i)["\']privilege["\']\s*:\s*["\'](\w+)["\']', "Privilege level in JSON"),
                (r'(?i)["\']usertype["\']\s*:\s*["\'](\w+)["\']', "User type in JSON"),
                (r'(?i)data-role=["\'](\w+)["\']', "Role in HTML data attribute"),
            ]

            for pattern, desc in role_patterns:
                matches = re.findall(pattern, body)
                for match in matches:
                    result["findings"].append({
                        "type": "role_indicator",
                        "pattern": desc,
                        "value": match,
                        "risk": "medium",
                        "description": f"{desc}: '{match}' gevonden in de pagina.",
                    })

            # Check for JWT tokens in page (might be manipulable)
            jwt_pattern = r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+'
            jwts = re.findall(jwt_pattern, body)
            if jwts:
                result["findings"].append({
                    "type": "jwt_token",
                    "risk": "medium",
                    "count": len(jwts),
                    "description": (
                        f"{len(jwts)} JWT token(s) gevonden in pagina. "
                        f"Decodeer via jwt.io om te zien of role/admin claims aanpasbaar zijn."
                    ),
                })

            result["status"] = "found" if result["findings"] else "clean"

        except requests.RequestException as e:
            result["status"] = "error"
            result["error"] = str(e)

        return result
