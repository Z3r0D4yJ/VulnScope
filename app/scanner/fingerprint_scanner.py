from app.scanner.auth_config import AuthConfig
"""
Fingerprint Scanner Module
──────────────────────────
Performs passive reconnaissance on a target URL to gather information
about the technology stack, server configuration, and potential
information leaks.

Checks performed:
 1. HTTP Response Headers        – server, x-powered-by, etc.
 2. Cookie Analysis              – flags, naming patterns
 3. robots.txt                   – disallowed paths, sitemap refs
 4. sitemap.xml                  – exposed URL structure
 5. HTML Comment Extraction      – developer comments in source
 6. JavaScript File Discovery    – loaded scripts + inline secrets
 7. Meta Tag Analysis            – generator, framework hints
 8. Security Headers Audit       – CSP, HSTS, X-Frame-Options, etc.
 9. Technology Detection         – CMS / framework fingerprinting
10. Error Page Fingerprinting    – default error pages leak info
"""

import re
import requests
from urllib.parse import urljoin, urlparse


class FingerprintScanner:
    """Runs all fingerprinting checks against a single target URL."""

    # Timeout for every HTTP request (seconds)
    TIMEOUT = 10

    # Common User-Agent to avoid being blocked immediately
    HEADERS = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/120.0.0.0 Safari/537.36"
        )
    }

    def __init__(self, target_url: str, auth_config=None):
        self.target_url = target_url
        self.auth_config = auth_config
        self.base_url = f"{urlparse(target_url).scheme}://{urlparse(target_url).netloc}"
        self.session = requests.Session()
        self.session.headers.update(self.HEADERS)
        if self.auth_config:
            self.auth_config.apply(self.session)

    # ── Public entry point ───────────────────────────────────────
    def run_all_checks(self) -> dict:
        """Execute every fingerprinting check and return combined results."""
        return {
            "target": self.target_url,
            "checks": {
                "http_headers":       self._check_http_headers(),
                "cookies":            self._check_cookies(),
                "robots_txt":         self._check_robots_txt(),
                "sitemap_xml":        self._check_sitemap_xml(),
                "html_comments":      self._check_html_comments(),
                "javascript_files":   self._check_javascript_files(),
                "meta_tags":          self._check_meta_tags(),
                "security_headers":   self._check_security_headers(),
                "technology":         self._check_technology(),
                "error_pages":        self._check_error_pages(),
            },
        }

    # ── 1. HTTP Response Headers ─────────────────────────────────
    def _check_http_headers(self) -> dict:
        """Analyse response headers for server/technology info leaks."""
        result = {"status": "info", "findings": [], "raw_headers": {}}
        try:
            resp = self.session.head(self.target_url, timeout=self.TIMEOUT, allow_redirects=True)
            result["raw_headers"] = dict(resp.headers)

            # Headers that commonly leak technology info
            interesting = [
                "Server", "X-Powered-By", "X-AspNet-Version",
                "X-Runtime", "X-Generator", "X-Drupal-Cache",
                "X-Varnish", "Via", "X-Cache", "X-Request-Id",
                "X-Debug", "X-CF-Ray",
            ]
            for header in interesting:
                value = resp.headers.get(header)
                if value:
                    result["findings"].append({
                        "header": header,
                        "value": value,
                        "risk": "low" if header in ("Via", "X-Cache", "X-CF-Ray") else "medium",
                        "description": f"Header '{header}' reveals: {value}",
                    })

            if not result["findings"]:
                result["status"] = "clean"
            else:
                result["status"] = "found"

        except requests.RequestException as e:
            result["status"] = "error"
            result["error"] = str(e)

        return result

    # ── 2. Cookie Analysis ───────────────────────────────────────
    def _check_cookies(self) -> dict:
        """Inspect cookies for technology hints and missing security flags."""
        result = {"status": "info", "findings": []}
        try:
            resp = self.session.get(self.target_url, timeout=self.TIMEOUT, allow_redirects=True)
            cookies = resp.cookies

            if not cookies:
                result["status"] = "clean"
                return result

            # Known cookie name → technology mapping
            tech_cookies = {
                "PHPSESSID":        "PHP",
                "JSESSIONID":       "Java (Tomcat / Spring)",
                "ASP.NET_SessionId": "ASP.NET",
                "connect.sid":      "Node.js (Express)",
                "csrftoken":        "Django",
                "laravel_session":  "Laravel (PHP)",
                "wp-settings":      "WordPress",
                "_gh_sess":         "GitHub",
                "rack.session":     "Ruby (Rack)",
            }

            for cookie in cookies:
                finding = {
                    "name": cookie.name,
                    "value": cookie.value[:30] + "..." if len(cookie.value) > 30 else cookie.value,
                    "flags": [],
                    "risk": "low",
                }

                # Check technology hint
                for pattern, tech in tech_cookies.items():
                    if pattern.lower() in cookie.name.lower():
                        finding["technology_hint"] = tech
                        finding["risk"] = "medium"
                        break

                # Check security flags
                if not cookie.secure:
                    finding["flags"].append("Missing Secure flag")
                if not cookie.has_nonstandard_attr("HttpOnly") and "httponly" not in str(cookie).lower():
                    finding["flags"].append("Missing HttpOnly flag")
                if not cookie.has_nonstandard_attr("SameSite") and "samesite" not in str(cookie).lower():
                    finding["flags"].append("Missing SameSite flag")

                if finding["flags"]:
                    finding["risk"] = "medium"

                result["findings"].append(finding)

            result["status"] = "found" if result["findings"] else "clean"

        except requests.RequestException as e:
            result["status"] = "error"
            result["error"] = str(e)

        return result

    # ── 3. robots.txt ────────────────────────────────────────────
    def _check_robots_txt(self) -> dict:
        """Fetch and parse robots.txt for hidden paths."""
        result = {"status": "info", "findings": [], "raw_content": ""}
        try:
            url = urljoin(self.base_url, "/robots.txt")
            resp = self.session.get(url, timeout=self.TIMEOUT)

            if resp.status_code == 200 and "user-agent" in resp.text.lower():
                result["raw_content"] = resp.text[:2000]
                result["status"] = "found"

                # Extract disallowed paths
                disallowed = re.findall(r"Disallow:\s*(.+)", resp.text, re.IGNORECASE)
                for path in disallowed:
                    path = path.strip()
                    if path and path != "/":
                        result["findings"].append({
                            "type": "disallowed_path",
                            "path": path,
                            "risk": "low",
                            "description": f"Hidden path found: {path}",
                        })

                # Extract sitemaps
                sitemaps = re.findall(r"Sitemap:\s*(.+)", resp.text, re.IGNORECASE)
                for sm in sitemaps:
                    result["findings"].append({
                        "type": "sitemap_reference",
                        "url": sm.strip(),
                        "risk": "info",
                    })

                # Look for comments or keys in robots.txt
                keys = re.findall(r"(key\d*\s*[:=]\s*\{?[a-zA-Z0-9_]+\}?)", resp.text, re.IGNORECASE)
                for key in keys:
                    result["findings"].append({
                        "type": "potential_secret",
                        "value": key,
                        "risk": "high",
                        "description": "Possible secret/key found in robots.txt",
                    })
            else:
                result["status"] = "not_found"

        except requests.RequestException as e:
            result["status"] = "error"
            result["error"] = str(e)

        return result

    # ── 4. sitemap.xml ───────────────────────────────────────────
    def _check_sitemap_xml(self) -> dict:
        """Check for sitemap.xml which exposes URL structure."""
        result = {"status": "info", "findings": []}
        try:
            for path in ["/sitemap.xml", "/sitemap_index.xml", "/sitemap/"]:
                url = urljoin(self.base_url, path)
                resp = self.session.get(url, timeout=self.TIMEOUT)
                if resp.status_code == 200 and ("<url>" in resp.text.lower() or "<sitemap>" in resp.text.lower()):
                    urls_found = re.findall(r"<loc>(.*?)</loc>", resp.text)
                    result["status"] = "found"
                    result["findings"].append({
                        "path": path,
                        "urls_exposed": len(urls_found),
                        "sample_urls": urls_found[:10],
                        "risk": "low",
                        "description": f"Sitemap at {path} exposes {len(urls_found)} URLs",
                    })
                    break

            if not result["findings"]:
                result["status"] = "not_found"

        except requests.RequestException as e:
            result["status"] = "error"
            result["error"] = str(e)

        return result

    # ── 5. HTML Comments ─────────────────────────────────────────
    def _check_html_comments(self) -> dict:
        """Extract HTML comments that may contain sensitive info."""
        result = {"status": "info", "findings": []}
        try:
            resp = self.session.get(self.target_url, timeout=self.TIMEOUT)
            comments = re.findall(r"<!--(.*?)-->", resp.text, re.DOTALL)

            for comment in comments:
                comment = comment.strip()
                if not comment or len(comment) < 3:
                    continue

                finding = {
                    "comment": comment[:200],
                    "risk": "low",
                }

                # Check for particularly interesting content
                sensitive_patterns = [
                    (r"(?i)(password|passwd|pwd)", "Possible password reference"),
                    (r"(?i)(key\d*\s*[:=])", "Possible key/secret"),
                    (r"(?i)(todo|fixme|hack|bug)", "Developer note"),
                    (r"(?i)(version|v\d+\.\d+)", "Version information"),
                    (r"(?i)(api[_-]?key|token|secret)", "Possible API credential"),
                    (r"(?i)(admin|root|internal)", "Internal reference"),
                    (r"(?i)(debug|test)", "Debug/test reference"),
                ]

                for pattern, desc in sensitive_patterns:
                    if re.search(pattern, comment):
                        finding["risk"] = "medium"
                        finding["description"] = desc
                        break
                else:
                    finding["description"] = "HTML comment found"

                result["findings"].append(finding)

            result["status"] = "found" if result["findings"] else "clean"

        except requests.RequestException as e:
            result["status"] = "error"
            result["error"] = str(e)

        return result

    # ── 6. JavaScript File Discovery ─────────────────────────────
    def _check_javascript_files(self) -> dict:
        """Find loaded JS files and look for secrets in inline scripts."""
        result = {"status": "info", "findings": []}
        try:
            resp = self.session.get(self.target_url, timeout=self.TIMEOUT)

            # External JS files
            scripts_src = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', resp.text, re.IGNORECASE)
            for src in scripts_src:
                full_url = urljoin(self.target_url, src)
                finding = {
                    "type": "external_script",
                    "url": full_url,
                    "risk": "info",
                }

                # Try to fetch and check for secrets
                try:
                    js_resp = self.session.get(full_url, timeout=self.TIMEOUT)
                    js_text = js_resp.text[:5000]

                    secret_patterns = [
                        (r"(?i)(api[_-]?key|apikey)\s*[:=]\s*['\"]([^'\"]+)", "API key"),
                        (r"(?i)(secret|token)\s*[:=]\s*['\"]([^'\"]+)", "Secret/token"),
                        (r"(?i)(password|passwd)\s*[:=]\s*['\"]([^'\"]+)", "Password"),
                        (r"(?i)key\d*\s*[:=]\s*['\"]?\{?[a-zA-Z0-9_]+\}?", "Potential key"),
                    ]
                    for pattern, desc in secret_patterns:
                        matches = re.findall(pattern, js_text)
                        if matches:
                            finding["risk"] = "high"
                            finding["secret_type"] = desc
                            finding["description"] = f"Possible {desc} found in {src}"
                            break

                except requests.RequestException:
                    pass

                result["findings"].append(finding)

            # Inline scripts — look for secrets
            inline_scripts = re.findall(r"<script[^>]*>(.*?)</script>", resp.text, re.DOTALL | re.IGNORECASE)
            for i, script in enumerate(inline_scripts):
                if not script.strip():
                    continue
                secret_patterns = [
                    (r"(?i)(api[_-]?key|apikey)\s*[:=]\s*['\"]([^'\"]+)", "API key"),
                    (r"(?i)(secret|token)\s*[:=]\s*['\"]([^'\"]+)", "Secret/token"),
                    (r"(?i)(password|passwd)\s*[:=]\s*['\"]([^'\"]+)", "Password"),
                    (r"(?i)key\d*\s*[:=]\s*['\"]?\{?[a-zA-Z0-9_]+\}?", "Potential key"),
                    (r"(?i)console\.log\(", "Console.log statement"),
                ]
                for pattern, desc in secret_patterns:
                    if re.search(pattern, script):
                        result["findings"].append({
                            "type": "inline_script",
                            "index": i,
                            "risk": "medium" if desc == "Console.log statement" else "high",
                            "secret_type": desc,
                            "description": f"Possible {desc} in inline script #{i}",
                        })
                        break

            result["status"] = "found" if result["findings"] else "clean"

        except requests.RequestException as e:
            result["status"] = "error"
            result["error"] = str(e)

        return result

    # ── 7. Meta Tag Analysis ─────────────────────────────────────
    def _check_meta_tags(self) -> dict:
        """Extract meta tags that reveal technology/version info."""
        result = {"status": "info", "findings": []}
        try:
            resp = self.session.get(self.target_url, timeout=self.TIMEOUT)

            # All meta tags
            meta_tags = re.findall(
                r'<meta\s+[^>]*(?:name|property|http-equiv)\s*=\s*["\']([^"\']+)["\'][^>]*content\s*=\s*["\']([^"\']+)["\']',
                resp.text,
                re.IGNORECASE,
            )
            # Also catch reversed attribute order
            meta_tags += re.findall(
                r'<meta\s+[^>]*content\s*=\s*["\']([^"\']+)["\'][^>]*(?:name|property|http-equiv)\s*=\s*["\']([^"\']+)["\']',
                resp.text,
                re.IGNORECASE,
            )

            interesting_meta = ["generator", "author", "framework", "powered-by", "cms", "application-name"]
            for name, content in meta_tags:
                risk = "info"
                if name.lower() in interesting_meta:
                    risk = "medium"
                elif "version" in content.lower():
                    risk = "medium"

                if risk != "info":
                    result["findings"].append({
                        "name": name,
                        "content": content,
                        "risk": risk,
                        "description": f"Meta tag '{name}' reveals: {content}",
                    })

            result["status"] = "found" if result["findings"] else "clean"

        except requests.RequestException as e:
            result["status"] = "error"
            result["error"] = str(e)

        return result

    # ── 8. Security Headers Audit ────────────────────────────────
    def _check_security_headers(self) -> dict:
        """Check for presence/absence of important security headers."""
        result = {"status": "info", "findings": []}

        expected_headers = {
            "Content-Security-Policy": {
                "description": "Prevents XSS and data injection attacks",
                "risk": "medium",
            },
            "Strict-Transport-Security": {
                "description": "Forces HTTPS connections",
                "risk": "medium",
            },
            "X-Frame-Options": {
                "description": "Prevents clickjacking attacks",
                "risk": "medium",
            },
            "X-Content-Type-Options": {
                "description": "Prevents MIME-type sniffing",
                "risk": "low",
            },
            "Referrer-Policy": {
                "description": "Controls referrer information leakage",
                "risk": "low",
            },
            "Permissions-Policy": {
                "description": "Controls browser feature access",
                "risk": "low",
            },
            "X-XSS-Protection": {
                "description": "Legacy XSS filter (deprecated but still useful)",
                "risk": "low",
            },
        }

        try:
            resp = self.session.head(self.target_url, timeout=self.TIMEOUT, allow_redirects=True)

            for header, info in expected_headers.items():
                value = resp.headers.get(header)
                if value:
                    result["findings"].append({
                        "header": header,
                        "present": True,
                        "value": value,
                        "risk": "info",
                        "description": f"✓ {header} is set",
                    })
                else:
                    result["findings"].append({
                        "header": header,
                        "present": False,
                        "risk": info["risk"],
                        "description": f"✗ Missing {header} — {info['description']}",
                    })

            missing = [f for f in result["findings"] if not f["present"]]
            result["status"] = "found" if missing else "clean"

        except requests.RequestException as e:
            result["status"] = "error"
            result["error"] = str(e)

        return result

    # ── 9. Technology Detection ───────────────────────────────────
    def _check_technology(self) -> dict:
        """Detect CMS, frameworks, and libraries from HTML patterns."""
        result = {"status": "info", "findings": []}
        try:
            resp = self.session.get(self.target_url, timeout=self.TIMEOUT)
            body = resp.text.lower()

            # Technology signatures in HTML
            signatures = [
                # CMS
                ("wp-content", "WordPress", "CMS"),
                ("wp-includes", "WordPress", "CMS"),
                ("joomla", "Joomla", "CMS"),
                ("drupal", "Drupal", "CMS"),
                ("/sites/default/files", "Drupal", "CMS"),
                ("magento", "Magento", "E-commerce"),

                # JS Frameworks
                ("react", "React", "JS Framework"),
                ("__next", "Next.js", "JS Framework"),
                ("ng-version", "Angular", "JS Framework"),
                ("vue.js", "Vue.js", "JS Framework"),
                ("nuxt", "Nuxt.js", "JS Framework"),
                ("svelte", "Svelte", "JS Framework"),

                # CSS Frameworks
                ("bootstrap", "Bootstrap", "CSS Framework"),
                ("tailwind", "Tailwind CSS", "CSS Framework"),
                ("bulma", "Bulma", "CSS Framework"),

                # Server-side
                ("flask", "Flask", "Python Framework"),
                ("django", "Django", "Python Framework"),
                ("laravel", "Laravel", "PHP Framework"),
                ("express", "Express.js", "Node.js Framework"),

                # Analytics / third-party
                ("google-analytics", "Google Analytics", "Analytics"),
                ("gtag", "Google Tag Manager", "Analytics"),
                ("cloudflare", "Cloudflare", "CDN/Security"),
            ]

            seen = set()
            for pattern, tech, category in signatures:
                if pattern in body and tech not in seen:
                    seen.add(tech)
                    result["findings"].append({
                        "technology": tech,
                        "category": category,
                        "risk": "info",
                        "description": f"Detected {tech} ({category})",
                    })

            result["status"] = "found" if result["findings"] else "clean"

        except requests.RequestException as e:
            result["status"] = "error"
            result["error"] = str(e)

        return result

    # ── 10. Error Page Fingerprinting ────────────────────────────
    def _check_error_pages(self) -> dict:
        """Request non-existent pages to see if error pages leak info."""
        result = {"status": "info", "findings": []}
        try:
            # Request a page that almost certainly doesn't exist
            fake_paths = [
                "/this-page-does-not-exist-7f3a2b",
                "/wp-admin",       # WordPress admin
                "/administrator",  # Joomla admin
                "/admin",          # Generic admin panel
                "/.env",           # Environment file
                "/.git/config",    # Git config
                "/server-status",  # Apache status
                "/elmah.axd",      # ASP.NET error log
            ]

            for path in fake_paths:
                url = urljoin(self.base_url, path)
                try:
                    resp = self.session.get(url, timeout=self.TIMEOUT)

                    # Interesting if we get 200 on admin/config paths
                    if resp.status_code == 200 and path not in ["/this-page-does-not-exist-7f3a2b"]:
                        result["findings"].append({
                            "path": path,
                            "status_code": resp.status_code,
                            "risk": "high" if path in ("/.env", "/.git/config") else "medium",
                            "description": f"Path {path} is accessible (HTTP {resp.status_code})",
                        })

                    # Check error page for info leaks
                    if resp.status_code in (404, 403, 500):
                        # Look for technology hints in error page
                        error_sigs = [
                            (r"Apache/[\d.]+", "Apache version exposed"),
                            (r"nginx/[\d.]+", "Nginx version exposed"),
                            (r"Microsoft-IIS/[\d.]+", "IIS version exposed"),
                            (r"Express", "Express.js detected"),
                            (r"Werkzeug", "Werkzeug (Flask) detected"),
                            (r"Django", "Django detected"),
                            (r"PHP/[\d.]+", "PHP version exposed"),
                            (r"Tomcat/[\d.]+", "Tomcat version exposed"),
                        ]
                        for pattern, desc in error_sigs:
                            match = re.search(pattern, resp.text)
                            if match:
                                result["findings"].append({
                                    "path": path,
                                    "status_code": resp.status_code,
                                    "matched": match.group(),
                                    "risk": "medium",
                                    "description": desc,
                                })
                                break

                except requests.RequestException:
                    continue

            result["status"] = "found" if result["findings"] else "clean"

        except Exception as e:
            result["status"] = "error"
            result["error"] = str(e)

        return result
