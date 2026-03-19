from app.scanner.auth_config import AuthConfig
"""
Endpoint Crawler + Multi-Scanner
─────────────────────────────────
Discovers all reachable endpoints on a target site and runs
BAC + Auth scans on each one found.

Discovery methods:
 1. HTML anchor tags          – <a href="...">
 2. HTML form actions         – <form action="...">
 3. JavaScript source files   – fetch/axios/XHR calls, route definitions,
                                string literals that look like paths
 4. robots.txt               – Disallow / Allow paths
 5. sitemap.xml              – <loc> entries
 6. data-* HTML attributes   – data-url, data-href, data-endpoint, data-src
 7. Meta refresh / redirects – <meta http-equiv="refresh">
 8. CSS url() references     – background-image, @import

For every unique internal path found, the crawler runs:
  - BrokenAccessControlScanner
  - BrokenAuthScanner
"""

import re
import requests
from urllib.parse import urljoin, urlparse, urlunparse
from app.scanner.bac_scanner import BrokenAccessControlScanner
from app.scanner.auth_scanner import BrokenAuthScanner


class EndpointCrawler:
    TIMEOUT = 10
    MAX_ENDPOINTS_TO_SCAN = 30   # cap to avoid very long scan times
    MAX_JS_FILES = 10            # max JS files to fetch and parse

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

    def _l(self, method, msg, **kw):
        if self.log:
            getattr(self.log, method)("crawler", msg, **kw)

    # ── Public entry point ───────────────────────────────────────
    def run(self) -> dict:
        """Crawl for endpoints, then scan each one."""
        if self.log:
            self.log.header(f"Endpoint Crawler gestart op {self.target_url}")
        self._l("info", "Pagina ophalen en endpoints ontdekken…")
        discovered = self._discover_endpoints()
        n = len(discovered.get("endpoints", []))
        self._l("info", f"{n} unieke endpoints gevonden — scannen gestart")
        scan_results = self._scan_endpoints(discovered["endpoints"])
        self._l("done", f"Crawler klaar — {n} endpoints verwerkt")
        return {
            "target": self.target_url,
            "discovery": discovered,
            "scan_results": scan_results,
        }

    # ── Discovery ────────────────────────────────────────────────
    def _discover_endpoints(self) -> dict:
        """
        Fetch the target page and all linked JS files, then extract
        every internal path we can find.
        """
        sources = {}   # path -> list of source descriptions

        def add(path: str, source: str):
            """Normalise and register a path."""
            path = path.strip()
            if not path or path.startswith("#") or path.startswith("mailto:") or path.startswith("javascript:"):
                return
            # Make absolute, keep only same-origin paths
            abs_url = urljoin(self.base_url, path)
            parsed = urlparse(abs_url)
            if parsed.netloc != urlparse(self.base_url).netloc:
                return
            # Normalise: strip query+fragment to get the bare path
            clean_path = parsed.path or "/"
            if clean_path not in sources:
                sources[clean_path] = []
            if source not in sources[clean_path]:
                sources[clean_path].append(source)

        # ── Fetch root page ──────────────────────────────────────
        try:
            resp = self.session.get(self.target_url, timeout=self.TIMEOUT)
            html = resp.text
        except requests.RequestException as e:
            return {"endpoints": [], "error": str(e), "sources_detail": {}}

        # 1. <a href>
        for href in re.findall(r'<a[^>]+href=["\']([^"\']+)["\']', html, re.IGNORECASE):
            add(href, "HTML <a href>")

        # 2. <form action>
        for action in re.findall(r'<form[^>]+action=["\']([^"\']+)["\']', html, re.IGNORECASE):
            add(action, "HTML <form action>")

        # 3. data-* attributes (data-url, data-href, data-endpoint, data-src, data-action)
        for val in re.findall(
            r'data-(?:url|href|endpoint|src|action|path)=["\']([^"\']+)["\']',
            html, re.IGNORECASE
        ):
            add(val, "HTML data-* attribute")

        # 4. meta refresh
        for val in re.findall(
            r'<meta[^>]+http-equiv=["\']refresh["\'][^>]+content=["\'][^"\']*url=([^"\']+)["\']',
            html, re.IGNORECASE
        ):
            add(val, "meta refresh")

        # 5. robots.txt
        self._parse_robots(add)

        # 6. sitemap.xml
        self._parse_sitemap(add)

        # 7. JS files — collect src URLs from the page
        js_srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.IGNORECASE)
        js_fetched = []
        for src in js_srcs[:self.MAX_JS_FILES]:
            abs_js = urljoin(self.target_url, src)
            if urlparse(abs_js).netloc != urlparse(self.base_url).netloc:
                continue  # skip CDN scripts
            try:
                js_resp = self.session.get(abs_js, timeout=self.TIMEOUT)
                js_text = js_resp.text
                js_fetched.append(src)
                self._extract_from_js(js_text, abs_js, add)
            except requests.RequestException:
                continue

        # 8. Inline <script> blocks
        for block in re.findall(r'<script(?:[^>]*)>(.*?)</script>', html, re.DOTALL | re.IGNORECASE):
            self._extract_from_js(block, "inline <script>", add)

        # Always include the root itself
        add("/", "root")

        # Build sorted endpoint list
        endpoints = sorted(sources.keys())
        return {
            "endpoints": endpoints,
            "count": len(endpoints),
            "js_files_parsed": js_fetched,
            "sources_detail": sources,
        }

    def _parse_robots(self, add):
        """Extract paths from robots.txt."""
        try:
            resp = self.session.get(urljoin(self.base_url, "/robots.txt"), timeout=self.TIMEOUT)
            if resp.status_code == 200:
                for match in re.findall(r'^(?:Disallow|Allow):\s*(.+)$', resp.text, re.MULTILINE | re.IGNORECASE):
                    path = match.strip()
                    if path and path != "/":
                        add(path, "robots.txt")
        except requests.RequestException:
            pass

    def _parse_sitemap(self, add):
        """Extract paths from sitemap.xml."""
        for path in ["/sitemap.xml", "/sitemap_index.xml"]:
            try:
                resp = self.session.get(urljoin(self.base_url, path), timeout=self.TIMEOUT)
                if resp.status_code == 200 and "<loc>" in resp.text.lower():
                    for loc in re.findall(r'<loc>(.*?)</loc>', resp.text):
                        add(loc.strip(), "sitemap.xml")
                    break
            except requests.RequestException:
                pass

    def _extract_from_js(self, js_text: str, source_label: str, add):
        """
        Extract path-like strings from a JavaScript source.
        Covers:
          - fetch("...") / axios.get("...") / $.ajax({url:"..."})
          - XHR .open("GET", "...")
          - path/route string literals (e.g. "/api/v1/users")
          - Express/Vue/React Router-style route definitions
          - app.get / router.post / Route definitions
        """
        # fetch / axios / jQuery ajax / XHR calls
        api_call_patterns = [
            r'fetch\s*\(\s*["\']([^"\']+)["\']',
            r'axios\s*\.\s*(?:get|post|put|delete|patch)\s*\(\s*["\']([^"\']+)["\']',
            r'\$\.(?:ajax|get|post)\s*\(\s*["\']([^"\']+)["\']',
            r'\.open\s*\(\s*["\'][A-Z]+["\'],\s*["\']([^"\']+)["\']',
            r'url\s*:\s*["\']([^"\']+)["\']',
            r'endpoint\s*[=:]\s*["\']([^"\']+)["\']',
            r'baseURL\s*[=:]\s*["\']([^"\']+)["\']',
            r'apiUrl\s*[=:]\s*["\']([^"\']+)["\']',
        ]
        for pattern in api_call_patterns:
            for match in re.findall(pattern, js_text):
                add(match, f"JS fetch/XHR in {source_label}")

        # Router-style route definitions
        route_patterns = [
            r'(?:app|router)\s*\.\s*(?:get|post|put|delete|patch|use)\s*\(\s*["\']([^"\']+)["\']',
            r'path\s*:\s*["\']([/][^"\']+)["\']',
            r'route\s*:\s*["\']([/][^"\']+)["\']',
            r'(?:to|from)\s*:\s*["\']([/][^"\']+)["\']',
        ]
        for pattern in route_patterns:
            for match in re.findall(pattern, js_text):
                add(match, f"JS route definition in {source_label}")

        # Generic path string literals: anything starting with / and looking like a path
        # Must be: starts with /, has at least one more char, no spaces, no protocol
        path_literals = re.findall(r'["\'](/[a-zA-Z0-9_\-./]{2,60})["\']', js_text)
        for path in path_literals:
            # Filter out obvious non-paths: CSS selectors, file extensions we don't care about
            if re.search(r'\.(css|png|jpg|gif|svg|ico|woff|ttf|eot|map)$', path, re.IGNORECASE):
                continue
            add(path, f"JS path literal in {source_label}")

    # ── Scanning ─────────────────────────────────────────────────
    def _scan_endpoints(self, endpoints: list) -> list:
        """Run BAC + Auth scanners on each discovered endpoint."""
        results = []
        to_scan = endpoints[:self.MAX_ENDPOINTS_TO_SCAN]
        total = len(to_scan)

        for idx, path in enumerate(to_scan, 1):
            full_url = self.base_url + path
            self._l("info", f"[{idx}/{total}] Endpoint scannen: {path}")

            # Quick HEAD check
            try:
                head = self.session.head(full_url, timeout=self.TIMEOUT, allow_redirects=False)
                status = head.status_code
                self._l("info", f"  → HTTP {status}")
            except requests.RequestException:
                status = None
                self._l("warn", f"  → Niet bereikbaar")

            endpoint_result = {
                "path": path,
                "url": full_url,
                "http_status": status,
                "bac": None,
                "auth": None,
            }

            if status is None or status >= 500:
                endpoint_result["skipped"] = "unreachable or server error"
                self._l("warn", f"  → Overgeslagen (status {status})")
                results.append(endpoint_result)
                continue

            try:
                bac = BrokenAccessControlScanner(full_url, logger=self.log, auth_config=self.auth_config)
                endpoint_result["bac"] = bac.run_all_checks()["checks"]
            except Exception as e:
                endpoint_result["bac"] = {"error": str(e)}
                self._l("error", f"  BAC scanner fout: {e}")

            try:
                auth = BrokenAuthScanner(full_url, logger=self.log, auth_config=self.auth_config)
                endpoint_result["auth"] = auth.run_all_checks()["checks"]
            except Exception as e:
                endpoint_result["auth"] = {"error": str(e)}
                self._l("error", f"  Auth scanner fout: {e}")

            results.append(endpoint_result)

        return results
