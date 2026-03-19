// ═══════════════════════════════════════════════════════════
// VulnScope — Scanner Logic
// Supports multiple scanner modules (fingerprint, BAC, etc.)
// ═══════════════════════════════════════════════════════════

const CHECK_LABELS = {
    // Fingerprinting
    http_headers:     { icon: '<i class="ph-bold ph-globe-simple"></i>', label: "HTTP Response Headers" },
    cookies:          { icon: '<i class="ph-bold ph-cookie"></i>', label: "Cookie Analyse" },
    robots_txt:       { icon: '<i class="ph-bold ph-robot"></i>', label: "robots.txt" },
    sitemap_xml:      { icon: '<i class="ph-bold ph-map-trifold"></i>', label: "sitemap.xml" },
    html_comments:    { icon: '<i class="ph-bold ph-chat-dots"></i>', label: "HTML Comments" },
    javascript_files: { icon: '<i class="ph-bold ph-file-js"></i>', label: "JavaScript Bestanden" },
    meta_tags:        { icon: '<i class="ph-bold ph-tag"></i>', label: "Meta Tags" },
    security_headers: { icon: '<i class="ph-bold ph-shield-check"></i>', label: "Security Headers" },
    technology:       { icon: '<i class="ph-bold ph-cpu"></i>', label: "Technologie Detectie" },
    error_pages:      { icon: '<i class="ph-bold ph-warning-circle"></i>', label: "Error Page Fingerprinting" },
    // Broken Access Control
    idor:                       { icon: '<i class="ph-bold ph-link-break"></i>', label: "IDOR Detection" },
    parameter_manipulation:     { icon: '<i class="ph-bold ph-sliders-horizontal"></i>', label: "Parameter Manipulatie" },
    forced_browsing:            { icon: '<i class="ph-bold ph-door-open"></i>', label: "Forced Browsing" },
    http_method_tampering:      { icon: '<i class="ph-bold ph-arrows-left-right"></i>', label: "HTTP Method Tampering" },
    directory_listing:          { icon: '<i class="ph-bold ph-folder-notch-open"></i>', label: "Directory Listing" },
    sensitive_files:            { icon: '<i class="ph-bold ph-file-lock"></i>', label: "Sensitive File Exposure" },
    api_endpoints:              { icon: '<i class="ph-bold ph-plugs-connected"></i>', label: "API Endpoint Discovery" },
    error_info_leak:            { icon: '<i class="ph-bold ph-bug"></i>', label: "Error Information Leak" },
    cors_misconfiguration:      { icon: '<i class="ph-bold ph-globe"></i>', label: "CORS Misconfiguratie" },
    privilege_escalation_hints: { icon: '<i class="ph-bold ph-crown"></i>', label: "Privilege Escalation Hints" },
    // Broken Authentication
    login_forms:            { icon: '<i class="ph-bold ph-sign-in"></i>', label: "Login Formulier Detectie" },
    default_credentials:    { icon: '<i class="ph-bold ph-password"></i>', label: "Default Credentials" },
    username_enumeration:   { icon: '<i class="ph-bold ph-user-list"></i>', label: "Username Enumeration" },
    brute_force_protection: { icon: '<i class="ph-bold ph-shield-warning"></i>', label: "Brute Force Bescherming" },
    password_policy:        { icon: '<i class="ph-bold ph-lock-simple"></i>', label: "Wachtwoord Beleid" },
    verbose_errors:         { icon: '<i class="ph-bold ph-chat-text"></i>', label: "Verbose Error Messages" },
    password_reset:         { icon: '<i class="ph-bold ph-arrow-counter-clockwise"></i>', label: "Password Reset Flaws" },
    session_management:     { icon: '<i class="ph-bold ph-identification-card"></i>', label: "Session Management" },
    credentials_in_source:  { icon: '<i class="ph-bold ph-eye"></i>', label: "Credentials in Broncode" },
    auth_bypass:            { icon: '<i class="ph-bold ph-sign-out"></i>', label: "Authentication Bypass" },
};

const STATUS_LABELS = {
    found: "Gevonden", clean: "Veilig", error: "Error",
    not_found: "Niet gevonden", info: "Info",
};

const SCAN_MODULES = {
    fingerprint: {
        id: "check-fingerprint", endpoint: "/api/scan/fingerprint", label: "Fingerprinting",
        steps: ["HTTP headers analyseren...", "Cookies inspecteren...", "robots.txt ophalen...",
                "HTML broncode scannen...", "JavaScript analyseren...", "Security headers controleren...",
                "Technologie detecteren..."],
        checkKeys: ["http_headers","cookies","robots_txt","sitemap_xml","html_comments",
                     "javascript_files","meta_tags","security_headers","technology","error_pages"],
        kbLink: "/knowledge/fingerprinting", kbLabel: "Fingerprinting leren →",
    },
    bac: {
        id: "check-bac", endpoint: "/api/scan/bac", label: "Broken Access Control",
        steps: ["IDOR patronen zoeken...", "Parameter manipulatie testen...", "Admin paden proberen...",
                "HTTP methodes testen...", "Gevoelige bestanden zoeken...", "API endpoints ontdekken...",
                "CORS configuratie controleren...", "Error info leaks testen..."],
        checkKeys: ["idor","parameter_manipulation","forced_browsing","http_method_tampering",
                     "directory_listing","sensitive_files","api_endpoints","error_info_leak",
                     "cors_misconfiguration","privilege_escalation_hints"],
        kbLink: "/knowledge/broken-access-control", kbLabel: "Broken Access Control leren →",
    },
    auth: {
        id: "check-auth", endpoint: "/api/scan/auth", label: "Broken Authentication",
        steps: ["Login formulieren zoeken...", "Default credentials testen...", "Username enumeration checken...",
                "Brute force bescherming testen...", "Wachtwoord beleid analyseren...",
                "Password reset checken...", "Session management analyseren...",
                "Credentials in broncode zoeken..."],
        checkKeys: ["login_forms","default_credentials","username_enumeration","brute_force_protection",
                     "password_policy","verbose_errors","password_reset","session_management",
                     "credentials_in_source","auth_bypass"],
        kbLink: "/knowledge/broken-authentication", kbLabel: "Broken Authentication leren →",
    },
};

const CRAWL_MODULE = {
    id: "check-crawl",
    endpoint: "/api/scan/crawl",
    label: "Endpoint Crawler",
    steps: [
        "HTML links en forms verzamelen...",
        "JavaScript bestanden downloaden en parsen...",
        "fetch/axios/XHR calls extraheren...",
        "Route definities zoeken in JS...",
        "robots.txt en sitemap.xml doorzoeken...",
        "data-* attributen scannen...",
        "Gevonden endpoints scannen op BAC...",
        "Gevonden endpoints scannen op Auth...",
    ],
};


// ── Live log state ───────────────────────────────────────────
let _evtSource = null;
let _logStats  = { high: 0, medium: 0, low: 0, found: 0 };

const LOG_ICONS = {
    header: "❯❯", info: "·", found: "▶",
    warn: "⚠", error: "✖", done: "✔", finish: "★",
};

function _logAppend(event) {
    const body = document.getElementById("log-body");
    if (!body) return;
    const riskCls = event.risk ? `risk-${event.risk}` : "";
    const div = document.createElement("div");
    div.className = `log-line log-line--${event.level} ${riskCls}`;
    const ts    = new Date(event.ts);
    const tsStr = ts.toTimeString().slice(0,8) + "." + String(ts.getMilliseconds()).padStart(3,"0");
    const check = event.check ? `<span class="log-line__check">[${event.check}]</span>` : "";
    const risk  = event.risk  ? `<span class="log-risk log-risk--${event.risk}">${event.risk}</span>` : "";
    div.innerHTML =
        `<span class="log-line__ts">${tsStr}</span>` +
        `<span class="log-line__icon">${LOG_ICONS[event.level] || "·"}</span>` +
        check +
        `<span class="log-line__msg">${escapeHtml(event.message)}</span>` +
        risk;
    body.appendChild(div);
    body.scrollTop = body.scrollHeight;
}

function _logStatsUpdate() {
    const el = document.getElementById("log-stats");
    if (!el) return;
    el.innerHTML =
        `<span style="color:#ef4444;">H:${_logStats.high}</span>` +
        `<span style="color:#f97316;">M:${_logStats.medium}</span>` +
        `<span style="color:#eab308;">L:${_logStats.low}</span>` +
        `<span style="color:var(--accent);">∑${_logStats.found}</span>`;
}


async function startScan() {
    const input = document.getElementById("target-url");
    const btn   = document.getElementById("start-scan");
    const term  = document.getElementById("log-terminal");
    const body  = document.getElementById("log-body");
    const res   = document.getElementById("scan-results");
    const dot   = document.getElementById("log-dot-green");
    const title = document.getElementById("log-terminal-title");

    let url = input.value.trim();
    if (!url) { input.focus(); return; }
    if (!url.startsWith("http://") && !url.startsWith("https://")) url = "http://" + url;

    // Collect active modules
    const active = Object.entries(SCAN_MODULES)
        .filter(([, m]) => { const cb = document.getElementById(m.id); return cb && cb.checked; })
        .map(([k]) => k);
    const crawlActive = (() => { const cb = document.getElementById(CRAWL_MODULE.id); return cb && cb.checked; })();
    if (active.length === 0 && !crawlActive) { alert("Selecteer minstens één scanner module."); return; }
    const modules = [...active, ...(crawlActive ? ["crawl"] : [])];

    // Stop any previous stream
    if (_evtSource) { _evtSource.close(); _evtSource = null; }

    // Reset UI
    btn.disabled = true;
    btn.textContent = "Scanning…";
    res.classList.add("hidden");
    res.innerHTML = "";
    body.innerHTML = "";
    _logStats = { high: 0, medium: 0, low: 0, found: 0 };
    _logStatsUpdate();
    term.classList.remove("hidden");
    dot.classList.add("active");
    title.textContent = `vulnscope — ${url}`;

    // Start scan on backend
    let scanId;
    try {
        const authPayload = getAuthPayload();
        const r = await fetch("/api/scan/start", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url, modules, ...(authPayload ? { auth: authPayload } : {}) }),
        });
        if (!r.ok) throw new Error((await r.json()).error || "Start mislukt");
        scanId = (await r.json()).scan_id;
    } catch (err) {
        dot.classList.remove("active");
        btn.disabled = false;
        btn.textContent = "Scan starten";
        _logAppend({ ts: Date.now(), level: "error", check: "start", message: String(err) });
        return;
    }

    // Open SSE stream → drive terminal live
    _evtSource = new EventSource(`/api/scan/stream/${scanId}`);

    _evtSource.onmessage = (e) => {
        const event = JSON.parse(e.data);
        if (event.level === "found") {
            _logStats.found++;
            if (event.risk === "high")   _logStats.high++;
            if (event.risk === "medium") _logStats.medium++;
            if (event.risk === "low")    _logStats.low++;
            _logStatsUpdate();
        }
        _logAppend(event);

        if (event.level === "finish") {
            _evtSource.close();
            _evtSource = null;
            dot.classList.remove("active");
            btn.disabled = false;
            btn.textContent = "Scan starten";
            _pollResult(scanId, url, active, crawlActive, res);
        }
    };

    _evtSource.onerror = () => {
        _logAppend({ ts: Date.now(), level: "error", check: "sse",
                     message: "Verbinding verbroken — scan mogelijk nog bezig." });
        _evtSource.close();
        _evtSource = null;
        dot.classList.remove("active");
        btn.disabled = false;
        btn.textContent = "Scan starten";
        // Still try to get the result
        _pollResult(scanId, url, active, crawlActive, res);
    };
}


async function _pollResult(scanId, url, active, crawlActive, res) {
    _logAppend({ ts: Date.now(), level: "info", check: "", message: "Resultaten ophalen…" });
    for (let i = 0; i < 40; i++) {
        await new Promise(r => setTimeout(r, 800));
        try {
            const r = await fetch(`/api/scan/result/${scanId}`);
            const d = await r.json();
            if (d.ready) {
                _logAppend({ ts: Date.now(), level: "done", check: "", message: "Rapport klaar ↓" });
                try {
                    renderResults({
                        target: d.data.target || url,
                        checks: d.data.checks || {},
                        activeModules: active,
                        crawlData: d.data.crawlData || null,
                    }, res);
                } catch (renderErr) {
                    res.classList.remove("hidden");
                    res.innerHTML = `<div class="empty-state"><div class="empty-state__icon">
                        <i class="ph-bold ph-warning-octagon"></i></div>
                        <h3>Render fout</h3><p>${escapeHtml(String(renderErr))}</p></div>`;
                    console.error("renderResults:", renderErr);
                }
                return;
            }
        } catch (_) {}
    }
    _logAppend({ ts: Date.now(), level: "error", check: "", message: "Timeout: resultaten niet ontvangen." });
}


function renderResults(data, container) {
    container.classList.remove("hidden");
    const checks = data.checks || {};
    const crawl  = data.crawlData || null;

    // Count findings across normal modules
    let counts = { high: 0, medium: 0, low: 0 };
    for (const checkData of Object.values(checks)) {
        for (const f of (checkData.findings || [])) {
            if (counts[f.risk] !== undefined) counts[f.risk]++;
        }
    }
    // Also count crawl findings
    if (crawl) {
        for (const ep of (crawl.scan_results || [])) {
            for (const checkGroup of [ep.bac, ep.auth]) {
                if (!checkGroup || checkGroup.error) continue;
                for (const checkData of Object.values(checkGroup)) {
                    for (const f of (checkData.findings || [])) {
                        if (counts[f.risk] !== undefined) counts[f.risk]++;
                    }
                }
            }
        }
    }

    let html = `
        <div class="results-header">
            <h2 class="section-title">Scan Resultaten</h2>
            <span class="results-header__target">${escapeHtml(data.target)}</span>
        </div>
        <div class="results-summary">
            <div class="summary-badge summary-badge--high">● ${counts.high} hoog risico</div>
            <div class="summary-badge summary-badge--medium">● ${counts.medium} gemiddeld</div>
            <div class="summary-badge summary-badge--low">● ${counts.low} laag</div>
        </div>`;

    // Render normal modules
    for (const key of (data.activeModules || [])) {
        const mod = SCAN_MODULES[key];
        if (!mod) continue;
        const relevantKeys = mod.checkKeys.filter(k => checks[k]);
        if (relevantKeys.length === 0) continue;
        html += `<h3 class="results-module-title">${mod.label}</h3>`;
        for (const ck of relevantKeys) {
            html += renderCheckCard(ck, checks[ck]);
        }
    }

    // Render crawl results
    if (crawl) {
        html += renderCrawlSection(crawl);
    }

    // KB links
    const kbHtml = (data.activeModules || [])
        .map(k => SCAN_MODULES[k])
        .filter(m => m && m.kbLink)
        .map(m => `<a href="${m.kbLink}" class="btn btn--ghost">${m.kbLabel}</a>`)
        .join("");
    if (kbHtml) html += `<div style="margin-top:24px;text-align:center;display:flex;gap:12px;justify-content:center;flex-wrap:wrap;">${kbHtml}</div>`;

    container.innerHTML = html;
}


function renderCrawlSection(crawl) {
    const discovery   = crawl.discovery   || {};
    const scanResults = crawl.scan_results || [];
    const endpoints   = discovery.endpoints || [];
    const jsParsed    = discovery.js_files_parsed || [];
    const sources     = discovery.sources_detail  || {};

    // ── Discovery summary card ──────────────────────────────────
    let html = `<h3 class="results-module-title"><i class="ph-bold ph-graph"></i> Endpoint Crawler</h3>`;

    html += `
    <div class="check-card">
        <div class="check-card__header" onclick="toggleCard(this)">
            <span class="check-card__title">
                <i class="ph-bold ph-compass"></i> Ontdekte Endpoints
                <span style="color:var(--text-muted);font-weight:400;font-size:0.82rem;">(${endpoints.length} gevonden)</span>
            </span>
            <span class="check-card__status check-card__status--${endpoints.length > 0 ? 'found' : 'clean'}">${endpoints.length > 0 ? 'Gevonden' : 'Leeg'}</span>
        </div>
        <div class="check-card__body open">`;

    if (endpoints.length === 0) {
        html += `<p style="color:var(--text-muted);font-size:0.88rem;">Geen endpoints gevonden.</p>`;
    } else {
        // Stats row
        html += `
        <div style="display:flex;gap:16px;flex-wrap:wrap;margin-bottom:14px;">
            <span style="font-size:0.82rem;color:var(--text-muted);">
                <i class="ph-bold ph-files"></i> ${endpoints.length} unieke paden
            </span>
            <span style="font-size:0.82rem;color:var(--text-muted);">
                <i class="ph-bold ph-file-js"></i> ${jsParsed.length} JS-bestanden geparsed
            </span>
        </div>`;

        // Endpoint table
        html += `<div style="overflow-x:auto;"><table style="width:100%;border-collapse:collapse;font-size:0.82rem;">
            <thead>
                <tr style="border-bottom:1px solid var(--border);">
                    <th style="text-align:left;padding:6px 8px;color:var(--text-muted);font-weight:500;">Pad</th>
                    <th style="text-align:left;padding:6px 8px;color:var(--text-muted);font-weight:500;">Bronnen</th>
                    <th style="text-align:center;padding:6px 8px;color:var(--text-muted);font-weight:500;">HTTP</th>
                    <th style="text-align:center;padding:6px 8px;color:var(--text-muted);font-weight:500;">Findings</th>
                </tr>
            </thead>
            <tbody>`;

        for (const ep of endpoints) {
            const scanResult = scanResults.find(r => r.path === ep);
            const status     = scanResult ? scanResult.http_status : null;
            const skipped    = scanResult ? scanResult.skipped    : null;

            // Count findings for this endpoint
            let epFindings = { high: 0, medium: 0, low: 0 };
            if (scanResult && !skipped) {
                for (const checkGroup of [scanResult.bac, scanResult.auth]) {
                    if (!checkGroup || checkGroup.error) continue;
                    for (const checkData of Object.values(checkGroup)) {
                        for (const f of (checkData.findings || [])) {
                            if (epFindings[f.risk] !== undefined) epFindings[f.risk]++;
                        }
                    }
                }
            }

            const totalFindings = epFindings.high + epFindings.medium + epFindings.low;
            const findingsBadge = totalFindings === 0
                ? `<span style="color:var(--text-muted);">—</span>`
                : [
                    epFindings.high   > 0 ? `<span style="color:#ef4444;font-weight:600;">${epFindings.high}H</span>` : "",
                    epFindings.medium > 0 ? `<span style="color:#f97316;">${epFindings.medium}M</span>` : "",
                    epFindings.low    > 0 ? `<span style="color:#eab308;">${epFindings.low}L</span>` : "",
                  ].filter(Boolean).join(" ");

            const statusColor = !status ? "var(--text-muted)"
                : status < 300  ? "#22c55e"
                : status < 400  ? "#eab308"
                : status < 500  ? "#f97316"
                : "#ef4444";

            const srcList = (sources[ep] || []).join(", ");

            const rowId = `ep-${ep.replace(/[^a-zA-Z0-9]/g, "_")}`;
            const hasDetail = scanResult && !skipped;

            html += `<tr style="border-bottom:1px solid var(--border);cursor:${hasDetail ? 'pointer' : 'default'};"
                        ${hasDetail ? `onclick="toggleEpDetail('${rowId}')"` : ""}>
                <td style="padding:7px 8px;font-family:monospace;font-size:0.8rem;">${escapeHtml(ep)}</td>
                <td style="padding:7px 8px;color:var(--text-muted);font-size:0.78rem;max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(srcList)}">${escapeHtml(srcList)}</td>
                <td style="padding:7px 8px;text-align:center;font-weight:600;color:${statusColor};">${status || (skipped ? "skip" : "—")}</td>
                <td style="padding:7px 8px;text-align:center;">${findingsBadge}</td>
            </tr>`;

            if (hasDetail) {
                html += `<tr id="${rowId}" style="display:none;background:var(--surface-2,rgba(0,0,0,0.03));">
                    <td colspan="4" style="padding:0;">
                        <div style="padding:12px 16px;">
                            ${renderEpDetail(scanResult)}
                        </div>
                    </td>
                </tr>`;
            }
        }

        html += `</tbody></table></div>`;

        // JS files parsed list
        if (jsParsed.length > 0) {
            html += `<details style="margin-top:14px;">
                <summary style="cursor:pointer;color:var(--text-muted);font-size:0.82rem;">
                    JS-bestanden geparsed (${jsParsed.length})
                </summary>
                <ul style="margin:8px 0 0 16px;font-size:0.8rem;font-family:monospace;color:var(--text-muted);">
                    ${jsParsed.map(f => `<li>${escapeHtml(f)}</li>`).join("")}
                </ul>
            </details>`;
        }
    }

    html += `</div></div>`;
    return html;
}


function renderEpDetail(ep) {
    let html = "";
    const groups = [
        { label: "Broken Access Control", data: ep.bac },
        { label: "Broken Authentication", data: ep.auth },
    ];

    for (const { label, data } of groups) {
        if (!data || data.error) {
            html += `<p style="font-size:0.8rem;color:var(--text-muted);">${label}: ${data?.error || "niet beschikbaar"}</p>`;
            continue;
        }

        // Collect only checks that actually have findings
        const withFindings = Object.entries(data).filter(([, v]) => (v.findings || []).length > 0);
        if (withFindings.length === 0) {
            html += `<p style="font-size:0.8rem;color:var(--text-muted);margin-bottom:6px;"><strong>${label}:</strong> geen findings</p>`;
            continue;
        }

        html += `<p style="font-size:0.8rem;font-weight:600;margin:6px 0 4px;">${label}</p>`;
        for (const [checkKey, checkData] of withFindings) {
            const meta = CHECK_LABELS[checkKey] || { label: checkKey };
            html += `<div style="margin-bottom:6px;">
                <span style="font-size:0.78rem;color:var(--text-muted);">${meta.label}</span>`;
            for (const f of (checkData.findings || [])) {
                const desc = f.description || findingToText(f);
                html += `<div class="finding-row" style="margin-top:3px;">
                    <span class="finding-row__risk finding-row__risk--${f.risk || 'info'}">${f.risk || 'info'}</span>
                    <span class="finding-row__text" style="font-size:0.78rem;">${escapeHtml(desc)}</span>
                </div>`;
            }
            html += `</div>`;
        }
    }
    return html || `<p style="font-size:0.8rem;color:var(--text-muted);">Geen details beschikbaar.</p>`;
}


function toggleEpDetail(rowId) {
    const row = document.getElementById(rowId);
    if (!row) return;
    row.style.display = row.style.display === "none" ? "table-row" : "none";
}


function renderCheckCard(key, checkData) {
    const meta = CHECK_LABELS[key] || { icon: "●", label: key };
    const status = checkData.status || "info";
    const findings = checkData.findings || [];

    let html = `<div class="check-card"><div class="check-card__header" onclick="toggleCard(this)">
        <span class="check-card__title">${meta.icon} ${meta.label}
            <span style="color:var(--text-muted);font-weight:400;font-size:0.82rem;">(${findings.length} finding${findings.length!==1?'s':''})</span>
        </span>
        <span class="check-card__status check-card__status--${status}">${STATUS_LABELS[status]||status}</span>
    </div><div class="check-card__body">`;

    if (findings.length === 0) {
        html += `<p style="color:var(--text-muted);font-size:0.88rem;padding-top:8px;">Geen findings voor deze check.</p>`;
    }
    for (const f of findings) {
        const desc = f.description || findingToText(f);
        html += `<div class="finding-row"><span class="finding-row__risk finding-row__risk--${f.risk||'info'}">${f.risk||'info'}</span><span class="finding-row__text">${escapeHtml(desc)}</span></div>`;
    }

    if (key === "robots_txt" && checkData.raw_content)
        html += `<div style="margin-top:12px"><div class="kb-code"><div class="kb-code__title">Raw robots.txt</div><pre><code>${escapeHtml(checkData.raw_content)}</code></pre></div></div>`;
    if (key === "http_headers" && checkData.raw_headers)
        html += `<div style="margin-top:12px"><details><summary style="cursor:pointer;color:var(--text-muted);font-size:0.82rem;">Alle response headers tonen</summary><div class="kb-code" style="margin-top:8px"><pre><code>${escapeHtml(Object.entries(checkData.raw_headers).map(([k,v])=>`${k}: ${v}`).join('\n'))}</code></pre></div></details></div>`;
    if (key === "sensitive_files") {
        const previews = findings.filter(f => f.content_preview);
        for (const f of previews.slice(0, 3))
            html += `<div style="margin-top:8px"><details><summary style="cursor:pointer;color:var(--text-muted);font-size:0.82rem;">Preview: ${escapeHtml(f.path)}</summary><div class="kb-code" style="margin-top:8px"><pre><code>${escapeHtml(f.content_preview)}</code></pre></div></details></div>`;
    }

    html += `</div></div>`;
    return html;
}


function toggleCard(header) { header.nextElementSibling.classList.toggle("open"); }

function findingToText(f) {
    const parts = [];
    if (f.header) parts.push(`Header: ${f.header}`);
    if (f.value) parts.push(`Value: ${f.value}`);
    if (f.name) parts.push(f.name);
    if (f.path) parts.push(`Path: ${f.path}`);
    if (f.url) parts.push(`URL: ${f.url}`);
    if (f.technology) parts.push(`${f.technology} (${f.category})`);
    if (f.parameter) parts.push(`Param: ${f.parameter}`);
    if (f.method) parts.push(`Method: ${f.method}`);
    return parts.join(" — ") || JSON.stringify(f);
}

function escapeHtml(str) { const d = document.createElement("div"); d.textContent = str; return d.innerHTML; }

document.addEventListener("DOMContentLoaded", () => {
    const input = document.getElementById("target-url");
    if (input) input.addEventListener("keydown", e => { if (e.key === "Enter") startScan(); });
});


// ── Auth panel ───────────────────────────────────────────────────

function toggleAuthPanel() {
    const body  = document.getElementById("auth-panel-body");
    const caret = document.getElementById("auth-caret");
    const panel = document.getElementById("auth-panel");
    body.classList.toggle("hidden");
    caret.classList.toggle("open");
    panel.classList.toggle("auth-panel--active");
}

function switchAuthTab(tab) {
    ["cookies", "login"].forEach(t => {
        document.getElementById(`auth-body-${t}`).classList.toggle("hidden", t !== tab);
        document.getElementById(`tab-${t}`).classList.toggle("auth-tab--active", t === tab);
    });
}

function getAuthPayload() {
    const cookies    = (document.getElementById("auth-cookies")?.value  || "").trim();
    const authHeader = (document.getElementById("auth-header")?.value   || "").trim();
    const loginUrl   = (document.getElementById("auth-login-url")?.value || "").trim();
    const username   = (document.getElementById("auth-username")?.value  || "").trim();
    const password   = (document.getElementById("auth-password")?.value  || "").trim();
    const uField     = (document.getElementById("auth-username-field")?.value || "").trim();
    const pField     = (document.getElementById("auth-password-field")?.value || "").trim();

    if (!cookies && !authHeader && !loginUrl) return null;

    return {
        cookies,
        auth_header:     authHeader,
        login_url:       loginUrl,
        username,
        password,
        username_field:  uField || "username",
        password_field:  pField || "password",
    };
}

async function testAuth() {
    const url = document.getElementById("target-url").value.trim();
    if (!url) { alert("Vul eerst een URL in."); return; }

    const auth = getAuthPayload();
    if (!auth) { alert("Vul eerst auth-gegevens in."); return; }

    const btn = document.getElementById("auth-test-btn");
    const res = document.getElementById("auth-test-result");
    btn.disabled = true;
    btn.textContent = "Testen…";
    res.textContent = "";

    try {
        const r = await fetch("/api/scan/test-auth", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url: url.startsWith("http") ? url : "http://" + url, auth }),
        });
        const d = await r.json();

        const color = d.looks_authenticated ? "#22c55e" : d.looks_like_login_page ? "#ef4444" : "#eab308";
        res.innerHTML = `<span style="color:${color};font-weight:600;">${escapeHtml(d.message)}</span>`
            + (d.cookies_active?.length ? ` &nbsp;·&nbsp; <span style="color:var(--text-muted);">${d.cookies_active.length} cookie(s) actief</span>` : "")
            + (d.login_error ? ` &nbsp;·&nbsp; <span style="color:#ef4444;">${escapeHtml(d.login_error)}</span>` : "");
    } catch (e) {
        res.innerHTML = `<span style="color:#ef4444;">${escapeHtml(String(e))}</span>`;
    } finally {
        btn.disabled = false;
        btn.innerHTML = '<i class="ph-bold ph-flask"></i> Authenticatie testen';
    }
}
