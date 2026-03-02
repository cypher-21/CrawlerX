/**
 * CrawlerX v7.3 - Runtime Security Analyzer
 * Focused on browser-exclusive capabilities that CLI tools can't replicate
 * https://github.com/cypher-21
 */

(function () {
    'use strict';

    // Prevent duplicate injection — reset on context death to allow reinjection
    if (window.__crawlerx_loaded) {
        // If a previous instance died (context invalidated), allow replacement
        if (window.__crawlerx_lifecycle && !window.__crawlerx_lifecycle.alive) {
            // Old instance is dead, allow reinjection
            window.__crawlerx_loaded = false;
        } else {
            return;
        }
    }
    window.__crawlerx_loaded = true;

    // Skip non-scannable pages
    if (window.location.protocol === 'chrome:' ||
        window.location.protocol === 'chrome-extension:' ||
        window.location.protocol === 'about:') {
        return;
    }

    const pageUrl = window.location.href;
    const domain = window.location.hostname;

    // ========== CONFIGURATION ==========
    const CONFIG = {
        MAX_REQUESTS: 200,
        MAX_STORAGE_ITEMS: 100,
        RESPONSE_LIMIT: 10000,
        SCAN_DELAY: 2000
    };

    // ========== SECRET PATTERNS (Essential only) ==========
    const SECRET_PATTERNS = [
        // Cloud Keys
        { regex: /AKIA[A-Z0-9]{16}/g, label: 'AWS Access Key', severity: 'critical' },
        { regex: /ASIA[A-Z0-9]{16}/g, label: 'AWS Temp Key', severity: 'critical' },
        { regex: /ghp_[A-Za-z0-9]{36,}/g, label: 'GitHub PAT', severity: 'critical' },
        { regex: /gho_[A-Za-z0-9]{36,}/g, label: 'GitHub OAuth', severity: 'critical' },
        { regex: /glpat-[A-Za-z0-9\-]{20,}/g, label: 'GitLab PAT', severity: 'critical' },
        { regex: /sk_live_[0-9a-zA-Z]{24,}/g, label: 'Stripe Live Key', severity: 'critical' },
        { regex: /sk_test_[0-9a-zA-Z]{24,}/g, label: 'Stripe Test Key', severity: 'high' },
        { regex: /xox[baprs]-[0-9a-zA-Z\-]{20,}/g, label: 'Slack Token', severity: 'critical' },
        { regex: /AIza[0-9A-Za-z\-_]{35}/g, label: 'Google API Key', severity: 'high' },
        // AI Keys
        { regex: /sk-[a-zA-Z0-9]{32,}/g, label: 'OpenAI Key', severity: 'critical' },
        { regex: /sk-ant-[a-zA-Z0-9\-_]{40,}/g, label: 'Anthropic Key', severity: 'critical' },
        // Private Keys
        { regex: /-----BEGIN[A-Z ]*PRIVATE KEY-----/g, label: 'Private Key', severity: 'critical' },
        // Generic API Keys in JSON
        { regex: /["']api[_-]?key["']\s*[:=]\s*["']([a-zA-Z0-9_\-]{20,})["']/gi, label: 'API Key', severity: 'high' },
        { regex: /["']secret["']\s*[:=]\s*["']([a-zA-Z0-9_\-]{16,})["']/gi, label: 'Secret', severity: 'high' },
        // SG SendGrid
        { regex: /SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}/g, label: 'SendGrid API', severity: 'critical' }
    ];

    const TOKEN_PATTERNS = [
        { regex: /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, label: 'JWT', severity: 'high' },
        { regex: /Bearer\s+([a-zA-Z0-9_\-\.]{20,})/gi, label: 'Bearer Token', severity: 'high' }
    ];

    const DATABASE_PATTERNS = [
        { regex: /mongodb(\+srv)?:\/\/[^\s"'<>\)]+/g, label: 'MongoDB URI', severity: 'critical' },
        { regex: /postgres(ql)?:\/\/[^\s"'<>\)]+/g, label: 'PostgreSQL URI', severity: 'critical' },
        { regex: /mysql:\/\/[^\s"'<>\)]+/g, label: 'MySQL URI', severity: 'critical' },
        { regex: /redis:\/\/[^\s"'<>\)]+/g, label: 'Redis URI', severity: 'critical' }
    ];

    // ========== CLOUD URL PATTERNS (Minimal, high-value only) ==========
    const CLOUD_PATTERNS = [
        { regex: /https?:\/\/[a-z0-9\-]+\.s3[.\-][a-z0-9\-]+\.amazonaws\.com[^\s"'<>]*/gi, label: 'AWS S3', severity: 'high' },
        { regex: /https?:\/\/[a-z0-9\-]+\.s3\.amazonaws\.com[^\s"'<>]*/gi, label: 'AWS S3', severity: 'high' },
        { regex: /https?:\/\/s3[.\-][a-z0-9\-]+\.amazonaws\.com\/[a-z0-9\-]+[^\s"'<>]*/gi, label: 'AWS S3', severity: 'high' },
        { regex: /https?:\/\/[a-z0-9\-]+\.blob\.core\.windows\.net[^\s"'<>]*/gi, label: 'Azure Blob', severity: 'high' },
        { regex: /https?:\/\/storage\.googleapis\.com\/[a-z0-9\-]+[^\s"'<>]*/gi, label: 'GCS Bucket', severity: 'high' },
        { regex: /https?:\/\/[a-z0-9\-]+\.storage\.googleapis\.com[^\s"'<>]*/gi, label: 'GCS Bucket', severity: 'high' },
        { regex: /https?:\/\/[a-z0-9\-]+\.firebaseio\.com[^\s"'<>]*/gi, label: 'Firebase DB', severity: 'high' },
        { regex: /https?:\/\/[a-z0-9\-]+\.supabase\.co[^\s"'<>]*/gi, label: 'Supabase', severity: 'medium' }
    ];

    // ========== ADDITIONAL HIGH-VALUE PATTERNS (v7.3) ==========
    const EMAIL_PATTERN = {
        regex: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
        label: 'Email',
        severity: 'medium'
    };

    const INTERNAL_IP_PATTERN = {
        regex: /\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b/g,
        label: 'Internal IP',
        severity: 'high'
    };

    const DEBUG_PATTERNS = [
        { regex: /["']?debug["']?\s*[:=]\s*["']?true["']?/gi, label: 'Debug Mode', severity: 'high' },
        { regex: /console\.(log|debug|info|warn|error)\s*\([^)]*\)/g, label: 'Console Log', severity: 'info' },
        { regex: /(?:stack[_\s]?trace|internal.server.error|exception|traceback)/gi, label: 'Error/Debug', severity: 'medium' }
    ];

    const CREDENTIAL_PATTERNS = [
        { regex: /["']password["']\s*[:=]\s*["']([^"']{4,50})["']/gi, label: 'Hardcoded Password', severity: 'critical' },
        { regex: /["']username["']\s*[:=]\s*["']([^"']{2,50})["']/gi, label: 'Hardcoded Username', severity: 'high' },
        { regex: /["']admin["']\s*[:=]\s*["']([^"']{2,50})["']/gi, label: 'Admin Credential', severity: 'critical' }
    ];

    // HTML Comment Pattern
    const HTML_COMMENT_PATTERN = /<!--[\s\S]*?-->/g;

    const GRAPHQL_PATTERNS = [
        { regex: /__schema|__type|introspectionQuery/g, label: 'GraphQL Introspection', severity: 'high' },
        { regex: /["']query["']\s*:\s*["'][^"']*mutation[^"']*["']/gi, label: 'GraphQL Mutation', severity: 'medium' }
    ];

    // ========== LIVE NETWORK INTERCEPTION (Core Value) ==========
    const interceptedRequests = [];
    const interceptedHeaders = [];
    const interceptedBodies = []; // Store POST/PUT body data for parameter extraction
    const securityHeaderFindings = []; // Security header audit results
    const checkedOrigins = new Set(); // Track which origins we've audited
    let scanInProgress = false;
    let isScanningFiles = false; // Prevent scan-triggered fetches from causing re-scans

    // ========== LIFECYCLE CONTROLLER ==========
    // Single source of truth for extension context lifecycle.
    // When the extension is reloaded/updated, the service worker restarts but
    // this content script stays alive in the tab as an orphan. The lifecycle
    // controller detects this, atomically kills all operations, and allows
    // clean reinjection of a fresh content script.
    const lifecycle = {
        alive: true,
        _timers: [],
        _intervals: [],
        abortController: new AbortController(),

        // Kill all operations — called once, irreversible
        kill() {
            if (!this.alive) return;
            this.alive = false;
            // Cancel in-flight fetch requests (scanExternalJsFiles)
            this.abortController.abort();
            // Clear every registered timer and interval
            this._timers.forEach(id => clearTimeout(id));
            this._intervals.forEach(id => clearInterval(id));
            this._timers = [];
            this._intervals = [];
            // Reset injection guard so a fresh script can take over
            window.__crawlerx_loaded = false;
            scanInProgress = false;
            console.log('[CrawlerX] Context lost — all operations stopped.');
        },

        // Check context and auto-kill if dead. Returns true if still alive.
        check() {
            if (!this.alive) return false;
            if (!(chrome.runtime && chrome.runtime.id)) {
                this.kill();
                return false;
            }
            return true;
        },

        // Register a setTimeout — returns the timer ID
        setTimeout(fn, delay) {
            const id = setTimeout(() => {
                if (this.alive) fn();
            }, delay);
            this._timers.push(id);
            return id;
        },

        // Register a setInterval — returns the interval ID
        setInterval(fn, delay) {
            const id = setInterval(() => {
                if (!this.check()) return; // Auto-kills on first dead check
                fn();
            }, delay);
            this._intervals.push(id);
            return id;
        }
    };

    // Expose lifecycle for the reinjection guard above
    window.__crawlerx_lifecycle = lifecycle;

    function setupInterception() {
        // Fetch interception
        const originalFetch = window.fetch;
        window.fetch = async function (...args) {
            const url = typeof args[0] === 'string' ? args[0] : args[0]?.url || '';
            const options = args[1] || {};

            // Capture auth headers
            if (options.headers) {
                captureHeaders(options.headers, url, 'request');
            }

            // Capture POST/PUT body for parameter extraction
            if (options.body && (options.method === 'POST' || options.method === 'PUT' || options.method === 'PATCH')) {
                try {
                    let bodyText = '';
                    if (typeof options.body === 'string') {
                        bodyText = options.body;
                    } else if (options.body instanceof FormData) {
                        options.body.forEach((value, key) => {
                            interceptedBodies.push({ key, source: 'FormData' });
                        });
                    } else if (options.body instanceof URLSearchParams) {
                        bodyText = options.body.toString();
                    }
                    if (bodyText) {
                        interceptedBodies.push({ body: bodyText.substring(0, 5000), source: 'fetch' });
                    }
                } catch (e) { }
            }

            interceptedRequests.push({
                type: 'fetch',
                method: options.method || 'GET',
                url: url,
                timestamp: Date.now()
            });
            if (!isScanningFiles && lifecycle.alive) debouncedScan();

            // Limit memory
            if (interceptedRequests.length > CONFIG.MAX_REQUESTS) {
                interceptedRequests.shift();
            }

            try {
                const response = await originalFetch.apply(this, args);
                captureHeaders(response.headers, url, 'response');
                // Security header audit on same-origin responses
                auditSecurityHeaders(response.headers, url);
                return response;
            } catch (e) { throw e; }
        };

        // XHR interception
        const originalOpen = XMLHttpRequest.prototype.open;
        const originalSetHeader = XMLHttpRequest.prototype.setRequestHeader;
        const originalSend = XMLHttpRequest.prototype.send;

        XMLHttpRequest.prototype.open = function (method, url) {
            this._crawlerx = { method, url };
            interceptedRequests.push({
                type: 'xhr',
                method: method,
                url: url,
                timestamp: Date.now()
            });
            if (!isScanningFiles && lifecycle.alive) debouncedScan();
            return originalOpen.apply(this, arguments);
        };

        XMLHttpRequest.prototype.setRequestHeader = function (name, value) {
            if (this._crawlerx && /^(authorization|x-api-key|x-auth-token|x-access-token|x-csrf-token|bearer|cookie)/i.test(name)) {
                interceptedHeaders.push({
                    name, value,
                    url: this._crawlerx.url,
                    type: 'request',
                    timestamp: Date.now()
                });
            }
            return originalSetHeader.apply(this, arguments);
        };

        // Capture XHR POST/PUT/PATCH body
        XMLHttpRequest.prototype.send = function (body) {
            if (body && this._crawlerx && (this._crawlerx.method === 'POST' || this._crawlerx.method === 'PUT' || this._crawlerx.method === 'PATCH')) {
                try {
                    if (typeof body === 'string') {
                        interceptedBodies.push({ body: body.substring(0, 5000), source: 'xhr' });
                    } else if (body instanceof FormData) {
                        body.forEach((value, key) => {
                            interceptedBodies.push({ key, source: 'FormData' });
                        });
                    }
                } catch (e) { }
            }
            return originalSend.apply(this, arguments);
        };
    }

    function captureHeaders(headers, url, type) {
        const sensitive = ['authorization', 'x-api-key', 'x-auth-token', 'x-access-token', 'x-csrf-token'];
        const corsHeaders = ['access-control-allow-origin', 'access-control-allow-credentials'];

        const iterate = (h) => {
            if (h instanceof Headers) {
                h.forEach((value, name) => {
                    const nameLower = name.toLowerCase();
                    if (sensitive.includes(nameLower)) {
                        interceptedHeaders.push({ name, value, url, type, timestamp: Date.now() });
                    }
                    // Capture CORS misconfigurations
                    if (corsHeaders.includes(nameLower)) {
                        const severity = (nameLower === 'access-control-allow-origin' && value === '*') ? 'high' : 'medium';
                        interceptedHeaders.push({
                            name: 'CORS',
                            value: `${name}: ${value}`,
                            url,
                            type: 'cors',
                            severity,
                            timestamp: Date.now()
                        });
                    }
                });
            } else if (typeof h === 'object') {
                for (const [name, value] of Object.entries(h)) {
                    const nameLower = name.toLowerCase();
                    if (sensitive.includes(nameLower)) {
                        interceptedHeaders.push({ name, value, url, type, timestamp: Date.now() });
                    }
                    if (corsHeaders.includes(nameLower)) {
                        const severity = (nameLower === 'access-control-allow-origin' && value === '*') ? 'high' : 'medium';
                        interceptedHeaders.push({
                            name: 'CORS',
                            value: `${name}: ${value}`,
                            url,
                            type: 'cors',
                            severity,
                            timestamp: Date.now()
                        });
                    }
                }
            }
        };
        iterate(headers);

        // Limit memory
        if (interceptedHeaders.length > CONFIG.MAX_REQUESTS) {
            interceptedHeaders.shift();
        }
        if (interceptedBodies.length > CONFIG.MAX_REQUESTS) {
            interceptedBodies.shift();
        }
    }

    // ========== SECURITY HEADER AUDIT ==========
    function auditSecurityHeaders(headers, url) {
        if (!(headers instanceof Headers)) return;
        try {
            const reqOrigin = new URL(url, pageUrl).origin;
            // Only audit same-origin responses, once per origin
            if (reqOrigin !== window.location.origin || checkedOrigins.has(reqOrigin)) return;
            checkedOrigins.add(reqOrigin);

            const checks = [
                { header: 'content-security-policy', name: 'Content-Security-Policy', severity: 'high' },
                { header: 'strict-transport-security', name: 'Strict-Transport-Security (HSTS)', severity: 'high' },
                { header: 'x-frame-options', name: 'X-Frame-Options', severity: 'medium' },
                { header: 'x-content-type-options', name: 'X-Content-Type-Options', severity: 'medium' },
                { header: 'referrer-policy', name: 'Referrer-Policy', severity: 'medium' },
                { header: 'permissions-policy', name: 'Permissions-Policy', severity: 'medium' }
            ];

            for (const check of checks) {
                const val = headers.get(check.header);
                if (!val) {
                    securityHeaderFindings.push({
                        value: `Missing: ${check.name}`,
                        label: 'Missing Header',
                        severity: check.severity
                    });
                } else {
                    // Flag weak CSP
                    if (check.header === 'content-security-policy' && (val.includes("'unsafe-inline'") || val.includes("'unsafe-eval'"))) {
                        securityHeaderFindings.push({
                            value: `Weak CSP: ${val.substring(0, 120)}...`,
                            label: 'Weak Policy',
                            severity: 'high'
                        });
                    }
                    // Flag weak X-Frame-Options
                    if (check.header === 'x-frame-options' && val.toUpperCase() === 'ALLOWALL') {
                        securityHeaderFindings.push({
                            value: `X-Frame-Options: ALLOWALL`,
                            label: 'Weak Policy',
                            severity: 'high'
                        });
                    }
                }
            }
        } catch (e) { }
    }

    try { setupInterception(); } catch (e) { console.warn('[CrawlerX] Interception failed:', e); }

    // ========== STORAGE SCANNING (Browser-Exclusive) ==========
    function scanStorage() {
        const findings = [];
        const sensitiveKeys = /token|auth|key|secret|password|jwt|session|credential|bearer|api[_-]?key|access|refresh|cookie|sid|csrf|xsrf/i;

        // LocalStorage
        try {
            for (let i = 0; i < Math.min(localStorage.length, CONFIG.MAX_STORAGE_ITEMS); i++) {
                const key = localStorage.key(i);
                const value = localStorage.getItem(key);
                if (value && value.length > 0 && value.length < 5000) {
                    const isSensitive = sensitiveKeys.test(key) || /^eyJ/.test(value);
                    findings.push({
                        value: `${key}: ${value.substring(0, 80)}${value.length > 80 ? '...' : ''}`,
                        label: isSensitive ? 'Sensitive (localStorage)' : 'localStorage',
                        severity: isSensitive ? 'high' : 'info',
                        source: 'localStorage'
                    });
                }
            }
        } catch (e) { }

        // SessionStorage
        try {
            for (let i = 0; i < Math.min(sessionStorage.length, CONFIG.MAX_STORAGE_ITEMS); i++) {
                const key = sessionStorage.key(i);
                const value = sessionStorage.getItem(key);
                if (value && value.length > 0 && value.length < 5000) {
                    const isSensitive = sensitiveKeys.test(key) || /^eyJ/.test(value);
                    findings.push({
                        value: `${key}: ${value.substring(0, 80)}${value.length > 80 ? '...' : ''}`,
                        label: isSensitive ? 'Sensitive (sessionStorage)' : 'sessionStorage',
                        severity: isSensitive ? 'high' : 'info',
                        source: 'sessionStorage'
                    });
                }
            }
        } catch (e) { }

        return findings;
    }

    // ========== RUNTIME SECRET SCAN (Minimal patterns, max performance) ==========
    function scanSecrets(text, source) {
        const results = [];
        const seen = new Set();
        const MAX_MATCHES = 50; // Performance limit

        const scanPatterns = (patterns) => {
            for (const p of patterns) {
                if (results.length >= MAX_MATCHES) break;
                const regex = new RegExp(p.regex.source, p.regex.flags);
                let m;
                let count = 0;
                while ((m = regex.exec(text)) !== null && count < 20) {
                    const val = m[0];
                    if (!seen.has(val)) {
                        seen.add(val);
                        results.push({ value: val, label: p.label, severity: p.severity, source });
                    }
                    count++;
                }
            }
        };

        scanPatterns(SECRET_PATTERNS);
        scanPatterns(TOKEN_PATTERNS);
        scanPatterns(DATABASE_PATTERNS);
        scanPatterns(CREDENTIAL_PATTERNS);
        scanPatterns(GRAPHQL_PATTERNS);

        return results.slice(0, MAX_MATCHES);
    }

    // ========== NEW PATTERN EXTRACTION FUNCTIONS (v7.3) ==========
    function extractEmails(text) {
        const emails = new Set();
        const regex = new RegExp(EMAIL_PATTERN.regex.source, EMAIL_PATTERN.regex.flags);
        let m;
        let count = 0;
        while ((m = regex.exec(text)) !== null && count < 50) {
            const email = m[0].toLowerCase();
            // Filter out common false positives
            if (!email.endsWith('.png') && !email.endsWith('.jpg') &&
                !email.endsWith('.gif') && !email.endsWith('.js') &&
                !email.includes('example.com') && !email.includes('test.com')) {
                emails.add(email);
            }
            count++;
        }
        return Array.from(emails).slice(0, 50).map(e => ({
            value: e,
            label: 'Email',
            severity: 'medium'
        }));
    }

    function extractInternalIPs(text) {
        const ips = new Set();
        const regex = new RegExp(INTERNAL_IP_PATTERN.regex.source, INTERNAL_IP_PATTERN.regex.flags);
        let m;
        let count = 0;
        while ((m = regex.exec(text)) !== null && count < 30) {
            ips.add(m[0]);
            count++;
        }
        return Array.from(ips).slice(0, 30).map(ip => ({
            value: ip,
            label: 'Internal IP',
            severity: 'high'
        }));
    }

    function extractDebugInfo(text) {
        const results = [];
        const seen = new Set();

        for (const p of DEBUG_PATTERNS) {
            if (results.length >= 30) break;
            const regex = new RegExp(p.regex.source, p.regex.flags);
            let m;
            let count = 0;
            while ((m = regex.exec(text)) !== null && count < 10) {
                const val = m[0].substring(0, 100); // Limit value length
                if (!seen.has(val.toLowerCase())) {
                    seen.add(val.toLowerCase());
                    results.push({ value: val, label: p.label, severity: p.severity });
                }
                count++;
            }
        }
        return results.slice(0, 30);
    }

    // Extract HTML comments from page source
    function extractHtmlComments() {
        const results = [];
        const seen = new Set();
        const html = document.documentElement.outerHTML;

        let match;
        while ((match = HTML_COMMENT_PATTERN.exec(html)) !== null && results.length < 50) {
            let comment = match[0]
                .replace(/^<!--\s*/, '')
                .replace(/\s*-->$/, '')
                .trim();

            // Skip empty, short, or common framework comments
            if (comment.length < 5 || comment.length > 500) continue;
            if (/^\[if|^\s*$|DOCTYPE|endif/i.test(comment)) continue;

            const commentLower = comment.toLowerCase();
            if (!seen.has(commentLower)) {
                seen.add(commentLower);

                // Determine severity based on content
                let severity = 'info';
                if (/password|secret|key|token|auth|admin|debug|todo|fixme|hack|api/i.test(comment)) {
                    severity = 'high';
                }

                results.push({
                    value: comment.substring(0, 200),
                    label: 'HTML Comment',
                    severity: severity
                });
            }
        }
        return results;
    }

    // ========== JS FILE EXTRACTION (For offline analysis) ==========
    function extractJsFiles() {
        const files = new Set();
        document.querySelectorAll('script[src]').forEach(s => {
            const src = s.src;
            if (src) {
                files.add(src);
            }
        });
        return Array.from(files).map(f => ({ value: f, label: 'JS File', severity: 'info' }));
    }

    // ========== SCAN EXTERNAL JS FILES FOR SECRETS ==========
    async function scanExternalJsFiles() {
        const results = [];
        const jsFiles = extractJsFiles().slice(0, 5); // Limit to 5 files for performance

        isScanningFiles = true; // Prevent these fetches from triggering re-scans
        for (const js of jsFiles) {
            try {
                const url = new URL(js.value);
                // Only fetch same-origin scripts to avoid CORS issues
                if (url.origin !== window.location.origin) continue;

                const response = await fetch(js.value, {
                    method: 'GET',
                    cache: 'force-cache',
                    signal: lifecycle.abortController.signal
                });

                if (!response.ok) continue;

                const text = await response.text();
                // For minified files, scan only first 50KB instead of skipping entirely
                // (secrets like API keys are often embedded in webpack/vite bundles)
                const lines = text.split('\n');
                const isMinified = lines.length < 5 && text.length > 10000;

                // Limit content size for performance
                const content = text.substring(0, isMinified ? 50000 : 100000);

                // Scan for secrets in this JS file
                const fileSecrets = scanSecrets(content, js.value);
                results.push(...fileSecrets);

                // Early exit if we found enough
                if (results.length >= 20) break;

            } catch (e) {
                // Skip failed fetches silently
            }
        }
        isScanningFiles = false;

        return results.slice(0, 30);
    }

    // ========== HIDDEN INPUTS (Fast DOM query) ==========
    function extractHiddenInputs() {
        const inputs = [];
        document.querySelectorAll('input[type="hidden"]').forEach(input => {
            const name = input.name || input.id;
            const value = input.value || '';
            if (name) {
                const isSensitive = /token|csrf|xsrf|auth|key|secret|session|nonce|state|code|hash/i.test(name);
                inputs.push({
                    value: `${name}=${value.substring(0, 100)}${value.length > 100 ? '...' : ''}`,
                    severity: isSensitive ? 'high' : 'info',
                    label: isSensitive ? 'Sensitive Hidden Input' : 'Hidden Input'
                });
            }
        });
        return inputs;
    }

    // ========== ENDPOINT EXTRACTION (From DOM + intercepted requests) ==========
    function extractEndpoints() {
        const endpoints = new Set();

        // From intercepted requests
        for (const req of interceptedRequests) {
            try {
                const url = new URL(req.url, pageUrl);
                const path = url.pathname + url.search;
                if (path.length > 1 && !path.match(/\.(css|js|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|map|webp)$/i)) {
                    endpoints.add(path);
                }
            } catch (e) { }
        }

        // From DOM links and forms
        document.querySelectorAll('a[href], form[action]').forEach(el => {
            try {
                const href = el.href || el.action;
                if (href && href.startsWith(window.location.origin)) {
                    const url = new URL(href);
                    const path = url.pathname + url.search;
                    if (path.length > 1 && !path.match(/\.(css|js|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|map|webp)$/i)) {
                        endpoints.add(path);
                    }
                }
            } catch (e) { }
        });

        // From inline scripts (API patterns) — use script textContent, not innerText
        const scripts = Array.from(document.querySelectorAll('script:not([src])')).map(s => s.textContent).join('\n');
        const apiPatterns = [
            /["'`](\/api\/[^"'`\s]{1,100})["'`]/gi,
            /["'`](\/v\d+\/[^"'`\s]{1,100})["'`]/gi,
            /["'`](\/graphql[^"'`\s]{0,50})["'`]/gi,
            /["'`](\/admin[^"'`\s]{0,80})["'`]/gi
        ];
        for (const pattern of apiPatterns) {
            let m;
            while ((m = pattern.exec(scripts)) !== null) {
                const ep = m[1];
                if (ep && ep.startsWith('/')) {
                    endpoints.add(ep);
                }
            }
        }

        return Array.from(endpoints).slice(0, 100).map(e => {
            // IDOR detection: flag endpoints with numeric IDs in path
            const hasNumericId = /\/\d{1,10}(\/|$|\?)/.test(e);
            const isAdmin = /admin|internal|debug|private/i.test(e);
            let label = 'Endpoint';
            let severity = 'info';
            if (hasNumericId) {
                label = 'IDOR Candidate';
                severity = 'high';
            } else if (isAdmin) {
                label = 'Sensitive Endpoint';
                severity = 'high';
            }
            return { value: e, label, severity };
        });
    }

    // ========== URL EXTRACTION ==========
    function extractUrls(text) {
        const urls = new Set();
        const pattern = /https?:\/\/[a-zA-Z0-9][a-zA-Z0-9\-\.]*[^\s"'<>\)\]}{,]{0,200}/g;
        let m;
        while ((m = pattern.exec(text)) !== null) {
            let url = m[0].replace(/[.,;:!?)]+$/, ''); // Clean trailing punctuation
            if (url.length > 10) {
                urls.add(url);
            }
        }
        return Array.from(urls).slice(0, 200).map(u => ({ value: u, label: 'URL', severity: 'info' }));
    }

    // ========== DOMAIN EXTRACTION ==========
    function extractDomains(text) {
        const domains = new Set();
        const baseDomain = domain.split('.').slice(-2).join('.'); // e.g., example.com

        function addDomain(host) {
            host = host.toLowerCase().replace(/\.$/, '');
            if (host.length > 3 && host !== domain && host.includes('.')) {
                if (host.endsWith(baseDomain)) {
                    domains.add(`[SUB] ${host}`);
                } else {
                    domains.add(host);
                }
            }
        }

        // 1. Extract from URLs in text (regex)
        const urlPattern = /https?:\/\/([a-zA-Z0-9][a-zA-Z0-9\-\.]*)/g;
        let m;
        while ((m = urlPattern.exec(text)) !== null) {
            addDomain(m[1]);
        }

        // 2. Extract from intercepted requests
        for (const req of interceptedRequests) {
            try {
                addDomain(new URL(req.url, pageUrl).hostname);
            } catch (e) { }
        }

        // 3. Extract from ALL links (a, area)
        document.querySelectorAll('a[href], area[href]').forEach(el => {
            try { addDomain(new URL(el.href).hostname); } catch (e) { }
        });

        // 4. Extract from ALL scripts
        document.querySelectorAll('script[src]').forEach(el => {
            try { addDomain(new URL(el.src).hostname); } catch (e) { }
        });

        // 5. Extract from ALL images
        document.querySelectorAll('img[src], img[data-src]').forEach(el => {
            try { addDomain(new URL(el.src || el.dataset.src).hostname); } catch (e) { }
        });

        // 6. Extract from iframes
        document.querySelectorAll('iframe[src]').forEach(el => {
            try { addDomain(new URL(el.src).hostname); } catch (e) { }
        });

        // 7. Extract from link tags (CSS, preload, etc.)
        document.querySelectorAll('link[href]').forEach(el => {
            try { addDomain(new URL(el.href).hostname); } catch (e) { }
        });

        // 8. Extract from forms
        document.querySelectorAll('form[action]').forEach(el => {
            try { addDomain(new URL(el.action).hostname); } catch (e) { }
        });

        // 9. Extract from video/audio sources
        document.querySelectorAll('video[src], audio[src], source[src]').forEach(el => {
            try { addDomain(new URL(el.src).hostname); } catch (e) { }
        });

        // 10. Extract from object/embed
        document.querySelectorAll('object[data], embed[src]').forEach(el => {
            try { addDomain(new URL(el.data || el.src).hostname); } catch (e) { }
        });

        // 11. Extract from meta tags (og:url, twitter:url, etc.)
        document.querySelectorAll('meta[content]').forEach(el => {
            const content = el.getAttribute('content') || '';
            const urlMatch = content.match(/https?:\/\/([a-zA-Z0-9][a-zA-Z0-9\-\.]*)/);
            if (urlMatch) addDomain(urlMatch[1]);
        });

        // 12. Extract from inline styles (background-image, etc.)
        const stylePattern = /url\s*\(\s*['"]?(https?:\/\/([^'"\)]+))/gi;
        const allStyles = document.body?.innerHTML || '';
        while ((m = stylePattern.exec(allStyles)) !== null) {
            try { addDomain(new URL(m[1]).hostname); } catch (e) { }
        }

        return Array.from(domains).slice(0, 500).map(d => ({
            value: d,
            label: d.startsWith('[SUB]') ? 'Subdomain' : 'External Domain',
            severity: d.startsWith('[SUB]') ? 'high' : 'info'
        }));
    }

    // ========== CLOUD URL EXTRACTION ==========
    function extractCloudUrls(text) {
        const results = [];
        const seen = new Set();

        for (const p of CLOUD_PATTERNS) {
            const regex = new RegExp(p.regex.source, p.regex.flags);
            let m;
            while ((m = regex.exec(text)) !== null) {
                const url = m[0];
                if (!seen.has(url)) {
                    seen.add(url);
                    results.push({ value: url, label: p.label, severity: p.severity });
                }
            }
        }

        return results.slice(0, 50);
    }

    // ========== WEBSOCKET EXTRACTION ==========
    function extractWebsockets(text) {
        const ws = new Set();
        const pattern = /wss?:\/\/[a-zA-Z0-9][a-zA-Z0-9\-\.]*[^\s"'<>\)]{0,100}/g;
        let m;
        while ((m = pattern.exec(text)) !== null) {
            ws.add(m[0].replace(/[.,;:!?)]+$/, ''));
        }
        return Array.from(ws).slice(0, 50).map(u => ({
            value: u,
            label: 'WebSocket',
            severity: 'high'
        }));
    }

    // ========== FORM EXTRACTION ==========
    function extractForms() {
        const forms = [];
        document.querySelectorAll('form').forEach(form => {
            const action = form.action || window.location.href;
            const method = (form.method || 'GET').toUpperCase();
            const inputs = Array.from(form.querySelectorAll('input, textarea, select'))
                .map(i => i.name || i.id)
                .filter(Boolean)
                .slice(0, 20);

            forms.push({
                value: `${method} ${action} [${inputs.join(', ')}]`,
                label: 'Form',
                severity: method === 'POST' ? 'high' : 'info'
            });
        });
        return forms.slice(0, 50);
    }

    // ========== COOKIE EXTRACTION (accessible only) ==========
    function extractCookies() {
        const cookies = [];
        const isHttps = window.location.protocol === 'https:';
        try {
            const cookieStr = document.cookie;
            if (cookieStr) {
                cookieStr.split(';').forEach(c => {
                    const parts = c.trim().split('=');
                    const name = parts[0];
                    const value = parts.slice(1).join('='); // Preserve '=' in cookie values
                    if (name) {
                        const isSensitive = /session|token|auth|sid|jwt|csrf|xsrf/i.test(name);
                        // All cookies visible via document.cookie are missing HttpOnly
                        const flags = ['No HttpOnly'];
                        if (isHttps) flags.push('Verify Secure flag');
                        const flagStr = ` [${flags.join(', ')}]`;
                        cookies.push({
                            value: `${name}=${(value || '').substring(0, 40)}${value?.length > 40 ? '...' : ''}${flagStr}`,
                            label: isSensitive ? 'Sensitive Cookie (Exposed)' : 'Cookie (No HttpOnly)',
                            severity: isSensitive ? 'critical' : 'medium'
                        });
                    }
                });
            }
        } catch (e) { }
        return cookies.slice(0, 50);
    }

    // ========== PARAMETER EXTRACTION ==========
    function extractParameters(urls) {
        const params = new Set();

        // From current URL
        try {
            new URL(pageUrl).searchParams.forEach((v, k) => params.add(k));
        } catch (e) { }

        // From extracted URLs
        for (const urlObj of urls) {
            try {
                new URL(urlObj.value).searchParams.forEach((v, k) => params.add(k));
            } catch (e) { }
        }

        // From intercepted request URLs
        for (const req of interceptedRequests) {
            try {
                new URL(req.url, pageUrl).searchParams.forEach((v, k) => params.add(k));
            } catch (e) { }
        }

        // From intercepted POST/PUT bodies (NEW)
        for (const bodyData of interceptedBodies) {
            try {
                // FormData keys already extracted
                if (bodyData.key) {
                    params.add(bodyData.key);
                    continue;
                }

                if (!bodyData.body) continue;

                // Try parsing as JSON
                if (bodyData.body.startsWith('{') || bodyData.body.startsWith('[')) {
                    const json = JSON.parse(bodyData.body);
                    if (typeof json === 'object' && json !== null) {
                        Object.keys(json).forEach(k => params.add(k));
                    }
                }
                // Try parsing as URL-encoded
                else if (bodyData.body.includes('=')) {
                    new URLSearchParams(bodyData.body).forEach((v, k) => params.add(k));
                }
            } catch (e) { }
        }

        // From forms in the DOM
        document.querySelectorAll('form input[name], form textarea[name], form select[name]').forEach(el => {
            if (el.name) params.add(el.name);
        });

        return Array.from(params).slice(0, 150).map(p => ({
            value: p,
            label: 'Parameter',
            severity: /id|user|admin|token|key|pass|auth|file|path|url|redirect|callback|next|return|query|search|email|password|secret/i.test(p) ? 'high' : 'info'
        }));
    }

    // ========== MAIN EXTRACTION ==========
    async function run() {
        // Lifecycle gate — if extension context is dead, abort immediately
        if (!lifecycle.check()) return null;

        // Prevent overlapping scans
        if (scanInProgress) {
            console.log('[CrawlerX v7.3] Scan already in progress, skipping...');
            return null;
        }
        scanInProgress = true;
        console.log('[CrawlerX v7.3] Starting runtime analysis...');
        const startTime = Date.now();

        // Snapshot intercepted data so counts are stable for this scan
        const snapshotRequests = [...interceptedRequests];
        const snapshotHeaders = [...interceptedHeaders];

        // Get inline scripts for secret scanning (lightweight)
        const inlineScripts = Array.from(document.querySelectorAll('script:not([src])'))
            .map(s => s.textContent)
            .join('\n')
            .substring(0, 500000); // Limit to 500KB

        // Get page HTML for URL/domain extraction (limited)
        const pageHtml = document.documentElement.outerHTML.substring(0, 300000);

        // Get visible text content (for emails, IPs in dynamically loaded content like YouTube descriptions)
        const visibleText = (document.body?.innerText || '').substring(0, 200000);

        const fullText = inlineScripts + '\n' + pageHtml + '\n' + visibleText;

        // Core extractions
        const inlineSecrets = scanSecrets(inlineScripts, pageUrl);
        // Scan external JS files for secrets (NEW - fixes bug where secrets in external files were missed)
        const externalJsSecrets = await scanExternalJsFiles();
        const secrets = [...inlineSecrets, ...externalJsSecrets];

        // Re-check after async work — context may have died during external JS fetching
        if (!lifecycle.check()) return null;

        const storageFindings = scanStorage();
        const jsFiles = extractJsFiles();
        const hiddenInputs = extractHiddenInputs();
        const endpoints = extractEndpoints();

        // URL/Domain extractions
        const urls = extractUrls(fullText);
        const domains = extractDomains(fullText);
        const cloudUrls = extractCloudUrls(fullText);

        // Additional high-value extractions
        const websockets = extractWebsockets(fullText);
        const forms = extractForms();
        const cookies = extractCookies();
        const parameters = extractParameters(urls);

        // New v7.3 extractions
        const emails = extractEmails(fullText);
        const internalIPs = extractInternalIPs(fullText);
        const debugInfo = extractDebugInfo(inlineScripts);

        // Extract HTML comments from page
        const comments = extractHtmlComments();

        // Security header audit results (collected during interception)
        const securityHeaders = [...securityHeaderFindings];

        // Captured headers are already collected via interception — use snapshot
        const headerTokens = snapshotHeaders.map(h => ({
            value: `${h.name}: ${h.value.substring(0, 50)}...`,
            label: 'Header Token',
            severity: 'high',
            source: h.url
        }));

        // Dedupe
        const dedupe = arr => {
            const seen = new Set();
            return arr.filter(item => {
                const key = item.value?.toLowerCase() || item.name?.toLowerCase();
                if (seen.has(key)) return false;
                seen.add(key);
                return true;
            });
        };

        // Count important findings
        const countImportant = (arr) => arr.filter(i =>
            i.severity === 'critical' || i.severity === 'high'
        ).length;

        const data = {
            target: domain,
            url: pageUrl,
            timestamp: new Date().toISOString(),
            version: '7.3',

            // Core findings (high priority)
            secrets: dedupe(secrets),
            headerTokens: dedupe(headerTokens),
            securityHeaders: dedupe(securityHeaders),
            storageFindings: dedupe(storageFindings),
            cookies: dedupe(cookies),

            // Attack surface
            forms: forms,
            hiddenInputs: dedupe(hiddenInputs),
            parameters: dedupe(parameters),
            websockets: dedupe(websockets),

            // Recon data
            endpoints: dedupe(endpoints),
            jsFiles: jsFiles,
            urls: dedupe(urls),
            domains: dedupe(domains),
            cloudUrls: dedupe(cloudUrls),

            // New v7.3 findings
            emails: dedupe(emails),
            internalIPs: dedupe(internalIPs),
            debugInfo: dedupe(debugInfo),
            comments: dedupe(comments),

            // Request log (use snapshot count, not live count)
            requestCount: snapshotRequests.length,

            // Stats
            counts: {
                secrets: secrets.length,
                headerTokens: headerTokens.length,
                securityHeaders: securityHeaders.length,
                storageFindings: storageFindings.length,
                cookies: cookies.length,
                forms: forms.length,
                hiddenInputs: hiddenInputs.length,
                parameters: parameters.length,
                websockets: websockets.length,
                endpoints: endpoints.length,
                jsFiles: jsFiles.length,
                urls: urls.length,
                domains: domains.length,
                cloudUrls: cloudUrls.length,
                emails: emails.length,
                internalIPs: internalIPs.length,
                debugInfo: debugInfo.length,
                comments: comments.length,
                total: secrets.length + headerTokens.length + securityHeaders.length + storageFindings.length +
                    cookies.length + forms.length + hiddenInputs.length + parameters.length +
                    websockets.length + endpoints.length + jsFiles.length +
                    urls.length + domains.length + cloudUrls.length +
                    emails.length + internalIPs.length + debugInfo.length + comments.length,
                important: countImportant(secrets) + countImportant(headerTokens) +
                    countImportant(securityHeaders) + countImportant(storageFindings) + countImportant(cookies) +
                    countImportant(forms) + countImportant(hiddenInputs) +
                    countImportant(parameters) + countImportant(websockets) +
                    countImportant(endpoints) + countImportant(cloudUrls) + countImportant(internalIPs) +
                    countImportant(emails) + countImportant(debugInfo) + countImportant(comments)
            },

            scanTime: Date.now() - startTime
        };

        // Send to background — final lifecycle check + catch for TOCTOU race
        // (context can die between the check and the actual sendMessage call;
        // this is a known Chrome API limitation, not a silenced error)
        if (lifecycle.check()) {
            try {
                await chrome.runtime.sendMessage({
                    action: 'autoExtractResult',
                    data: data
                });
            } catch (e) {
                // Context died between check() and sendMessage — kill lifecycle
                lifecycle.kill();
                return data; // Still return data for manual scan callers
            }
        }

        console.log(`[CrawlerX v7.3] Complete in ${data.scanTime}ms:`, data.counts);
        scanInProgress = false;
        return data;
    }

    // ========== SAFE EXECUTION ==========
    function safeRun() {
        if (!lifecycle.check()) return;
        try {
            run().catch(e => {
                scanInProgress = false;
                if (!lifecycle.alive) return; // Expected after context death
                console.error('[CrawlerX] Async error:', e);
            });
        } catch (e) {
            scanInProgress = false;
            console.error('[CrawlerX] Error:', e);
        }
    }

    // Run after page settles — registered with lifecycle so it's cancelled on death
    lifecycle.setTimeout(safeRun, CONFIG.SCAN_DELAY);

    // ========== CONTINUOUS SCANNING ==========
    // Track request count to detect new activity
    let lastRequestCount = 0;
    let scanDebounceTimer = null;

    // Debounced scan - only runs if there's new activity
    // Called by fetch/XHR interceptors — lifecycle.alive is checked before calling this
    function debouncedScan() {
        if (!lifecycle.alive) return;
        if (scanDebounceTimer) {
            clearTimeout(scanDebounceTimer);
        }
        // Use lifecycle.setTimeout so it's auto-cancelled on context death
        scanDebounceTimer = lifecycle.setTimeout(() => {
            if (interceptedRequests.length > lastRequestCount) {
                console.log('[CrawlerX v7.3] New activity detected, rescanning...');
                lastRequestCount = interceptedRequests.length;
                safeRun();
            }
        }, 5000);
    }

    // Periodic check for new requests (every 30 seconds)
    // Registered via lifecycle.setInterval — auto-killed on context death
    lifecycle.setInterval(() => {
        if (interceptedRequests.length > lastRequestCount) {
            console.log('[CrawlerX v7.3] Periodic scan - new requests found');
            lastRequestCount = interceptedRequests.length;
            safeRun();
        }
    }, 30000);

    // Listen for navigation within SPA
    let lastUrl = window.location.href;
    lifecycle.setInterval(() => {
        if (window.location.href !== lastUrl) {
            console.log('[CrawlerX v7.3] URL changed, rescanning...');
            lastUrl = window.location.href;
            lifecycle.setTimeout(safeRun, 1000);
        }
    }, 1000);

    // Listen for manual scan requests
    chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
        if (!lifecycle.alive) return; // Dead — ignore silently
        if (message.action === 'scan') {
            run().then(data => sendResponse({ success: true, data }))
                .catch(e => sendResponse({ success: false, error: e.message }));
            return true;
        }
    });

    // Exports for debugging — guarded by lifecycle
    window.__crawlerx_run = () => lifecycle.alive ? run() : Promise.resolve(null);
    window.__crawlerx_intercepted = () => ({ requests: interceptedRequests, headers: interceptedHeaders });
    window.__crawlerx_version = '7.3';
})();
