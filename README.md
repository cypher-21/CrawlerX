# CrawlerX v7.3

**Runtime Security Analyzer for Bug Bounty**

A browser extension focused on what **only a browser extension can do** — capturing live API calls, runtime secrets, and authenticated session data that static analysis tools miss.

**Author:** [cypher-21](https://github.com/cypher-21)

---

## Philosophy

> **Do what CLI tools can't. Don't compete with what they do better.**

| CrawlerX Does | CLI Tools Do Better |
|---------------|---------------------|
| Live request interception | Subdomain enumeration |
| Header token capture | URL archiving (gau, wayback) |
| Storage scanning | Parameter fuzzing |
| Runtime secrets | Tech fingerprinting |
| Authenticated context | Secret scanning in repos |

---

## Features

### 🔴 Core Capabilities (Browser-Exclusive)

| Feature | Description |
|---------|-------------|
| **Live Request Interception** | Captures every fetch/XHR call with full headers |
| **Header Token Extraction** | Authorization, X-API-Key, Bearer tokens in real-time |
| **CORS Detection** | Captures Access-Control-Allow-Origin, flags `*` as high risk |
| **Storage Scanning** | LocalStorage/SessionStorage for tokens and secrets |
| **Runtime Secrets** | Secrets in JavaScript that only exist after execution |
| **Hidden Inputs** | CSRF tokens, state params, debug flags |
| **Endpoint Discovery** | API paths from actual network requests |
| **URL Extraction** | All URLs found in page and scripts |
| **Subdomain Discovery** | Related subdomains from page content |
| **Cloud URL Detection** | AWS S3, Azure Blob, GCS, Firebase, Supabase |

### 🟢 New in v7.3

| Feature | Description |
|---------|-------------|
| **Email Extraction** | Finds email addresses for account testing |
| **Internal IP Detection** | 10.x, 172.x, 192.168.x internal addresses |
| **Debug Info Detection** | debug=true, console.log, stack traces |
| **HTML Comment Extraction** | Extracts <!-- --> comments from page source |
| **Hardcoded Credentials** | Password/username assignments in code |
| **GraphQL Introspection** | __schema, __type detection |
| **Diff Mode** | ✨ NEW badge on items not seen before |
| **TXT Export** | One item per line for nuclei/ffuf |
| **Copy All** | Bulk copy all items in each section |

---

## Installation

1. Open `chrome://extensions/`
2. Enable **Developer mode**
3. Click **Load unpacked**
4. Select this folder

---

## Usage

1. Navigate to any website while logged in
2. Click the CrawlerX extension icon
3. Click **Scan** to capture current state
4. View captured tokens, endpoints, and secrets
5. **Export** to JSON for offline analysis

### Badge

- Shows count of critical/high findings
- Green = important findings detected

---

## Export Format

```json
{
  "target": "example.com",
  "url": "https://example.com/app",
  "timestamp": "2024-01-01T00:00:00.000Z",
  "version": "7.3",
  "secrets": [...],
  "headerTokens": [...],
  "storageFindings": [...],
  "hiddenInputs": [...],
  "endpoints": [...],
  "jsFiles": [...],
  "requestCount": 42,
  "counts": {
    "important": 3,
    "total": 25
  }
}
```

---

## Performance

| Metric | v6.0 (Old) | v7.3 (Current) |
|--------|------------|----------------|
| Patterns | 100+ | 23 |
| Scan time | 500-3000ms | <100ms |
| YouTube freeze | Yes | No |
| Memory usage | High | Minimal |

---

## File Structure

```
CrawlerX/
├── manifest.json
├── popup/
│   ├── popup.html
│   └── popup.js
├── content/
│   └── auto-extractor.js
├── background/
│   └── worker.js
├── icons/
└── README.md
```

---

## Recommended Workflow

1. **CrawlerX** → Capture live tokens, endpoints, JS files
2. **Export** → Get JSON with all captured data
3. **LinkFinder/SecretFinder** → Run on exported JS file URLs
4. **Burp/ZAP** → Proxy for deep analysis
5. **nuclei** → Scan discovered endpoints

---

## Changelog

### v7.3 (Current)
- **New Patterns**: Emails, Internal IPs, Debug Info, Dev Comments, Hardcoded Credentials, GraphQL
- **CORS Detection**: Flags permissive Access-Control-Allow-Origin
- **Diff Mode**: Highlights new items found vs previous scan
- **Continuous Scanning**: Auto-rescans when new requests detected or URL changes
- **Export Modal**: JSON and TXT export options
- **Copy All**: Bulk copy per section
- **Severity Sorting**: Critical/high items at top
- **Scan Fix**: Works on first click without page reload

### v7.0 (Complete Rewrite)
- Network interception (fetch/XHR hooks)
- LocalStorage/SessionStorage scanning
- Header token capture
- Focused on browser-exclusive capabilities
- <50ms scan time on any site

### v6.0
- Web Worker architecture (deprecated)

### v5.0
- Initial comprehensive extraction

---

## License

Private use only.
