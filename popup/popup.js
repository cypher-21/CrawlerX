/**
 * CrawlerX v7.3 - Popup Controller
 * Focused UI for runtime analysis results
 * https://github.com/cypher-21
 */

'use strict';

let currentData = null;
let currentDomain = null;

// Initialize
document.addEventListener('DOMContentLoaded', async () => {
    const tab = await getCurrentTab();
    if (!tab?.url) return;

    try {
        currentDomain = new URL(tab.url).hostname;
        updateTargetDisplay(currentDomain, false);
        await loadResults();
    } catch (e) {
        console.error('Init error:', e);
    }

    // Event listeners
    document.getElementById('scanBtn').addEventListener('click', handleScan);
    document.getElementById('exportBtn').addEventListener('click', showExportModal);
    document.getElementById('exportJsonBtn').addEventListener('click', () => { hideExportModal(); handleExportJson(); });
    document.getElementById('exportTxtBtn').addEventListener('click', () => { hideExportModal(); handleExportTxt(); });
    document.getElementById('exportOverlay').addEventListener('click', hideExportModal);
    document.getElementById('clearBtn').addEventListener('click', handleClear);

    // Escape key closes export modal
    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') hideExportModal();
    });

    // Section toggles
    document.querySelectorAll('.section-header').forEach(header => {
        header.addEventListener('click', () => {
            header.closest('.section').classList.toggle('open');
        });
    });
});

function updateTargetDisplay(domain, hasData) {
    const domainEl = document.getElementById('targetDomain');
    const dotEl = document.getElementById('targetDot');
    domainEl.textContent = domain;
    domainEl.classList.toggle('has-data', hasData);
    dotEl.classList.toggle('active', hasData);
}

async function getCurrentTab() {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    return tab;
}

async function loadResults() {
    try {
        const response = await chrome.runtime.sendMessage({
            action: 'getResults',
            domain: currentDomain
        });

        if (response?.success && response.data) {
            currentData = response.data;
            renderResults(currentData);
        }
    } catch (e) {
        console.error('Load error:', e);
    }
}

async function handleScan() {
    const btn = document.getElementById('scanBtn');
    if (btn.disabled) return;

    btn.classList.add('scanning');
    btn.disabled = true;

    try {
        const tab = await getCurrentTab();
        const response = await chrome.runtime.sendMessage({
            action: 'manualScan',
            tabId: tab.id
        });

        if (response?.success && response.data) {
            currentData = response.data;
            renderResults(currentData);
            showToast('Scan complete!');
        } else {
            showToast(response?.error || 'Scan failed');
        }
    } catch (e) {
        console.error('Scan error:', e);
        showToast('Error: ' + e.message);
    }

    btn.classList.remove('scanning');
    btn.disabled = false;
}

function showExportModal() {
    if (!currentData) {
        showToast('No data to export');
        return;
    }
    document.getElementById('exportModal').classList.add('show');
    document.getElementById('exportOverlay').classList.add('show');
}

function hideExportModal() {
    document.getElementById('exportModal').classList.remove('show');
    document.getElementById('exportOverlay').classList.remove('show');
}

function handleExportJson() {
    if (!currentData) {
        showToast('No data to export');
        return;
    }

    const blob = new Blob([JSON.stringify(currentData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `crawlerx-${currentDomain}-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('Exported JSON!');
}

async function handleExportTxt() {
    if (!currentData) {
        showToast('No data to export');
        return;
    }

    const lines = [];
    const exportKeys = [
        'secrets', 'headerTokens', 'securityHeaders', 'storageFindings', 'cookies',
        'forms', 'hiddenInputs', 'parameters', 'websockets',
        'endpoints', 'jsFiles', 'urls', 'domains', 'cloudUrls',
        'emails', 'internalIPs', 'debugInfo', 'comments'
    ];

    exportKeys.forEach(key => {
        const items = currentData[key] || [];
        items.forEach(item => {
            const value = item.value || item.name || '';
            if (value) lines.push(value);
        });
    });

    const text = lines.join('\n');
    const blob = new Blob([text], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `crawlerx-${currentDomain}-${Date.now()}.txt`;
    a.click();
    URL.revokeObjectURL(url);
    showToast(`Exported ${lines.length} items!`);
}

async function handleClear() {
    await chrome.runtime.sendMessage({
        action: 'clearResults',
        domain: currentDomain
    });
    currentData = null;
    renderResults(null);
    updateTargetDisplay(currentDomain, false);
    document.getElementById('scanMeta').textContent = '';
    showToast('Cleared!');
}

function renderResults(data) {
    const counts = data?.counts || {};

    // Calculate stat values
    const criticalVal = counts.important || 0;
    const secretsVal = (counts.secrets || 0) + (counts.headerTokens || 0);
    const exposureVal = (counts.storageFindings || 0) + (counts.cookies || 0) + (counts.hiddenInputs || 0);
    const totalVal = counts.total || 0;

    // Update stat elements
    const criticalEl = document.getElementById('stat-critical');
    const secretsEl = document.getElementById('stat-secrets');
    const exposureEl = document.getElementById('stat-exposure');
    const totalEl = document.getElementById('stat-total');

    criticalEl.textContent = criticalVal;
    secretsEl.textContent = secretsVal;
    exposureEl.textContent = exposureVal;
    totalEl.textContent = totalVal;

    // Color-code stats
    criticalEl.className = 'stat-value' + (criticalVal > 0 ? ' danger' : ' zero');
    secretsEl.className = 'stat-value' + (secretsVal > 0 ? ' warning' : ' zero');
    exposureEl.className = 'stat-value' + (exposureVal > 0 ? ' warning' : ' zero');
    totalEl.className = 'stat-value' + (totalVal > 0 ? '' : ' zero');

    // Update target bar
    if (data) {
        updateTargetDisplay(data.target || currentDomain, true);
        const scanMeta = document.getElementById('scanMeta');
        if (data.scanTime) {
            scanMeta.textContent = `${data.scanTime}ms · ${new Date(data.timestamp).toLocaleTimeString()}`;
        }
    }

    // All 18 sections (including new Security Headers)
    const sections = [
        { id: 'sec-secrets', key: 'secrets' },
        { id: 'sec-headerTokens', key: 'headerTokens' },
        { id: 'sec-securityHeaders', key: 'securityHeaders' },
        { id: 'sec-storageFindings', key: 'storageFindings' },
        { id: 'sec-cookies', key: 'cookies' },
        { id: 'sec-forms', key: 'forms' },
        { id: 'sec-hiddenInputs', key: 'hiddenInputs' },
        { id: 'sec-parameters', key: 'parameters' },
        { id: 'sec-websockets', key: 'websockets' },
        { id: 'sec-endpoints', key: 'endpoints' },
        { id: 'sec-jsFiles', key: 'jsFiles' },
        { id: 'sec-urls', key: 'urls' },
        { id: 'sec-domains', key: 'domains' },
        { id: 'sec-cloudUrls', key: 'cloudUrls' },
        { id: 'sec-emails', key: 'emails' },
        { id: 'sec-internalIPs', key: 'internalIPs' },
        { id: 'sec-debugInfo', key: 'debugInfo' },
        { id: 'sec-comments', key: 'comments' }
    ];

    sections.forEach(({ id, key }) => {
        const section = document.getElementById(id);
        if (!section) return;
        const items = data?.[key] || [];
        const content = section.querySelector('.section-content');
        const countEl = section.querySelector('.section-count');
        const header = section.querySelector('.section-header');

        countEl.textContent = items.length;
        section.classList.toggle('has-items', items.length > 0);

        // Add or update Copy All button dynamically
        let copyAllBtn = header.querySelector('.section-copy-all');
        if (items.length > 0) {
            if (!copyAllBtn) {
                copyAllBtn = document.createElement('button');
                copyAllBtn.className = 'section-copy-all';
                copyAllBtn.textContent = 'Copy All';
                header.insertBefore(copyAllBtn, header.querySelector('.section-arrow'));
            }
            copyAllBtn.onclick = (e) => {
                e.stopPropagation();
                const allValues = items.map(i => i.value || i.name || '').join('\n');
                navigator.clipboard.writeText(allValues);
                showToast(`Copied ${items.length} items!`);
            };
        } else if (copyAllBtn) {
            copyAllBtn.remove();
        }

        if (items.length === 0) {
            content.innerHTML = '<div class="empty">No items found</div>';
            return;
        }

        // Sort by severity
        const severityOrder = { critical: 0, high: 1, medium: 2, info: 3 };
        const sortedItems = [...items].sort((a, b) => {
            return (severityOrder[a.severity] ?? 3) - (severityOrder[b.severity] ?? 3);
        });

        content.innerHTML = sortedItems.map(item => {
            const value = item.value || item.name || JSON.stringify(item);
            const label = item.label || key;
            const severity = item.severity || 'info';
            const isJsFile = key === 'jsFiles' && value.startsWith('http');
            const newClass = item.isNew ? ' new' : '';

            if (isJsFile) {
                return `
                    <div class="item ${severity}${newClass}" data-value="${escapeHtml(value)}">
                        <div class="item-content">
                            <div class="item-label">${escapeHtml(label)}</div>
                            <div class="item-value"><a href="${escapeHtml(value)}" target="_blank" style="color: #4ade80; text-decoration: none;">${escapeHtml(truncate(value, 80))}</a></div>
                        </div>
                        <button class="item-copy">Copy</button>
                    </div>
                `;
            }

            return `
                <div class="item ${severity}${newClass}" data-value="${escapeHtml(value)}" title="${escapeHtml(value)}">
                    <div class="item-content">
                        <div class="item-label">${escapeHtml(label)}</div>
                        <div class="item-value">${escapeHtml(truncate(value, 80))}</div>
                    </div>
                    <button class="item-copy">Copy</button>
                </div>
            `;
        }).join('');

        // Copy handlers
        content.querySelectorAll('.item-copy').forEach(btn => {
            btn.addEventListener('click', (e) => {
                e.stopPropagation();
                const value = btn.closest('.item').dataset.value;
                navigator.clipboard.writeText(value);
                showToast('Copied!');
            });
        });
    });


}

function truncate(str, len) {
    return str.length > len ? str.substring(0, len) + '...' : str;
}

function escapeHtml(str) {
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
}

function showToast(message) {
    const toast = document.getElementById('toast');
    toast.textContent = message;
    toast.classList.add('show');
    setTimeout(() => toast.classList.remove('show'), 1500);
}
