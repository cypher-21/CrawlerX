/**
 * CrawlerX v7.3 - Background Worker
 * Storage, badge management, and diff detection
 * https://github.com/cypher-21
 */

'use strict';

// In-memory cache
const resultsCache = new Map();
const previousResultsCache = new Map(); // For diff detection

// Re-inject content scripts into existing tabs after extension reload/update.
// Old content scripts become orphans (context invalidated), so we inject fresh ones.
// The content script's reinjection guard allows this when the old lifecycle is dead.
chrome.runtime.onInstalled.addListener(async (details) => {
    if (details.reason === 'install' || details.reason === 'update') {
        const tabs = await chrome.tabs.query({ url: ['http://*/*', 'https://*/*'] });
        for (const tab of tabs) {
            try {
                await chrome.scripting.executeScript({
                    target: { tabId: tab.id },
                    files: ['content/auto-extractor.js']
                });
            } catch (e) {
                // Tab may not be injectable (e.g. chrome:// pages, devtools)
            }
        }
        console.log(`[CrawlerX v7.3] Reinjected content scripts into ${tabs.length} tabs`);
    }
});

// Tab tracking
chrome.tabs.onActivated.addListener(async (activeInfo) => {
    try {
        const tab = await chrome.tabs.get(activeInfo.tabId);
        if (tab.url) {
            const domain = new URL(tab.url).hostname;
            const cached = resultsCache.get(domain);
            if (cached) {
                updateBadge(cached.counts?.important || 0, activeInfo.tabId);
            } else {
                updateBadge(0, activeInfo.tabId);
            }
        }
    } catch (e) {
        console.warn('[CrawlerX v7.3] Tab error:', e);
    }
});

// Tab URL change
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.status === 'complete' && tab.url) {
        const domain = new URL(tab.url).hostname;
        const cached = resultsCache.get(domain);
        updateBadge(cached?.counts?.important || 0, tabId);
    }
});

// Calculate diff between old and new results
function calculateDiff(oldData, newData) {
    const diffCounts = { newItems: 0 };
    const keysToCompare = [
        'secrets', 'headerTokens', 'securityHeaders', 'storageFindings', 'cookies',
        'forms', 'hiddenInputs', 'parameters', 'websockets',
        'endpoints', 'jsFiles', 'urls', 'domains', 'cloudUrls',
        'emails', 'internalIPs', 'debugInfo', 'comments'
    ];

    keysToCompare.forEach(key => {
        const oldItems = new Set((oldData?.[key] || []).map(i => i.value?.toLowerCase()));
        const newItems = newData?.[key] || [];

        newItems.forEach(item => {
            const value = item.value?.toLowerCase();
            if (value && !oldItems.has(value)) {
                item.isNew = true;
                diffCounts.newItems++;
            }
        });
    });

    return diffCounts;
}

// Message handler
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    console.log('[CrawlerX v7.3] Message:', message.action);

    if (message.action === 'autoExtractResult') {
        const domain = message.data.target;

        // Store previous results for diff
        const previousData = resultsCache.get(domain);
        if (previousData) {
            previousResultsCache.set(domain, previousData);
            // Calculate and mark new items
            const diffCounts = calculateDiff(previousData, message.data);
            message.data.diffCounts = diffCounts;
            console.log('[CrawlerX v7.3] New items found:', diffCounts.newItems);
        }

        resultsCache.set(domain, message.data);
        persistToStorage(domain, message.data);

        const important = message.data.counts?.important || 0;
        if (sender.tab?.id) {
            updateBadge(important, sender.tab.id);
        }

        console.log('[CrawlerX v7.3] Stored:', domain, 'Important:', important);
        sendResponse({ success: true });
        return true;
    }

    if (message.action === 'getResults') {
        const domain = message.domain;
        const cached = resultsCache.get(domain);
        if (cached) {
            console.log('[CrawlerX v7.3] Cache hit:', domain);
            sendResponse({ success: true, data: cached });
            return;
        }

        getStoredResults(domain).then(data => {
            if (data) {
                resultsCache.set(domain, data);
                console.log('[CrawlerX v7.3] Storage hit:', domain);
            } else {
                console.log('[CrawlerX v7.3] No data for:', domain);
            }
            sendResponse({ success: true, data: data });
        }).catch(e => {
            console.error('[CrawlerX v7.3] Get error:', e);
            sendResponse({ success: false, error: e.message });
        });
        return true;
    }

    if (message.action === 'manualScan') {
        handleManualScan(message.tabId).then(result => {
            console.log('[CrawlerX v7.3] Manual scan:', result.success ? 'OK' : 'FAIL');
            sendResponse(result);
        });
        return true;
    }

    if (message.action === 'clearResults') {
        const domain = message.domain;
        resultsCache.delete(domain);
        chrome.storage.local.remove([`crawlerx_${domain}`]).then(() => {
            console.log('[CrawlerX v7.3] Cleared:', domain);
        });
        updateBadge(0);
        sendResponse({ success: true });
        return;
    }
});

async function handleManualScan(tabId) {
    try {
        // First try to run existing script
        let results = await chrome.scripting.executeScript({
            target: { tabId },
            func: () => {
                if (window.__crawlerx_run) {
                    return window.__crawlerx_run();
                }
                return null;
            }
        });

        // If script not loaded, inject it and wait for it to run
        if (!results || !results[0]?.result) {
            console.log('[CrawlerX v7.3] Content script not loaded, injecting...');

            // Inject the content script
            await chrome.scripting.executeScript({
                target: { tabId },
                files: ['content/auto-extractor.js']
            });

            // Wait a moment for script to initialize
            await new Promise(resolve => setTimeout(resolve, 500));

            // Try again
            results = await chrome.scripting.executeScript({
                target: { tabId },
                func: () => {
                    if (window.__crawlerx_run) {
                        return window.__crawlerx_run();
                    }
                    return null;
                }
            });
        }

        if (results && results[0]?.result) {
            const data = results[0].result;
            resultsCache.set(data.target, data);
            persistToStorage(data.target, data);
            updateBadge(data.counts?.important || 0, tabId);
            return { success: true, data };
        }

        return { success: false, error: 'Scan failed - try reloading the page' };
    } catch (error) {
        console.error('[CrawlerX v7.3] Scan error:', error);
        return { success: false, error: error.message };
    }
}

async function persistToStorage(domain, data) {
    try {
        const key = `crawlerx_${domain}`;
        await chrome.storage.local.set({ [key]: data });
        console.log('[CrawlerX v7.3] Persisted:', domain);
    } catch (e) {
        console.error('[CrawlerX v7.3] Storage error:', e);
    }
}

async function getStoredResults(domain) {
    try {
        const key = `crawlerx_${domain}`;
        const result = await chrome.storage.local.get([key]);
        return result[key] || null;
    } catch (e) {
        console.error('[CrawlerX v7.3] Read error:', e);
        return null;
    }
}

function updateBadge(count, tabId) {
    const text = count > 0 ? String(count) : '';
    const color = count > 0 ? '#22c55e' : '#6b7280';

    if (tabId) {
        chrome.action.setBadgeText({ text, tabId });
        chrome.action.setBadgeBackgroundColor({ color, tabId });
    } else {
        chrome.action.setBadgeText({ text });
        chrome.action.setBadgeBackgroundColor({ color });
    }
}

// Load cached results on startup
chrome.storage.local.get(null).then(items => {
    let count = 0;
    for (const [key, value] of Object.entries(items)) {
        if (key.startsWith('crawlerx_') && value) {
            const domain = key.replace('crawlerx_', '');
            resultsCache.set(domain, value);
            count++;
        }
    }
    console.log('[CrawlerX v7.3] Loaded', count, 'cached results');
});

console.log('[CrawlerX v7.3] Background worker ready');
