/**
 * ThreatNode — Service Worker (Background Script)
 * Central communication hub between content scripts and the FastAPI backend.
 */

const API_BASE = "http://127.0.0.1:8000/api/v1";

// ─── Generic API Helper ─────────────────────────────────────────────────────

async function apiRequest(endpoint, payload) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 10_000); // 10s timeout

    try {
        const res = await fetch(`${API_BASE}${endpoint}`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
            signal: controller.signal,
        });

        if (!res.ok) {
            throw new Error(`API ${res.status}: ${res.statusText}`);
        }

        return await res.json();
    } catch (err) {
        if (err.name === "AbortError") {
            console.error(`[ThreatNode] Request to ${endpoint} timed out.`);
        } else {
            console.error(`[ThreatNode] API error (${endpoint}):`, err.message);
        }
        return { error: true, message: err.message };
    } finally {
        clearTimeout(timeout);
    }
}

// ─── Message Router ─────────────────────────────────────────────────────────

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (!msg?.action) return false;

    const handlers = {
        CHECK_IOC: () => apiRequest("/ioc/check", msg.payload),
        CHECK_IOC_BATCH: () => apiRequest("/ioc/check/batch", msg.payload),
        CHECK_PHISHING: () => apiRequest("/phishing/check", msg.payload),
        QUARANTINE_FILE: () => apiRequest("/download/quarantine", msg.payload),
        HEALTH_CHECK: () => apiRequest("/health", {}),
    };

    const handler = handlers[msg.action];
    if (!handler) {
        sendResponse({ error: true, message: `Unknown action: ${msg.action}` });
        return false;
    }

    // async handler – return true to keep the message channel open
    handler().then(sendResponse).catch((err) =>
        sendResponse({ error: true, message: err.message })
    );
    return true;
});

// ─── Download Watcher ───────────────────────────────────────────────────────

chrome.downloads.onChanged.addListener(async (delta) => {
    // Only act when a download completes
    if (!delta.state || delta.state.current !== "complete") return;

    try {
        const [item] = await chrome.downloads.search({ id: delta.id });
        if (!item) return;

        const baseName = item.filename.split(/[\\/]/).pop();

        const result = await apiRequest("/download/quarantine", {
            file_name: baseName,
            file_path: item.filename,
            file_size: item.fileSize,
            mime_type: item.mime,
            url: item.finalUrl,
        });

        if (result?.verdict === "malicious") {
            chrome.notifications.create(`threat-${delta.id}`, {
                type: "basic",
                iconUrl: "icons/icon48.png",
                title: "ThreatNode — Suspicious file extension",
                message: `File "${baseName}" has a flagged extension. No malware scan or quarantine was performed.`,
            });
        }
    } catch (err) {
        console.error("[ThreatNode] Download extension check error:", err.message);
    }
});

// ─── Lifecycle ──────────────────────────────────────────────────────────────

chrome.runtime.onInstalled.addListener(() => {
    console.log("[ThreatNode] Extension installed / updated.");
});
