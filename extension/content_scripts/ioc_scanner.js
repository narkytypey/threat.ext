/**
 * ThreatNode — IOC Scanner (Content Script)
 * Scans visible DOM text for IPv4 addresses and MD5 hashes,
 * queries the backend via batch endpoint, and injects verdict tooltips.
 */

(() => {
    "use strict";

    // ── Regex Patterns ──────────────────────────────────────────────────────

    const PATTERNS = {
        ipv4: /\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\b/g,
        // F9/Security: negative lookahead to avoid matching substrings of SHA-256 etc.
        md5: /\b(?![a-fA-F0-9]{33})[a-fA-F0-9]{32}\b(?![a-fA-F0-9])/g,
    };

    // Skip private / loopback IPs
    const PRIVATE_IP = /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.)/;

    const MAX_PROCESSED = 10_000; // F4: cap to prevent unbounded memory growth
    const processedIOCs = new Set();

    // ── Scan & Enrich ───────────────────────────────────────────────────────

    function extractIOCs(text) {
        const iocs = [];

        for (const match of text.matchAll(PATTERNS.ipv4)) {
            if (!PRIVATE_IP.test(match[0])) {
                iocs.push({ type: "ip", value: match[0] });
            }
        }
        for (const match of text.matchAll(PATTERNS.md5)) {
            iocs.push({ type: "hash", value: match[0].toLowerCase() });
        }

        return iocs.filter((i) => !processedIOCs.has(i.value));
    }

    // F3: Batch IOC check — sends all IOCs in a single request
    async function checkIOCsBatch(iocs) {
        return new Promise((resolve) => {
            chrome.runtime.sendMessage(
                { action: "CHECK_IOC_BATCH", payload: { iocs } },
                (res) => resolve(res)
            );
        });
    }

    // ── Single-Pass Tooltip Injection (F5+F6) ──────────────────────────────
    // Walks the tree ONCE for all IOCs instead of once per IOC.

    function injectTooltips(rootNode, iocVerdictMap) {
        if (iocVerdictMap.size === 0) return;

        const walker = document.createTreeWalker(rootNode, NodeFilter.SHOW_TEXT, {
            acceptNode(node) {
                // Skip script/style/already-wrapped nodes
                const parent = node.parentElement;
                if (!parent) return NodeFilter.FILTER_REJECT;
                const tag = parent.tagName;
                if (tag === "SCRIPT" || tag === "STYLE" || parent.classList?.contains("tn-ioc")) {
                    return NodeFilter.FILTER_REJECT;
                }
                return NodeFilter.FILTER_ACCEPT;
            },
        });

        const nodesToProcess = [];
        let textNode;
        while ((textNode = walker.nextNode())) {
            for (const [iocValue, verdict] of iocVerdictMap) {
                if (textNode.textContent.includes(iocValue)) {
                    nodesToProcess.push({ textNode, iocValue, verdict });
                    iocVerdictMap.delete(iocValue); // one highlight per IOC
                    break;
                }
            }
            if (iocVerdictMap.size === 0) break; // all IOCs found
        }

        // Apply highlights (separate pass to avoid mutating tree during walk)
        for (const { textNode, iocValue, verdict } of nodesToProcess) {
            const idx = textNode.textContent.indexOf(iocValue);
            if (idx === -1) continue;

            const range = document.createRange();
            range.setStart(textNode, idx);
            range.setEnd(textNode, idx + iocValue.length);

            const wrapper = document.createElement("span");
            wrapper.className = `tn-ioc tn-${verdict.verdict ?? "unknown"}`;
            wrapper.dataset.tnTooltip = verdict.description ?? verdict.verdict ?? "unknown";

            range.surroundContents(wrapper);
        }
    }

    // ── Main Scan Loop ──────────────────────────────────────────────────────

    let scanning = false;

    async function scan() {
        if (scanning) return; // prevent overlapping scans
        scanning = true;

        try {
            // F5: Use textContent instead of innerText (avoids forced reflow)
            const bodyText = document.body?.textContent ?? "";
            const iocs = extractIOCs(bodyText);

            if (iocs.length === 0) return;

            // F4: Cap processedIOCs
            if (processedIOCs.size > MAX_PROCESSED) processedIOCs.clear();

            // Mark as processed
            for (const ioc of iocs) processedIOCs.add(ioc.value);

            // F3: Single batch request instead of N serial requests
            const result = await checkIOCsBatch(iocs);

            if (result?.error || !result?.results) return;

            // Build map for single-pass injection (F6)
            const iocVerdictMap = new Map();
            for (const r of result.results) {
                if (!r.error) iocVerdictMap.set(r.value, r);
            }

            injectTooltips(document.body, iocVerdictMap);
        } catch (err) {
            console.error("[ThreatNode] IOC scan failed:", err);
        } finally {
            scanning = false;
        }
    }

    // F2: Debounced MutationObserver — prevents scan storm on dynamic pages
    scan();

    let scanTimer = null;
    const observer = new MutationObserver(() => {
        clearTimeout(scanTimer);
        scanTimer = setTimeout(scan, 400);
    });
    observer.observe(document.body, { childList: true, subtree: true });
})();
