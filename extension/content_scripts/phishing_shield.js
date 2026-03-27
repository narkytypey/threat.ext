/**
 * ThreatNode — Phishing Shield (Content Script)
 * Intercepts form submissions that contain a password field,
 * checks the target URL with the backend, and blocks if malicious.
 */

(() => {
    "use strict";

    const shieldedForms = new WeakSet(); // F12: prevents duplicate listener stacking

    function getFormAction(form) {
        return form.action || window.location.href;
    }

    async function checkPhishing(url) {
        return new Promise((resolve) => {
            chrome.runtime.sendMessage(
                { action: "CHECK_PHISHING", payload: { url } },
                (res) => resolve(res)
            );
        });
    }

    function attachShield(form) {
        if (shieldedForms.has(form)) return; // F12: WeakSet check instead of data attr
        shieldedForms.add(form);

        form.addEventListener("submit", async (e) => {
            // Only intercept forms with a password field
            const hasPassword = form.querySelector('input[type="password"]');
            if (!hasPassword) return;

            e.preventDefault();
            e.stopImmediatePropagation();

            const targetUrl = getFormAction(form);

            try {
                const result = await checkPhishing(targetUrl);

                if (result?.verdict === "malicious") {
                    showBlockBanner(targetUrl);
                    console.warn(`[ThreatNode] Blocked phishing form submission to: ${targetUrl}`);
                } else {
                    // Safe — allow the form to submit naturally
                    form.submit();
                }
            } catch (err) {
                console.error("[ThreatNode] Phishing check failed, allowing submit:", err);
                form.submit();
            }
        });
    }

    // F1: XSS-safe banner — no innerHTML, fully DOM-constructed
    function showBlockBanner(url) {
        if (document.getElementById("tn-phish-banner")) return;

        const banner = document.createElement("div");
        banner.id = "tn-phish-banner";
        Object.assign(banner.style, {
            position: "fixed", top: "0", left: "0", right: "0", zIndex: "2147483647",
            background: "#d32f2f", color: "#fff", padding: "14px 20px",
            fontFamily: "system-ui, sans-serif", fontSize: "14px", textAlign: "center",
        });

        const strong = document.createElement("strong");
        strong.textContent = "⚠️ ThreatNode — Phishing Detected";
        banner.appendChild(strong);
        banner.appendChild(document.createElement("br"));

        banner.appendChild(document.createTextNode("Form submission to "));
        const code = document.createElement("code");
        code.textContent = url;
        banner.appendChild(code);
        banner.appendChild(document.createTextNode(" has been blocked. "));

        const btn = document.createElement("button");
        btn.id = "tn-phish-dismiss";
        btn.textContent = "Dismiss";
        btn.addEventListener("click", () => banner.remove());
        banner.appendChild(btn);

        document.body.prepend(banner);
    }

    // ── Attach to existing and future forms ─────────────────────────────────

    document.querySelectorAll("form").forEach(attachShield);

    const observer = new MutationObserver((mutations) => {
        for (const m of mutations) {
            for (const node of m.addedNodes) {
                if (node.nodeType !== 1) continue;
                if (node.tagName === "FORM") attachShield(node);
                node.querySelectorAll?.("form").forEach(attachShield);
            }
        }
    });
    observer.observe(document.body, { childList: true, subtree: true });
})();
