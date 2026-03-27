/**
 * ThreatNode — Popup Script
 * Shows backend connectivity status.
 */

(async () => {
    const el = document.getElementById("backend-status");

    try {
        const res = await new Promise((resolve) => {
            chrome.runtime.sendMessage({ action: "HEALTH_CHECK", payload: {} }, resolve);
        });

        if (res?.status === "ok") {
            el.textContent = "✅ Backend online";
            el.className = "status online";
        } else {
            throw new Error(res?.message ?? "Unexpected response");
        }
    } catch (err) {
        el.textContent = "❌ Backend offline";
        el.className = "status offline";
    }
})();
