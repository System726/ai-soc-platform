// ============================================================
// notifications.js - AI security popups for new investigations
//
// Every 10 seconds, ask Flask for the list of investigations.
// If one is new (or got more alerts), show a popup.
// We ask Flask, NOT the AI: Gemini already analyzed the alerts.
// ============================================================

const CHECK_EVERY_MS = 10000;                 // 10 seconds
const POPUP_RISKS = ["Critical", "High", "Medium"];   // Low = no popup

// Remember what we've already seen: { investigationId: alertCount }
// sessionStorage keeps it while you move between pages in this tab.
function loadKnown() {
    try {
        return JSON.parse(sessionStorage.getItem("knownInvestigations"));
    } catch (e) {
        return null;
    }
}

function saveKnown(known) {
    try {
        sessionStorage.setItem("knownInvestigations", JSON.stringify(known));
    } catch (e) { /* storage blocked: just keep going */ }
}

let known = loadKnown();   // null means "first visit in this tab"


// ---------- Ask Flask for the investigations ----------
async function checkForNewInvestigations() {
    let investigations;
    try {
        const response = await fetch("/api/investigations");   // HTTP GET to our API
        if (!response.ok) return;                              // e.g. logged out
        investigations = await response.json();               // JSON text -> JS array
    } catch (e) {
        return;                                                // Flask not reachable
    }

    // First visit: remember everything that already exists, show no popups
    if (known === null) {
        known = {};
        investigations.forEach(inv => { known[inv.id] = inv.alert_count; });
        saveKnown(known);
        return;
    }

    investigations.forEach(inv => {
        const seenCount = known[inv.id];

        if (seenCount === undefined) {
            // Brand-new investigation
            if (POPUP_RISKS.includes(inv.risk)) showPopup(inv, "New investigation");
        } else if (inv.alert_count > seenCount) {
            // Existing investigation got more alerts
            if (POPUP_RISKS.includes(inv.risk)) showPopup(inv, `${inv.alert_count - seenCount} new AI-analyzed alert(s)`);
        }

        known[inv.id] = inv.alert_count;   // remember the latest count
    });

    saveKnown(known);
}


// ---------- Build and show one popup ----------
function showPopup(inv, reason) {
    const container = document.getElementById("popups");

    const popup = document.createElement("div");           // new <div>
    popup.className = "popup popup-" + inv.risk.toLowerCase();

    const heading = (inv.risk === "Medium") ? "Suspicious Activity" : "AI Security Alert";
    const source  = (inv.source_ip !== "unknown") ? inv.source_ip : "local event";

    // The layout below is fixed HTML. The alert data is filled in afterwards
    // with textContent, so text from an alert can never be run as HTML/JS (XSS).
    popup.innerHTML = `
        <p class="popup-heading"></p>
        <p class="popup-title"></p>
        <table class="popup-facts">
            <tr><th>Source</th><td class="f-source"></td></tr>
            <tr><th>Target</th><td class="f-agent"></td></tr>
            <tr><th>AI-analyzed alerts</th><td class="f-count"></td></tr>
            <tr><th>Wazuh rules</th><td class="f-rules"></td></tr>
            <tr><th>AI assessment</th><td class="f-ai"></td></tr>
            <tr><th>AI confidence</th><td class="f-conf"></td></tr>
        </table>
        <div class="popup-buttons">
            <a class="btn popup-view">View Investigation</a>
            <button class="btn btn-secondary popup-dismiss">Dismiss</button>
        </div>
    `;

    popup.querySelector(".popup-heading").textContent = `${heading} · ${reason}`;
    popup.querySelector(".popup-title").textContent   = inv.title;
    popup.querySelector(".f-source").textContent      = source;
    popup.querySelector(".f-agent").textContent       = inv.agent;
    popup.querySelector(".f-count").textContent       = inv.alert_count;
    popup.querySelector(".f-rules").textContent       = inv.rules.join(", ");
    popup.querySelector(".f-ai").textContent          = `${inv.verdict} (${inv.risk} risk)`;
    popup.querySelector(".f-conf").textContent        = Math.round(inv.confidence * 100) + "%";
    popup.querySelector(".popup-view").href           = inv.url;

    // Dismiss removes this popup
    popup.querySelector(".popup-dismiss").addEventListener("click", () => popup.remove());

    container.appendChild(popup);   // put it on the page
}


// ---------- Start ----------
checkForNewInvestigations();                             // check once now
setInterval(checkForNewInvestigations, CHECK_EVERY_MS);  // then every 10 seconds