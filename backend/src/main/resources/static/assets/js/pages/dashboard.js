/**
 * pages/dashboard.js — Security Operations Dashboard (04.5)
 */
import { apiFetch } from "../api.js";

function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
}

export async function renderDashboard(container) {
    container.innerHTML = "";
    const hdr = el("div", "d-flex justify-content-between align-items-center mb-3");
    hdr.appendChild(el("h2", "h4 mb-0", "Security Operations Dashboard"));
    hdr.appendChild(el("span", "badge bg-info text-dark", "SAMPLE DATA"));
    container.appendChild(hdr);

    const box = el("div", "");
    container.appendChild(box);

    try {
        const s = await apiFetch("/api/dashboard/summary");
        const row = el("div", "row g-3 mb-4");
        [
            ["Total Logs", s.totalLogs],
            ["Active Findings", s.activeFindings],
            ["Open Alerts", s.openAlerts],
            ["Open Incidents", s.openIncidents],
            ["NIST Compliance", s.compliancePercent + "%"]
        ].forEach(([label, val]) => {
            const col = el("div", "col-md");
            const card = el("div", "card shadow-sm p-3 text-center");
            card.appendChild(el("div", "text-muted small", label));
            card.appendChild(el("div", "fs-4 fw-bold", String(val)));
            col.appendChild(card);
            row.appendChild(col);
        });
        box.appendChild(row);

        const sevCard = el("div", "card shadow-sm p-3");
        sevCard.appendChild(el("h6", "mb-2", "Active Findings by Severity"));
        const sevRow = el("div", "d-flex gap-3 flex-wrap");
        Object.entries(s.findingsBySeverity || {}).forEach(([k, v]) => {
            sevRow.appendChild(el("span", "badge bg-secondary p-2", `${k}: ${v}`));
        });
        sevCard.appendChild(sevRow);
        box.appendChild(sevCard);
    } catch (e) {
        box.appendChild(el("div", "alert alert-danger", "Failed to load dashboard: " + e.message));
    }
}
