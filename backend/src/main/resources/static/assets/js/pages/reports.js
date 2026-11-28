/**
 * pages/reports.js — Audit Trail & Report Exports (04.5)
 */
import { apiFetch } from "../api.js";

function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
}

export async function renderReports(container) {
    container.innerHTML = "";
    const hdr = el("div", "d-flex justify-content-between align-items-center mb-3");
    hdr.appendChild(el("h2", "h4 mb-0", "Audit Trail & Report Exports"));
    const dlBtn = el("a", "btn btn-sm btn-primary", "Export Findings CSV");
    dlBtn.href = "/api/reports/findings.csv";
    hdr.appendChild(dlBtn);
    container.appendChild(hdr);

    const box = el("div", "");
    container.appendChild(box);
    try {
        const logs = await apiFetch("/api/reports/audit");
        const card = el("div", "card shadow-sm");
        card.appendChild(el("div", "card-header fw-semibold bg-white", `Audit Log (${logs.length} entries)`));
        const ul = el("ul", "list-group list-group-flush");
        logs.slice(-25).reverse().forEach(l => {
            const li = el("li", "list-group-item small d-flex justify-content-between");
            li.appendChild(el("span", "", `${l.actor} — ${l.action} (${l.details || ""})`));
            li.appendChild(el("span", "text-muted", new Date(l.createdAt).toLocaleString()));
            ul.appendChild(li);
        });
        card.appendChild(ul);
        box.appendChild(card);
    } catch (e) {
        box.appendChild(el("div", "alert alert-danger", "Failed to load audit log: " + e.message));
    }
}
