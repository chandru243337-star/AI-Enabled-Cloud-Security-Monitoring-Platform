/**
 * pages/incidents.js — Incident Response Management (04.2)
 */
import { apiFetch } from "../api.js";

function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
}

export async function renderIncidents(container) {
    container.innerHTML = "";
    const hdr = el("div", "d-flex justify-content-between align-items-center mb-3");
    hdr.appendChild(el("h2", "h4 mb-0", "Incident Response Management"));
    container.appendChild(hdr);

    const box = el("div", "");
    container.appendChild(box);

    try {
        const incidents = await apiFetch("/api/incidents");
        if (incidents.length === 0) {
            box.appendChild(el("div", "alert alert-info", "No incidents created yet."));
            return;
        }
        const tbl = el("table", "table table-sm table-hover align-middle");
        const thead = el("thead", "table-light");
        const hr = el("tr");
        ["ID", "Severity", "Status", "Title", "Assignee", "Created By"].forEach(h => hr.appendChild(el("th", "", h)));
        thead.appendChild(hr);
        tbl.appendChild(thead);

        const tbody = el("tbody");
        incidents.forEach(i => {
            const tr = el("tr");
            tr.appendChild(el("td", "small text-muted", String(i.id)));
            tr.appendChild(el("td", "", i.severity));
            tr.appendChild(el("td", "fw-semibold", i.status));
            tr.appendChild(el("td", "", i.title));
            tr.appendChild(el("td", "small", i.assignee || "Unassigned"));
            tr.appendChild(el("td", "small text-muted", i.createdBy));
            tbody.appendChild(tr);
        });
        tbl.appendChild(tbody);
        box.appendChild(tbl);
    } catch (e) {
        box.appendChild(el("div", "alert alert-danger", "Failed to load incidents: " + e.message));
    }
}
