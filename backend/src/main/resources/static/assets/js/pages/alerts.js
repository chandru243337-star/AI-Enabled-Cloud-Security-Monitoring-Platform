/**
 * pages/alerts.js — Security Alerts (04.1)
 */
import { apiFetch } from "../api.js";

function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
}

const TRANSITIONS = {
    NEW: ["ACKNOWLEDGED", "IN_PROGRESS", "FALSE_POSITIVE"],
    ACKNOWLEDGED: ["IN_PROGRESS", "RESOLVED", "FALSE_POSITIVE"],
    IN_PROGRESS: ["RESOLVED", "FALSE_POSITIVE"],
    RESOLVED: ["IN_PROGRESS"],
    FALSE_POSITIVE: ["NEW"]
};

export async function renderAlerts(container) {
    container.innerHTML = "";
    const hdr = el("div", "d-flex justify-content-between align-items-center mb-3");
    hdr.appendChild(el("h2", "h4 mb-0", "Security Alerts"));
    hdr.appendChild(el("span", "badge bg-info text-dark", "SAMPLE DATA"));
    container.appendChild(hdr);

    const listBox = el("div", "");
    container.appendChild(listBox);

    async function load() {
        listBox.innerHTML = "<div class='text-muted'>Loading alerts...</div>";
        try {
            const alerts = await apiFetch("/api/alerts");
            renderTable(alerts);
        } catch (e) {
            listBox.innerHTML = "";
            listBox.appendChild(el("div", "alert alert-danger", "Failed to load alerts: " + e.message));
        }
    }

    function renderTable(alerts) {
        listBox.innerHTML = "";
        if (alerts.length === 0) {
            listBox.appendChild(el("div", "alert alert-info", "No alerts generated yet. Run Detection or CSPM scan first."));
            return;
        }
        const tbl = el("table", "table table-sm table-hover align-middle");
        const thead = el("thead", "table-light");
        const hr = el("tr");
        ["ID", "Severity", "Status", "Title", "Transition"].forEach(h => hr.appendChild(el("th", "", h)));
        thead.appendChild(hr);
        tbl.appendChild(thead);

        const tbody = el("tbody");
        alerts.forEach(a => {
            const tr = el("tr");
            tr.appendChild(el("td", "small text-muted", String(a.id)));
            tr.appendChild(el("td", "", a.severity));
            tr.appendChild(el("td", "fw-semibold", a.status));
            tr.appendChild(el("td", "small", a.title));
            const actTd = el("td");
            const nexts = TRANSITIONS[a.status] || [];
            nexts.forEach(ns => {
                const btn = el("button", "btn btn-sm btn-outline-primary me-1", ns);
                btn.addEventListener("click", async () => {
                    await apiFetch(`/api/alerts/${a.id}/status`, {
                        method: "PATCH",
                        body: JSON.stringify({ status: ns })
                    });
                    await load();
                });
                actTd.appendChild(btn);
            });
            tr.appendChild(actTd);
            tbody.appendChild(tr);
        });
        tbl.appendChild(tbody);
        listBox.appendChild(tbl);
    }

    await load();
}
