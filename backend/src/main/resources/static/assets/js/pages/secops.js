/**
 * pages/secops.js - Security Alerts, Incident Response & Simulated Automated Response
 */
import { apiFetch, dom, getCurrentUser } from "../core.js";

// ============================================================================
// Security Alerts
// ============================================================================

const ALERT_TRANSITIONS = {
    NEW: ["ACKNOWLEDGED", "IN_PROGRESS", "FALSE_POSITIVE"],
    ACKNOWLEDGED: ["IN_PROGRESS", "RESOLVED", "FALSE_POSITIVE"],
    IN_PROGRESS: ["RESOLVED", "FALSE_POSITIVE"],
    RESOLVED: ["IN_PROGRESS"],
    FALSE_POSITIVE: ["NEW"]
};

export async function renderAlerts(container) {
    container.innerHTML = "";
    const hdr = dom("div", "d-flex justify-content-between align-items-center mb-3");
    hdr.appendChild(dom("h2", "h4 mb-0", "Security Alerts"));
    hdr.appendChild(dom("span", "badge bg-info text-dark", "SAMPLE DATA"));
    container.appendChild(hdr);

    const listBox = dom("div", "");
    container.appendChild(listBox);

    async function load() {
        listBox.innerHTML = "<div class='text-muted'>Loading alerts...</div>";
        try {
            const alerts = await apiFetch("/api/alerts");
            renderTable(alerts);
        } catch (e) {
            listBox.innerHTML = "";
            listBox.appendChild(dom("div", "alert alert-danger", "Failed to load alerts: " + e.message));
        }
    }

    function renderTable(alerts) {
        listBox.innerHTML = "";
        if (alerts.length === 0) {
            listBox.appendChild(dom("div", "alert alert-info", "No alerts generated yet. Run Detection or CSPM scan first."));
            return;
        }
        const tbl = dom("table", "table table-sm table-hover align-middle");
        const thead = dom("thead", "table-light");
        const hr = dom("tr");
        ["ID", "Severity", "Status", "Title", "Transition"].forEach(h => hr.appendChild(dom("th", "", h)));
        thead.appendChild(hr);
        tbl.appendChild(thead);

        const tbody = dom("tbody");
        alerts.forEach(a => {
            const tr = dom("tr");
            tr.appendChild(dom("td", "small text-muted", String(a.id)));
            tr.appendChild(dom("td", "", a.severity));
            tr.appendChild(dom("td", "fw-semibold", a.status));
            tr.appendChild(dom("td", "small", a.title));
            const actTd = dom("td");
            const nexts = ALERT_TRANSITIONS[a.status] || [];
            nexts.forEach(ns => {
                const btn = dom("button", "btn btn-sm btn-outline-primary me-1", ns);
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

// ============================================================================
// Incident Response Management
// ============================================================================

export async function renderIncidents(container) {
    container.innerHTML = "";
    const hdr = dom("div", "d-flex justify-content-between align-items-center mb-3");
    hdr.appendChild(dom("h2", "h4 mb-0", "Incident Response Management"));
    container.appendChild(hdr);

    const box = dom("div", "");
    container.appendChild(box);

    try {
        const incidents = await apiFetch("/api/incidents");
        if (incidents.length === 0) {
            box.appendChild(dom("div", "alert alert-info", "No incidents created yet."));
            return;
        }
        const tbl = dom("table", "table table-sm table-hover align-middle");
        const thead = dom("thead", "table-light");
        const hr = dom("tr");
        ["ID", "Severity", "Status", "Title", "Assignee", "Created By"].forEach(h => hr.appendChild(dom("th", "", h)));
        thead.appendChild(hr);
        tbl.appendChild(thead);

        const tbody = dom("tbody");
        incidents.forEach(i => {
            const tr = dom("tr");
            tr.appendChild(dom("td", "small text-muted", String(i.id)));
            tr.appendChild(dom("td", "", i.severity));
            tr.appendChild(dom("td", "fw-semibold", i.status));
            tr.appendChild(dom("td", "", i.title));
            tr.appendChild(dom("td", "small", i.assignee || "Unassigned"));
            tr.appendChild(dom("td", "small text-muted", i.createdBy));
            tbody.appendChild(tr);
        });
        tbl.appendChild(tbody);
        box.appendChild(tbl);
    } catch (e) {
        box.appendChild(dom("div", "alert alert-danger", "Failed to load incidents: " + e.message));
    }
}

// ============================================================================
// Simulated Automated Response
// ============================================================================

export async function renderResponse(container) {
    container.innerHTML = "";
    const user = getCurrentUser();
    const isAdmin = user && user.role === "ADMIN";

    container.appendChild(dom("div", "alert alert-danger fw-semibold",
        "SIMULATION — No real systems, firewalls, or cloud accounts are changed."));

    const hdr = dom("div", "d-flex justify-content-between align-items-center mb-3");
    hdr.appendChild(dom("h2", "h4 mb-0", "Simulated Automated Response"));
    container.appendChild(hdr);

    const box = dom("div", "");
    container.appendChild(box);

    async function load() {
        try {
            const actions = await apiFetch("/api/response-actions");
            box.innerHTML = "";
            if (actions.length === 0) {
                box.appendChild(dom("div", "alert alert-info", "No simulated response actions proposed yet."));
                return;
            }
            const tbl = dom("table", "table table-sm table-hover align-middle");
            const thead = dom("thead", "table-light");
            const hr = dom("tr");
            ["ID", "Type", "Target", "Status", "Requested By", ...(isAdmin ? ["Actions"] : [])].forEach(h => hr.appendChild(dom("th", "", h)));
            thead.appendChild(hr);
            tbl.appendChild(thead);

            const tbody = dom("tbody");
            actions.forEach(a => {
                const tr = dom("tr");
                tr.appendChild(dom("td", "small text-muted", String(a.id)));
                tr.appendChild(dom("td", "fw-semibold", a.actionType));
                tr.appendChild(dom("td", "", a.targetValue));
                tr.appendChild(dom("td", "", a.status));
                tr.appendChild(dom("td", "small text-muted", a.requestedBy));
                if (isAdmin) {
                    const td = dom("td");
                    if (a.status === "PROPOSED") {
                        const btnApp = dom("button", "btn btn-sm btn-outline-success me-1", "Approve Sim");
                        btnApp.addEventListener("click", async () => {
                            await apiFetch(`/api/response-actions/${a.id}/approve`, {
                                method: "POST",
                                body: JSON.stringify({ confirmSimulation: true, note: "Approved in UI" })
                            });
                            await load();
                        });
                        td.appendChild(btnApp);
                    } else if (a.status === "EXECUTED_SIM") {
                        const btnRev = dom("button", "btn btn-sm btn-outline-warning", "Revert");
                        btnRev.addEventListener("click", async () => {
                            await apiFetch(`/api/response-actions/${a.id}/revert`, {
                                method: "POST",
                                body: JSON.stringify({ note: "Reverted in UI" })
                            });
                            await load();
                        });
                        td.appendChild(btnRev);
                    }
                    tr.appendChild(td);
                }
                tbody.appendChild(tr);
            });
            tbl.appendChild(tbody);
            box.appendChild(tbl);
        } catch (e) {
            box.appendChild(dom("div", "alert alert-danger", "Failed to load response actions: " + e.message));
        }
    }

    await load();
}
