/**
 * pages/response.js — Simulated Automated Response (04.3)
 */
import { apiFetch } from "../api.js";
import { getCurrentUser } from "../auth.js";

function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
}

export async function renderResponse(container) {
    container.innerHTML = "";
    const user = getCurrentUser();
    const isAdmin = user && user.role === "ADMIN";

    container.appendChild(el("div", "alert alert-danger fw-semibold",
        "SIMULATION — No real systems, firewalls, or cloud accounts are changed."));

    const hdr = el("div", "d-flex justify-content-between align-items-center mb-3");
    hdr.appendChild(el("h2", "h4 mb-0", "Simulated Automated Response"));
    container.appendChild(hdr);

    const box = el("div", "");
    container.appendChild(box);

    async function load() {
        try {
            const actions = await apiFetch("/api/response-actions");
            box.innerHTML = "";
            if (actions.length === 0) {
                box.appendChild(el("div", "alert alert-info", "No simulated response actions proposed yet."));
                return;
            }
            const tbl = el("table", "table table-sm table-hover align-middle");
            const thead = el("thead", "table-light");
            const hr = el("tr");
            ["ID", "Type", "Target", "Status", "Requested By", ...(isAdmin ? ["Actions"] : [])].forEach(h => hr.appendChild(el("th", "", h)));
            thead.appendChild(hr);
            tbl.appendChild(thead);

            const tbody = el("tbody");
            actions.forEach(a => {
                const tr = el("tr");
                tr.appendChild(el("td", "small text-muted", String(a.id)));
                tr.appendChild(el("td", "fw-semibold", a.actionType));
                tr.appendChild(el("td", "", a.targetValue));
                tr.appendChild(el("td", "", a.status));
                tr.appendChild(el("td", "small text-muted", a.requestedBy));
                if (isAdmin) {
                    const td = el("td");
                    if (a.status === "PROPOSED") {
                        const btnApp = el("button", "btn btn-sm btn-outline-success me-1", "Approve Sim");
                        btnApp.addEventListener("click", async () => {
                            await apiFetch(`/api/response-actions/${a.id}/approve`, {
                                method: "POST",
                                body: JSON.stringify({ confirmSimulation: true, note: "Approved in UI" })
                            });
                            await load();
                        });
                        td.appendChild(btnApp);
                    } else if (a.status === "EXECUTED_SIM") {
                        const btnRev = el("button", "btn btn-sm btn-outline-warning", "Revert");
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
            box.appendChild(el("div", "alert alert-danger", "Failed to load response actions: " + e.message));
        }
    }

    await load();
}
